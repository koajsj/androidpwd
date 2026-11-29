package com.offlinevault.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.service.autofill.Dataset
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import android.widget.Toast
import com.offlinevault.MainActivity
import com.offlinevault.OfflineVaultApp
import com.offlinevault.R
import com.offlinevault.autofill.PendingAutofillSave.SaveReceipt.Status
import com.offlinevault.security.SessionManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

/**
 * Offline autofill service. It NEVER touches the network — it only reads the locally decrypted
 * vault while the app is unlocked and requires a user pick before returning a fill dataset. It also
 * offers to SAVE newly typed credentials via the platform's native "save" prompt.
 *
 * When the vault is locked there is no key in memory, so no credentials can be offered for fill;
 * saving is deferred until the next unlock.
 */
class VaultAutofillService : AutofillService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    // PendingIntent identity ignores extras. A unique request code prevents concurrent forms from
    // overwriting each other's AutofillId extras through FLAG_UPDATE_CURRENT.
    private val nextAuthenticationRequestCode = AtomicInteger()

    private companion object {
        // AssistStructure belongs to the app requesting autofill. Bound traversal prevents a
        // malformed or hostile hierarchy from exhausting the service stack or main memory.
        const val MAX_STRUCTURE_NODES = 2_000
        const val MAX_STRUCTURE_DEPTH = 64
        const val SAVE_TARGET = "save_target"
        const val SAVE_REQUESTER = "save_requester"
        const val SAVE_PASSWORD_ID = "save_password_id"
        const val SAVE_USERNAME_ID = "save_username_id"
    }

    private data class ParsedFields(
        val usernameId: AutofillId?,
        val passwordId: AutofillId?,
        val extraPasswordIds: List<AutofillId>,
        val webDomain: String?,
        val packageName: String?,
        val usernameValue: String?,
        val passwordValue: String?
    ) {
        /** Stable identifier for this target: the web origin if present, else the native app. */
        val identifier: String?
            get() = if (webDomain != null) OriginMatcher.normalizeHost(webDomain)
                else packageName?.takeIf { it.isNotBlank() }?.let(OriginMatcher::appIdentifier)

        fun fillableIds(): List<AutofillId> = listOfNotNull(usernameId, passwordId)
    }

    private data class FieldCandidate(
        val id: AutofillId,
        val value: String?,
        val order: Int,
        val score: Int = 0
    )

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.safeSuccess(null)
            return
        }

        val parsed = try {
            parseStructure(structure)
        } catch (_: Exception) {
            callback.safeSuccess(null)
            return
        }
        // Never operate on our own UI, and require at least one fillable field.
        if (parsed.packageName.isNullOrBlank() ||
            parsed.packageName == applicationContext.packageName ||
            (parsed.passwordId == null && parsed.usernameId == null)
        ) {
            callback.safeSuccess(null)
            return
        }

        val saveInfo = runCatching { buildSaveInfo(parsed) }.getOrNull()

        // While locked there is no key, so no datasets can be built — but we still register the
        // SaveInfo so the user can save credentials they type now (persisted after the next unlock).
        if (!SessionManager.isUnlocked) {
            val response = runCatching {
                saveInfo?.let { FillResponse.Builder().attachSaveInfo(it, parsed).build() }
            }.getOrNull()
            callback.safeSuccess(response)
            return
        }

        serviceScope.launch {
            try {
                if (cancellationSignal.isCanceled) return@launch

                val builder = FillResponse.Builder()
                var hasContent = false
                if (SessionManager.isUnlocked) {
                    val generation = SessionManager.requireActiveSession()
                    builder.addDataset(buildManualSearchDataset(parsed, generation))
                    hasContent = true
                }
                if (saveInfo != null) {
                    builder.attachSaveInfo(saveInfo, parsed)
                    hasContent = true
                }
                callback.safeSuccess(if (hasContent) builder.build() else null)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Never let an unexpected failure escape the launch — that would crash the autofill
                // service process. Fail gracefully by offering nothing.
                callback.safeSuccess(null)
            }
        }
    }

    /** A later SaveRequest may contain a changed hierarchy; retain the approved form identity. */
    private fun FillResponse.Builder.attachSaveInfo(info: SaveInfo, parsed: ParsedFields): FillResponse.Builder =
        setSaveInfo(info).setClientState(Bundle().apply {
            putString(SAVE_TARGET, parsed.identifier)
            putString(SAVE_REQUESTER, parsed.packageName)
            putParcelable(SAVE_PASSWORD_ID, parsed.passwordId)
            putParcelable(SAVE_USERNAME_ID, parsed.usernameId)
        })

    /** A save offer needs at least a password field; the username is included when present. */
    private fun buildSaveInfo(parsed: ParsedFields): SaveInfo? {
        val passwordId = parsed.passwordId ?: return null
        if (parsed.identifier == null) return null
        var type = SaveInfo.SAVE_DATA_TYPE_PASSWORD
        if (parsed.usernameId != null) {
            type = type or SaveInfo.SAVE_DATA_TYPE_USERNAME
        }
        val optionalIds = (listOfNotNull(parsed.usernameId) + parsed.extraPasswordIds).distinct()
        return SaveInfo.Builder(type, arrayOf(passwordId)).apply {
            if (optionalIds.isNotEmpty()) setOptionalIds(optionalIds.toTypedArray())
            setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            val target = OriginMatcher.targetLabel(parsed.webDomain, parsed.packageName)
            setDescription("准备把来自 $target 的账号保存到离线密码库。请先确认来源可信。")
        }.build()
    }

    private fun parseStructure(structure: AssistStructure): ParsedFields {
        val usernameCandidates = mutableListOf<FieldCandidate>()
        val passwordCandidates = mutableListOf<FieldCandidate>()
        val webDomains = linkedSetOf<String>()
        val packageName = structure.activityComponent?.packageName
        var order = 0
        var visitedNodes = 0

        fun traverse(node: AssistStructure.ViewNode, depth: Int) {
            require(visitedNodes < MAX_STRUCTURE_NODES && depth <= MAX_STRUCTURE_DEPTH) {
                "Autofill structure exceeds traversal bounds"
            }
            visitedNodes++
            node.webDomain?.takeIf { it.isNotEmpty() }?.let(webDomains::add)
            val autofillId = node.autofillId
            if (autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) } ?: emptyList()
                val inputType = node.inputType
                val value = textValueOf(node)
                val fieldOrder = order++
                val isPassword = hints.any { it.contains("password") } ||
                    isPasswordInput(inputType) ||
                    looksLikePassword(node)
                if (isPassword) {
                    passwordCandidates += FieldCandidate(
                        id = autofillId,
                        value = value,
                        order = fieldOrder,
                        score = passwordScore(node, hints)
                    )
                } else {
                    val usernameScore = usernameScore(node, hints, inputType)
                    if (usernameScore > 0) {
                        usernameCandidates += FieldCandidate(autofillId, value, fieldOrder, usernameScore)
                    }
                }
            }
            for (i in 0 until node.childCount) {
                traverse(node.getChildAt(i), depth + 1)
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            traverse(structure.getWindowNodeAt(i).rootViewNode, depth = 0)
        }

        // Prefer a new-password field on registration/change forms, and never select a
        // confirmation field. A plain login password keeps the natural first-field fallback.
        val primaryPassword = passwordCandidates.filter { it.score > -100 }.maxWithOrNull(
            compareBy<FieldCandidate> { it.score }.thenBy { -it.order }
        )
        val firstPasswordOrder = primaryPassword?.order ?: Int.MAX_VALUE
        val primaryUsername = usernameCandidates
            .filter { it.order < firstPasswordOrder }
            .maxWithOrNull(compareBy<FieldCandidate> { it.score }.thenBy { it.order })
            ?: usernameCandidates.maxWithOrNull(compareBy<FieldCandidate> { it.score }.thenBy { -it.order })
        val usernameValue = primaryUsername?.value?.takeIf { it.isNotBlank() }
        // Save the value belonging to the field declared in SaveInfo. Confirmation-password
        // fields are optional and must never replace the actual password.
        val passwordValue = primaryPassword?.value

        return ParsedFields(
            usernameId = primaryUsername?.id,
            passwordId = primaryPassword?.id,
            // The selected mandatory field is not necessarily the first field encountered on a
            // change-password form. It must never also be passed as an optional SaveInfo field.
            extraPasswordIds = passwordCandidates
                .asSequence()
                .map { it.id }
                .filter { it != primaryPassword?.id }
                .distinct()
                .toList(),
            webDomain = OriginMatcher.resolveWebDomain(webDomains),
            packageName = packageName,
            usernameValue = usernameValue,
            passwordValue = passwordValue
        )
    }

    @Synchronized
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.safeFailure("未收到有效的自动填充表单")
            return
        }
        val parsed = try {
            parseStructure(structure)
        } catch (_: Exception) {
            callback.safeFailure("无法识别待保存的自动填充表单")
            return
        }
        val identifier = parsed.identifier
        val password = parsed.passwordValue
        if (parsed.packageName.isNullOrBlank() ||
            parsed.packageName == applicationContext.packageName ||
            identifier == null || password.isNullOrEmpty()
        ) {
            callback.safeFailure("无法确认待保存项的目标或密码字段")
            return
        }
        val state = request.clientState
        if (state == null || state.getString(SAVE_TARGET) != identifier ||
            state.getString(SAVE_REQUESTER) != parsed.packageName ||
            state.autofillId(SAVE_PASSWORD_ID) != parsed.passwordId ||
            state.autofillId(SAVE_USERNAME_ID) != parsed.usernameId
        ) {
            callback.safeFailure("自动填充表单已变化，请重新触发保存")
            return
        }
        val capture = PendingAutofillSave.Capture(
            identifier = identifier,
            username = parsed.usernameValue.orEmpty(),
            password = password
        )
        // Queue synchronously before checking the session or launching IO. Both locked and live
        // captures share this order, so a delayed worker can never replay an older password last.
        if (!PendingAutofillSave.set(capture)) {
            callback.safeFailure("无法安全暂存账号，请解锁应用后重试")
            return
        }

        val expectedGeneration = try {
            SessionManager.requireActiveSession()
        } catch (_: Exception) {
            null
        }
        if (expectedGeneration != null) {
            val app = application as OfflineVaultApp
            val receipt = capture.receipt
            // The application consumer reports Android Toasts; database work switches to IO there.
            serviceScope.launch(Dispatchers.Main.immediate) {
                try {
                    app.savePendingAutofillCaptures(expectedGeneration)
                    callback.reportSaveStatus(receipt.status)
                } catch (e: CancellationException) {
                    callback.reportSaveStatus(receipt.status)
                    throw e
                } catch (_: Exception) {
                    callback.safeFailure("无法保存到密码库，请打开应用后重试")
                }
            }
        } else {
            // Locked: stash the capture and bring the app forward so the user can unlock; the save
            // completes right after unlock. Stashing first means the capture survives even if the
            // activity start is suppressed by the OS background-launch limits.
            val continuation = Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            Toast.makeText(this, "账号暂未保存，请在 5 分钟内解锁密码库", Toast.LENGTH_LONG).show()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                // Android can launch the authentication continuation in the requesting app's
                // context. A direct service launch can be silently blocked by Android 10+.
                val sent = runCatching {
                    val pending = PendingIntent.getActivity(
                        this, nextAuthenticationRequestCode.getAndIncrement(), continuation,
                        PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE
                    )
                    callback.onSuccess(pending.intentSender)
                }.isSuccess
                if (!sent) callback.safeFailure("请手动打开应用并解锁以完成保存")
            } else {
                runCatching { startActivity(continuation) }
                // The credential is queued, not written. On API 26–27 there is no continuation
                // callback overload; report pending status without claiming a successful write.
                callback.safeFailure("账号暂未保存，请解锁密码库")
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun Bundle.autofillId(key: String): AutofillId? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) getParcelable(key, AutofillId::class.java)
        else getParcelable(key)

    private fun FillCallback.safeSuccess(response: FillResponse?) {
        runCatching { onSuccess(response) }
    }

    private fun SaveCallback.reportSaveStatus(status: Status) {
        when (status) {
            Status.SAVED -> safeSuccess()
            Status.UNKNOWN -> safeFailure("保存结果未确认，请打开密码库核对，不要重复保存")
            Status.AMBIGUOUS -> safeFailure("无法确认保存位置，请打开密码库手动保存")
            Status.PENDING -> safeFailure("本次保存未完成，请打开应用解锁或重新触发保存")
        }
    }

    private fun SaveCallback.safeSuccess() {
        runCatching { onSuccess() }
    }

    private fun SaveCallback.safeFailure(message: String) {
        runCatching { onFailure(message) }
    }

    // ---- Matching ----------------------------------------------------------

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    // ---- User-confirmed fill entry -----------------------------------------

    private fun buildManualSearchDataset(parsed: ParsedFields, generation: Long): Dataset {
        val normalizedDomain = parsed.webDomain?.let(OriginMatcher::normalizeHost)
        val targetLabel = OriginMatcher.targetLabel(normalizedDomain, parsed.packageName)
        val intent = AutofillSearchActivity.buildIntent(
            this,
            parsed.usernameId,
            parsed.passwordId,
            normalizedDomain,
            parsed.packageName,
            generation
        )
        val pendingIntent = PendingIntent.getActivity(
            this,
            nextAuthenticationRequestCode.getAndIncrement(),
            intent,
            // Use only the bound extras, and consume the launch authorization once.
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_CANCEL_CURRENT
        )
        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, "选择账号填充")
            setTextViewText(R.id.autofill_subtitle, "当前：$targetLabel")
        }
        // Authenticate one Dataset, not the entire FillResponse: the picker returns a Dataset.
        return Dataset.Builder(presentation).setAuthentication(pendingIntent.intentSender).apply {
            parsed.fillableIds().forEach { setValue(it, null) }
        }.build()
    }

    // ---- Structure parsing -------------------------------------------------

    /** Reads the text the user has currently entered into a node, if any. */
    private fun textValueOf(node: AssistStructure.ViewNode): String? {
        val value = node.autofillValue
        val fromAutofill = if (value != null && value.isText) value.textValue.toString() else null
        return (fromAutofill ?: node.text?.toString())?.takeIf { it.isNotEmpty() }
    }

    private fun isPasswordInput(inputType: Int): Boolean {
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        val klass = inputType and InputType.TYPE_MASK_CLASS
        return variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
            variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
            variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
            (klass == InputType.TYPE_CLASS_NUMBER &&
                (inputType and InputType.TYPE_NUMBER_VARIATION_PASSWORD) != 0)
    }

    private fun usernameScore(
        node: AssistStructure.ViewNode,
        hints: List<String>,
        inputType: Int
    ): Int {
        var score = 0
        if (hints.any { it.contains("username") || it.contains("login") || it.contains("account") }) score += 5
        if (hints.any { it.contains("email") || it == View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase(Locale.ROOT) }) score += 5
        if (hints.any { it.contains("phone") || it.contains("tel") }) score += 4
        if (isEmailOrPhoneInput(inputType)) score += 3
        if (looksLikeUsername(node)) score += 3
        return score
    }

    private fun isEmailOrPhoneInput(inputType: Int): Boolean {
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        val klass = inputType and InputType.TYPE_MASK_CLASS
        return variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
            variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS ||
            klass == InputType.TYPE_CLASS_PHONE
    }

    private fun looksLikePassword(node: AssistStructure.ViewNode): Boolean {
        val surfaces = textSurfaces(node)
        val keywords = listOf("password", "passwd", "passcode", "pwd", "密码", "口令")
        return keywords.any { keyword -> surfaces.any { it.contains(keyword) } }
    }

    private fun passwordScore(node: AssistStructure.ViewNode, hints: List<String>): Int {
        val surfaces = (hints + textSurfaces(node)).joinToString(" ")
        return when {
            listOf("confirm", "confirmation", "repeat", "reenter", "verify", "确认", "重复", "再次").any {
                surfaces.contains(it)
            } -> -100
            listOf("newpassword", "new_password", "new-password", "new password", "新密码").any {
                surfaces.contains(it)
            } -> 20
            listOf("current", "oldpassword", "old_password", "old-password", "old password", "当前密码", "旧密码").any {
                surfaces.contains(it)
            } -> 0
            else -> 10
        }
    }

    private fun looksLikeUsername(node: AssistStructure.ViewNode): Boolean {
        val surfaces = textSurfaces(node)
        val keywords = listOf(
            "username", "user_name", "userid", "user_id", "email", "e-mail", "mail",
            "login", "loginid", "login_id", "account", "acct", "phone", "mobile",
            "telephone", "tel", "账号", "帐号", "账户", "用户名", "邮箱", "手机", "电话"
        )
        return keywords.any { keyword -> surfaces.any { it.contains(keyword) } }
    }

    private fun textSurfaces(node: AssistStructure.ViewNode): List<String> {
        val direct = listOfNotNull(
            node.hint,
            node.idEntry,
            node.className,
            node.htmlInfo?.tag
        )
        // Input values (especially HTML "value") are not field semantics; they can change
        // between Fill and Save and must never influence which field we treat as the password.
        val htmlAttributes = node.htmlInfo?.attributes.orEmpty().mapNotNull { attr ->
            when (attr.first?.lowercase(Locale.ROOT)) {
                "autocomplete", "type", "name", "id", "placeholder", "aria-label" -> attr.second
                else -> null
            }
        }
        return (direct + htmlAttributes).map { it.lowercase(Locale.ROOT) }
    }
}

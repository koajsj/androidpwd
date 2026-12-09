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
import com.offlinevault.R
import com.offlinevault.autofill.PendingAutofillSave.StageResult
import com.offlinevault.security.SessionManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

/**
 * Offline autofill service. It NEVER touches the network — it only reads the locally decrypted
 * vault while the app is unlocked and requires a user pick before returning a fill dataset. It also
 * offers to SAVE newly typed credentials via the platform's native "save" prompt.
 *
 * No credentials are offered while locked. All system-approved saves remain encrypted in
 * memory until the user opens the vault and confirms a destination.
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
        const val SAVE_REQUEST_TOKEN = "save_request_token"
        const val SAVE_GENERATION = "save_generation"
        const val SAVE_PROCESS_TOKEN = "save_process_token"
        private val processToken = UUID.randomUUID().toString()
    }

    private class ParsedFields(
        val fillUsernameId: AutofillId?,
        val fillPasswordId: AutofillId?,
        val saveUsernameId: AutofillId?,
        val savePasswordId: AutofillId?,
        val webDomain: String?,
        val packageName: String?,
        val usernameValue: String?,
        val passwordValue: String?
    ) {
        /** Stable identifier for this target: the web origin if present, else the native app. */
        val identifier: String?
            get() = if (webDomain != null) OriginMatcher.normalizeHost(webDomain)
                else packageName?.takeIf { it.isNotBlank() }?.let(OriginMatcher::appIdentifier)

        fun fillableIds(): List<AutofillId> = listOfNotNull(fillUsernameId, fillPasswordId)
    }

    private data class FieldCandidate(
        val id: AutofillId,
        val node: AssistStructure.ViewNode,
        val order: Int,
        val score: Int = 0
    )

    private enum class PasswordFieldKind { LOGIN, CURRENT, OLD, NEW, CONFIRMATION }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        // Both unlocked fill and locked-mode save offers belong to the request's original epoch.
        val generation = SessionManager.sessionGeneration
        val canFill = SessionManager.activeGeneration.value == generation
        if (cancellationSignal.isCanceled) return
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            AutofillDiagnostics.recordFill(AutofillDiagnostics.Fill.NO_STRUCTURE)
            callback.safeSuccess(null)
            return
        }

        val parsed = try {
            parseStructure(structure)
        } catch (_: Exception) {
            AutofillDiagnostics.recordFill(AutofillDiagnostics.Fill.FORM_REJECTED)
            callback.safeSuccess(null)
            return
        }
        // Never operate on our own UI, and require at least one fillable field.
        if (parsed.packageName.isNullOrBlank() || parsed.packageName == applicationContext.packageName) {
            AutofillDiagnostics.recordFill(AutofillDiagnostics.Fill.FORM_REJECTED)
            callback.safeSuccess(null)
            return
        }
        val hasFillFields = parsed.fillableIds().isNotEmpty()
        val saveInfo = runCatching { buildSaveInfo(parsed) }.getOrNull()
        if (!hasFillFields && saveInfo == null) {
            AutofillDiagnostics.recordFill(AutofillDiagnostics.Fill.NO_FIELDS)
            callback.safeSuccess(null)
            return
        }

        serviceScope.launch {
            try {
                if (cancellationSignal.isCanceled) return@launch

                val builder = FillResponse.Builder()
                var hasContent = false
                var pickerPrepared = false
                if (hasFillFields && canFill && SessionManager.activeGeneration.value == generation) {
                    builder.addDataset(buildManualSearchDataset(parsed, generation))
                    hasContent = true
                    pickerPrepared = true
                }
                if (saveInfo != null) {
                    builder.attachSaveInfo(saveInfo, parsed, generation)
                    hasContent = true
                }
                val response = if (hasContent) builder.build() else null
                AutofillDiagnostics.recordFill(
                    when {
                        pickerPrepared -> AutofillDiagnostics.Fill.PICKER_PREPARED
                        !hasFillFields -> AutofillDiagnostics.Fill.NO_FIELDS
                        else -> AutofillDiagnostics.Fill.LOCKED
                    }
                )
                ensureActive()
                if (cancellationSignal.isCanceled) return@launch
                // No credentials in this response. The picker and SaveRequest also revalidate
                // their binding because an already issued response can outlive this callback.
                callback.safeSuccess(response.takeIf { SessionManager.sessionGeneration == generation })
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Never let an unexpected failure escape the launch — that would crash the autofill
                // service process. Fail gracefully by offering nothing.
                AutofillDiagnostics.recordFill(AutofillDiagnostics.Fill.RESPONSE_FAILED)
                if (!cancellationSignal.isCanceled) callback.safeSuccess(null)
            }
        }
    }

    /** A later SaveRequest may contain a changed hierarchy; retain the approved form identity. */
    private fun FillResponse.Builder.attachSaveInfo(
        info: SaveInfo,
        parsed: ParsedFields,
        generation: Long
    ): FillResponse.Builder = setSaveInfo(info).setClientState(Bundle().apply {
        putString(SAVE_TARGET, parsed.identifier)
        putString(SAVE_REQUESTER, parsed.packageName)
        putParcelable(SAVE_PASSWORD_ID, parsed.savePasswordId)
        putParcelable(SAVE_USERNAME_ID, parsed.saveUsernameId)
        putString(SAVE_REQUEST_TOKEN, UUID.randomUUID().toString())
        putLong(SAVE_GENERATION, generation)
        putString(SAVE_PROCESS_TOKEN, processToken)
    })

    /** A save offer needs at least a password field; the username is included when present. */
    private fun buildSaveInfo(parsed: ParsedFields): SaveInfo? {
        val passwordId = parsed.savePasswordId ?: return null
        if (parsed.identifier == null) return null
        val usernameId = parsed.saveUsernameId
        val type = if (usernameId == null) SaveInfo.SAVE_DATA_TYPE_PASSWORD
            else SaveInfo.SAVE_DATA_TYPE_PASSWORD or SaveInfo.SAVE_DATA_TYPE_USERNAME
        return SaveInfo.Builder(type, arrayOf(passwordId)).apply {
            if (usernameId != null) setOptionalIds(arrayOf(usernameId))
            setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            val target = OriginMatcher.targetLabel(parsed.webDomain, parsed.packageName)
            setDescription("准备把来自 $target 的账号保存到离线密码库。请先确认来源可信。")
        }.build()
    }

    private fun parseStructure(structure: AssistStructure, readValues: Boolean = false): ParsedFields {
        val usernameCandidates = mutableListOf<FieldCandidate>()
        val passwordCandidates = mutableMapOf<PasswordFieldKind, MutableList<FieldCandidate>>()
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
                val fieldOrder = order++
                val isPassword = hints.any { it.contains("password") } ||
                    isPasswordInput(inputType) ||
                    looksLikePassword(node)
                if (isPassword) {
                    passwordCandidates.getOrPut(passwordKind(node, hints)) { mutableListOf() }
                        .add(FieldCandidate(autofillId, node, fieldOrder))
                } else {
                    val usernameScore = usernameScore(node, hints, inputType)
                    if (usernameScore > 0) {
                        usernameCandidates += FieldCandidate(autofillId, node, fieldOrder, usernameScore)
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

        val login = passwordCandidates[PasswordFieldKind.LOGIN]?.singleOrNull()
        val current = passwordCandidates[PasswordFieldKind.CURRENT].orEmpty()
        val existingPasswordFields = current + passwordCandidates[PasswordFieldKind.OLD].orEmpty()
        val newPasswords = passwordCandidates[PasswordFieldKind.NEW]
        // Never disclose an existing password to a new/confirmation field. Do not guess
        // between multiple plausible fields with the same semantics.
        val fillPassword = if (existingPasswordFields.isEmpty()) login else existingPasswordFields.singleOrNull()
        val savePassword = when {
            newPasswords != null -> newPasswords.singleOrNull()
            login != null -> login
            PasswordFieldKind.OLD !in passwordCandidates &&
                PasswordFieldKind.CONFIRMATION !in passwordCandidates -> current.singleOrNull()
            else -> null
        }
        fun usernameFor(password: FieldCandidate?): FieldCandidate? {
            val preceding = password?.let { selected ->
                usernameCandidates.filter { it.order < selected.order }
                    .maxWithOrNull(compareBy<FieldCandidate> { it.score }.thenBy { it.order })
            }
            return preceding ?: usernameCandidates
                .maxWithOrNull(compareBy<FieldCandidate> { it.score }.thenBy { -it.order })
        }
        val fillUsername = usernameFor(fillPassword)
        val saveUsername = savePassword?.let(::usernameFor)

        return ParsedFields(
            fillUsernameId = fillUsername?.id,
            fillPasswordId = fillPassword?.id,
            saveUsernameId = saveUsername?.id,
            savePasswordId = savePassword?.id,
            webDomain = OriginMatcher.resolveWebDomain(webDomains),
            packageName = packageName,
            // Fill requests only identify fields; copy values from the selected SaveRequest.
            usernameValue = if (readValues) saveUsername?.node?.let(::textValueOf) else null,
            passwordValue = if (readValues) savePassword?.node?.let(::textValueOf) else null
        )
    }

    @Synchronized
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val generation = SessionManager.sessionGeneration
        val state = try {
            request.clientState?.takeIf {
                it.getString(SAVE_PROCESS_TOKEN) == processToken && it.getLong(SAVE_GENERATION, -1L) == generation
            }
        } catch (_: Exception) {
            null
        }
        if (state == null) {
            AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.FORM_CHANGED)
            callback.safeFailure("自动填充保存请求已失效，请重新触发保存")
            return
        }
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.FORM_REJECTED)
            callback.safeFailure("未收到有效的自动填充表单")
            return
        }
        val parsed = try {
            parseStructure(structure, readValues = true)
        } catch (_: Exception) {
            AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.FORM_REJECTED)
            callback.safeFailure("无法识别待保存的自动填充表单")
            return
        }
        val identifier = parsed.identifier
        val password = parsed.passwordValue
        if (parsed.packageName.isNullOrBlank() ||
            parsed.packageName == applicationContext.packageName ||
            identifier == null || password.isNullOrEmpty()
        ) {
            AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.FORM_REJECTED)
            callback.safeFailure("无法确认待保存项的目标或密码字段")
            return
        }
        val requestToken = try {
            state.takeIf {
                it.getString(SAVE_TARGET) == identifier &&
                    it.getString(SAVE_REQUESTER) == parsed.packageName &&
                    it.autofillId(SAVE_PASSWORD_ID) == parsed.savePasswordId &&
                    it.autofillId(SAVE_USERNAME_ID) == parsed.saveUsernameId
            }?.getString(SAVE_REQUEST_TOKEN)?.takeIf { it.length == 36 }
        } catch (_: Exception) {
            null
        }
        if (requestToken == null) {
            AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.FORM_CHANGED)
            callback.safeFailure("自动填充表单已变化，请重新触发保存")
            return
        }
        val capture = PendingAutofillSave.Capture(
            identifier = identifier,
            username = parsed.usernameValue.orEmpty(),
            password = password,
            requester = parsed.packageName
        )
        when (PendingAutofillSave.stage(capture, requestToken, generation)) {
            StageResult.DUPLICATE -> {
                AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.DUPLICATE)
                callback.safeFailure("此表单的保存请求已处理，请打开密码库核对")
                return
            }
            StageResult.REJECTED -> {
                AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.STAGING_FAILED)
                callback.safeFailure("无法安全暂存账号，请打开应用后重试")
                return
            }
            StageResult.QUEUED -> AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.STAGED)
        }

        // Pass no credentials in the intent. On API 28+ the Autofill framework can open this
        // continuation even if a direct service launch would be blocked.
        val continuation = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val sender = runCatching {
                PendingIntent.getActivity(
                    this, nextAuthenticationRequestCode.getAndIncrement(), continuation,
                    PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE
                ).intentSender
            }.getOrNull()
            if (sender != null) {
                runCatching { callback.onSuccess(sender) }
                // Some OEMs suppress this launch; the short-lived queue remains available in-app.
                Toast.makeText(this, "请在 5 分钟内打开密码库，确认保存位置", Toast.LENGTH_LONG).show()
            } else {
                callback.safeFailure("请手动打开密码库确认保存")
                Toast.makeText(this, "请手动打开密码库确认保存", Toast.LENGTH_LONG).show()
            }
        } else {
            runCatching { startActivity(continuation) }
            Toast.makeText(this, "请在 5 分钟内打开密码库，确认保存位置", Toast.LENGTH_LONG).show()
            // No continuation overload on API 26–27. Do not claim the vault was written.
            callback.safeFailure("账号暂未保存，请打开密码库确认保存")
        }
    }

    @Suppress("DEPRECATION")
    private fun Bundle.autofillId(key: String): AutofillId? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) getParcelable(key, AutofillId::class.java)
        else getParcelable(key)

    private fun FillCallback.safeSuccess(response: FillResponse?) {
        runCatching { onSuccess(response) }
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
            parsed.fillUsernameId,
            parsed.fillPasswordId,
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

    private fun passwordKind(node: AssistStructure.ViewNode, hints: List<String>): PasswordFieldKind {
        val surfaces = (hints + textSurfaces(node)).joinToString(" ")
        return when {
            listOf("confirm", "confirmation", "repeat", "reenter", "verify", "确认", "重复", "再次").any {
                surfaces.contains(it)
            } -> PasswordFieldKind.CONFIRMATION
            listOf("newpassword", "new_password", "new-password", "new password", "新密码").any {
                surfaces.contains(it)
            } -> PasswordFieldKind.NEW
            listOf("oldpassword", "old_password", "old-password", "old password", "旧密码").any {
                surfaces.contains(it)
            } -> PasswordFieldKind.OLD
            listOf("current", "当前密码").any { surfaces.contains(it) } -> PasswordFieldKind.CURRENT
            else -> PasswordFieldKind.LOGIN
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

package com.offlinevault.autofill

import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.service.autofill.Dataset
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.offlinevault.OfflineVaultApp
import com.offlinevault.R
import com.offlinevault.data.repository.AutofillAccount
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.ui.components.SectionCard
import com.offlinevault.ui.theme.OfflineVaultTheme
import com.offlinevault.utils.ClipboardHelper
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

private data class AutofillCandidate(
    val item: AutofillAccount,
    val matchesTarget: Boolean,
    val vaultName: String
)

class AutofillSearchActivity : FragmentActivity() {

    private var backgroundedAt: Long = 0L
    private var autoLockJob: Job? = null
    private var authorizedGeneration: Long? = null

    // This activity can return an Autofill Dataset containing plaintext credentials. Keep the
    // timeout in memory so returning from background cannot race a coroutine/DataStore read and
    // allow a dataset to be selected after the configured lock deadline.
    @Volatile
    private var autoLockSeconds = 0
    private var returningDataset = false

    companion object {
        private const val EXTRA_USERNAME_ID = "autofill_username_id"
        private const val EXTRA_PASSWORD_ID = "autofill_password_id"
        private const val EXTRA_WEB_DOMAIN = "autofill_web_domain"
        private const val EXTRA_PACKAGE_NAME = "autofill_package_name"
        private const val EXTRA_SESSION_GENERATION = "autofill_session_generation"
        private const val EXTRA_PROCESS_TOKEN = "autofill_process_token"
        // A system PendingIntent can outlive the process; generations alone can repeat on restart.
        private val processToken = UUID.randomUUID().toString()

        fun buildIntent(
            context: Context,
            usernameId: android.view.autofill.AutofillId?,
            passwordId: android.view.autofill.AutofillId?,
            webDomain: String?,
            packageName: String?,
            generation: Long
        ): Intent = Intent(context, AutofillSearchActivity::class.java).apply {
            putExtra(EXTRA_WEB_DOMAIN, webDomain)
            putExtra(EXTRA_PACKAGE_NAME, packageName)
            putExtra(EXTRA_USERNAME_ID, usernameId)
            putExtra(EXTRA_PASSWORD_ID, passwordId)
            putExtra(EXTRA_SESSION_GENERATION, generation)
            putExtra(EXTRA_PROCESS_TOKEN, processToken)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        setResult(RESULT_CANCELED, Intent().putExtras(Bundle.EMPTY))

        val usernameId = intent.autofillIdExtra(EXTRA_USERNAME_ID)
        val passwordId = intent.autofillIdExtra(EXTRA_PASSWORD_ID)
        val webDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)
        val packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME)
        val requestGeneration = intent.getLongExtra(EXTRA_SESSION_GENERATION, -1)
        val targetLabel = OriginMatcher.targetLabel(webDomain, packageName)

        val requestIsCurrent = try {
            SessionManager.requireActiveSession(requestGeneration)
            true
        } catch (_: VaultLockedException) {
            false
        }
        if (!requestIsCurrent || intent.getStringExtra(EXTRA_PROCESS_TOKEN) != processToken ||
            (usernameId == null && passwordId == null)
        ) {
            finish()
            return
        }
        authorizedGeneration = requestGeneration

        val app = application as OfflineVaultApp
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.container.securityPreferences.autoLockSecondsFlow.collect {
                    autoLockSeconds = it
                }
            }
        }
        val loadingState = mutableStateOf(true)
        val errorState = mutableStateOf<String?>(null)
        val itemsState = mutableStateOf<List<AutofillCandidate>>(emptyList())
        var candidatesGeneration: Long? = null
        val pickInProgress = mutableStateOf(false)
        var loadJob: Job? = null
        val allCandidatesLoaded = mutableStateOf(false)

        fun cancelForLockedSession() {
            // This screen contains account metadata. Drop the Compose state before
            // finishing so a lock/background transition never leaves a stale frame or an in-memory
            // candidate list behind while the activity is being torn down.
            loadingState.value = false
            errorState.value = null
            allCandidatesLoaded.value = false
            itemsState.value = emptyList()
            candidatesGeneration = null
            loadJob?.cancel()
            setResult(RESULT_CANCELED, Intent().putExtras(Bundle.EMPTY))
            finish()
        }

        // MainActivity's lifecycle is not active while this authentication activity is on top.
        // Observe the session here as well so an explicit lock, screen-off lock or memory-pressure
        // lock immediately closes the manual picker and clears its decrypted candidates.
        lifecycleScope.launch {
            SessionManager.activeGeneration.collect { generation ->
                if (generation != requestGeneration && !returningDataset) cancelForLockedSession()
            }
        }

        fun matchesCurrentTarget(url: String): Boolean =
            OriginMatcher.matchesRequest(url, webDomain, packageName)

        fun loadCandidates(includeAll: Boolean, force: Boolean = false) {
            if (!force && includeAll && allCandidatesLoaded.value) return
            loadJob?.cancel()
            loadingState.value = true
            errorState.value = null
            loadJob = lifecycleScope.launch {
                val expectedGeneration = try {
                    SessionManager.requireActiveSession(requestGeneration)
                    requestGeneration
                } catch (_: VaultLockedException) {
                    cancelForLockedSession()
                    return@launch
                }
                val result = withContext(Dispatchers.IO) {
                    try {
                        val accounts = app.container.passwordRepository
                            .autofillAccounts { includeAll || matchesCurrentTarget(it) }
                        val vaults = if (accounts.isEmpty()) emptyList() else app.container.vaultRepository.allOnce()
                        val duplicateNames = vaults.groupingBy { it.name }.eachCount()
                        val labels = vaults.associate { vault ->
                            vault.id to if ((duplicateNames[vault.name] ?: 0) > 1) {
                                "${vault.name} · ${vault.id.take(8)}"
                            } else vault.name
                        }
                        accounts.map { item ->
                            AutofillCandidate(
                                item = item,
                                matchesTarget = !includeAll || matchesCurrentTarget(item.url),
                                vaultName = labels[item.vaultId].orEmpty()
                            )
                        }
                            .sortedByDescending { it.matchesTarget }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        null
                    }
                }
                val published = try {
                    // Do not let a result decrypted under a previous session appear after a fast
                    // lock/unlock transition. State publication is inside the gate as well.
                    SessionManager.withActiveSessionNow(expectedGeneration) {
                        if (isFinishing || isDestroyed) {
                            false
                        } else {
                            loadingState.value = false
                            if (result == null) {
                                AutofillDiagnostics.recordPicker(AutofillDiagnostics.Picker.READ_FAILED)
                                errorState.value = "无法读取密码库"
                            } else {
                                if (!includeAll) {
                                    AutofillDiagnostics.recordPicker(
                                        when (result.size) {
                                            0 -> AutofillDiagnostics.Picker.NO_EXACT_RESULT
                                            1 -> AutofillDiagnostics.Picker.EXACT_RESULT_AVAILABLE
                                            else -> AutofillDiagnostics.Picker.MULTIPLE_EXACT_RESULTS
                                        }
                                    )
                                }
                                itemsState.value = result
                                candidatesGeneration = expectedGeneration
                                if (includeAll) allCandidatesLoaded.value = true
                            }
                            true
                        }
                    }
                } catch (_: Exception) {
                    false
                }
                if (!published) {
                    cancelForLockedSession()
                }
            }
        }
        loadCandidates(includeAll = false)

        setContent {
            OfflineVaultTheme {
                AutofillSearchScreen(
                    targetLabel = targetLabel,
                    loading = loadingState.value,
                    pickInProgress = pickInProgress.value,
                    error = errorState.value,
                    candidates = itemsState.value,
                    allCandidatesLoaded = allCandidatesLoaded.value,
                    isWebTarget = !webDomain.isNullOrBlank(),
                    onRequestAllCandidates = { loadCandidates(includeAll = true) },
                    onRetry = { includeAll -> loadCandidates(includeAll, force = true) },
                    onBack = { finish() },
                    onPick = { item ->
                        if (pickInProgress.value || returningDataset) return@AutofillSearchScreen
                        pickInProgress.value = true
                        lifecycleScope.launch {
                            val committed = try {
                                // The Dataset contains plaintext. Keep dataset construction and the
                                // platform handoff in one active-session operation so lock() cannot
                                // invalidate the session between a last check and setResult().
                                val expectedGeneration = candidatesGeneration
                                    ?: throw VaultLockedException("No active candidates")
                                val password = withContext(Dispatchers.IO) {
                                    app.container.passwordRepository.getAutofillPassword(item, expectedGeneration)
                                }
                                SessionManager.withActiveSessionNow(expectedGeneration) {
                                    if (isFinishing || isDestroyed ||
                                        !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
                                    ) {
                                        false
                                    } else if (password == null) {
                                        errorState.value = "此项目已更改或删除，请刷新列表。"
                                        true
                                    } else {
                                        val dataset = buildResultDataset(
                                            item,
                                            password,
                                            usernameId,
                                            passwordId,
                                            targetLabel
                                        )
                                        val resultIntent = Intent().putExtra(
                                            AutofillManager.EXTRA_AUTHENTICATION_RESULT,
                                            dataset
                                        )
                                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                            resultIntent.putExtra(
                                                AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET,
                                                true
                                            )
                                        }
                                        SessionManager.requireActiveSession(expectedGeneration)
                                        setResult(RESULT_OK, resultIntent)
                                        returningDataset = true
                                        finish()
                                        true
                                    }
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: Exception) {
                                false
                            } finally {
                                pickInProgress.value = false
                            }
                            if (!committed) {
                                cancelForLockedSession()
                            }
                        }
                    }
                )
            }
        }
    }

    override fun onStop() {
        super.onStop()
        if (isChangingConfigurations) {
            backgroundedAt = 0L
            return
        }
        backgroundedAt = SystemClock.elapsedRealtime()
        authorizedGeneration?.let(::scheduleAutoLock)
    }

    override fun onStart() {
        super.onStart()
        autoLockJob?.cancel()
        autoLockJob = null
        val generation = authorizedGeneration ?: return
        if (backgroundedAt == 0L) return
        val seconds = autoLockSeconds
        if (seconds == 0 || SystemClock.elapsedRealtime() - backgroundedAt >= seconds * 1000L) {
            SessionManager.runForGeneration(generation, SessionManager::lock)
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && SessionManager.isUnlocked) {
            ClipboardHelper.restorePendingSensitiveClear(applicationContext)
        }
    }

    private fun scheduleAutoLock(generation: Long) {
        autoLockJob?.cancel()
        val seconds = autoLockSeconds
        if (seconds <= 0) {
            SessionManager.runForGeneration(generation, SessionManager::lock)
            return
        }
        autoLockJob = lifecycleScope.launch {
            delay(seconds * 1000L)
            SessionManager.runForGeneration(generation, SessionManager::lock)
        }
    }

    private fun buildResultDataset(
        item: AutofillAccount,
        password: String,
        usernameId: AutofillId?,
        passwordId: AutofillId?,
        targetLabel: String
    ): Dataset {
        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, item.title.ifEmpty { "离线密码库" })
            setTextViewText(
                R.id.autofill_subtitle,
                listOf(item.username.ifEmpty { item.url }, "当前：$targetLabel")
                    .filter { it.isNotBlank() }
                    .joinToString(" · ")
            )
        }
        return Dataset.Builder(presentation).apply {
            usernameId?.let { setValue(it, AutofillValue.forText(item.username)) }
            passwordId?.let { setValue(it, AutofillValue.forText(password)) }
        }.build()
    }

    @Suppress("DEPRECATION")
    private fun Intent.autofillIdExtra(key: String): AutofillId? =
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                getParcelableExtra(key, AutofillId::class.java)
            } else {
                getParcelableExtra(key)
            }
        }.getOrNull()
}

@Composable
@OptIn(ExperimentalMaterial3Api::class)
private fun AutofillSearchScreen(
    targetLabel: String,
    loading: Boolean,
    pickInProgress: Boolean,
    error: String?,
    candidates: List<AutofillCandidate>,
    allCandidatesLoaded: Boolean,
    isWebTarget: Boolean,
    onRequestAllCandidates: () -> Unit,
    onRetry: (Boolean) -> Unit,
    onBack: () -> Unit,
    onPick: (AutofillAccount) -> Unit
) {
    var query by remember { mutableStateOf("") }
    var showAll by remember { mutableStateOf(false) }
    var showAllConfirmation by remember { mutableStateOf(false) }
    var pendingCandidate by remember { mutableStateOf<AutofillCandidate?>(null) }
    val filtered = remember(query, candidates, showAll, allCandidatesLoaded) {
        val visibleCandidates = if (showAll && allCandidatesLoaded) candidates else candidates.filter { it.matchesTarget }
        val keyword = query.trim()
        if (keyword.isBlank()) visibleCandidates
        else visibleCandidates.filter { candidate ->
            val item = candidate.item
            item.title.contains(keyword, ignoreCase = true) ||
                item.username.contains(keyword, ignoreCase = true) ||
                item.url.contains(keyword, ignoreCase = true) ||
                candidate.vaultName.contains(keyword, ignoreCase = true)
        }
    }

    Scaffold(
        containerColor = androidx.compose.ui.graphics.Color.Transparent,
        topBar = {
            TopAppBar(
                title = { Text("自动填充手动搜索", fontWeight = FontWeight.Bold) },
                actions = { TextButton(onClick = onBack) { Text("关闭") } },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = androidx.compose.ui.graphics.Color.Transparent,
                    titleContentColor = MaterialTheme.colorScheme.onBackground
                )
            )
        }
    ) { padding ->
        if (loading) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
            }
            return@Scaffold
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding)
                .imePadding(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "当前目标：$targetLabel",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        if (showAll) "正在显示全部项目。请在填充前确认目标可信。"
                        else "仅显示与当前网站或应用精确匹配的账号。",
                        style = MaterialTheme.typography.bodySmall,
                        color = if (showAll) MaterialTheme.colorScheme.error
                        else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (!showAll) {
                        TextButton(onClick = { showAllConfirmation = true }) {
                            Text("手动查看其他密码库项目")
                        }
                    }
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        label = { Text("搜索项目、账号、网址或密码库") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = MaterialTheme.colorScheme.primary,
                            unfocusedBorderColor = MaterialTheme.colorScheme.outline
                        )
                    )
                }
            }
            when {
                error != null -> item {
                    Column {
                        Text(error, color = MaterialTheme.colorScheme.error)
                        TextButton(onClick = { onRetry(showAll) }) { Text("刷新列表") }
                    }
                }

                filtered.isEmpty() -> item {
                    Text(
                        if (showAll) "没有匹配的密码项" else "没有与当前目标匹配的密码项",
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                else -> items(filtered, key = { it.item.id }) { candidate ->
                    val item = candidate.item
                    SectionCard {
                        Column(
                            Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !pickInProgress) { pendingCandidate = candidate }
                                .padding(vertical = 8.dp)
                        ) {
                            Text(item.title.ifEmpty { "未命名项目" }, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                            Text(
                                listOf(item.username, item.url)
                                    .filter { it.isNotBlank() }
                                    .distinct()
                                    .joinToString(" · "),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (candidate.vaultName.isNotBlank()) {
                                Text(
                                    "密码库：${candidate.vaultName}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAllConfirmation) {
        AlertDialog(
            onDismissRequest = { showAllConfirmation = false },
            title = { Text("查看全部项目？") },
            text = { Text("当前网站或应用的身份由系统自动填充框架提供，无法由本应用独立验证。只应在确认目标可信时手动选择其他项目。") },
            confirmButton = {
                TextButton(onClick = {
                    showAllConfirmation = false
                    showAll = true
                    onRequestAllCandidates()
                }) { Text("继续查看") }
            },
            dismissButton = { TextButton(onClick = { showAllConfirmation = false }) { Text("取消") } }
        )
    }

    pendingCandidate?.let { candidate ->
        AlertDialog(
            onDismissRequest = { pendingCandidate = null },
            title = { Text("确认填充到当前目标？") },
            text = {
                Text(
                    buildString {
                        append("项目：${candidate.item.title.ifBlank { "未命名项目" }}\n")
                        if (candidate.vaultName.isNotBlank()) append("密码库：${candidate.vaultName}\n")
                        append("目标：$targetLabel\n")
                        if (!candidate.matchesTarget) append("此项目与目标不匹配。\n")
                        if (isWebTarget) append("域名由请求应用报告，请确认网页和请求应用均可信。")
                        else append("仅凭包名无法验证应用签名，请确认当前应用可信。")
                    }
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    pendingCandidate = null
                    onPick(candidate.item)
                }) { Text("确认填充") }
            },
            dismissButton = { TextButton(onClick = { pendingCandidate = null }) { Text("取消") } }
        )
    }
}

package com.offlinevault.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.offlinevault.BuildConfig
import com.offlinevault.R
import com.offlinevault.autofill.AutofillDiagnostics
import com.offlinevault.data.backup.BackupManager
import com.offlinevault.data.backup.ImportResult
import com.offlinevault.security.MnemonicManager
import com.offlinevault.security.PasswordStrengthChecker
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.ui.components.BackupImportSource
import com.offlinevault.ui.components.ImportPreviewState
import com.offlinevault.ui.components.ImportReview
import com.offlinevault.ui.components.ImportReviewCache
import com.offlinevault.ui.components.ImportReviewDialog
import com.offlinevault.ui.components.PasswordVisualField
import com.offlinevault.ui.components.SectionCard
import com.offlinevault.ui.components.SecureWindowEffect
import com.offlinevault.ui.components.VaultTextField
import com.offlinevault.ui.components.rememberBackupImportEntry
import com.offlinevault.utils.FileIo
import com.offlinevault.utils.FilePickerCompat
import com.offlinevault.utils.Formatters
import com.offlinevault.utils.ImportFormatDetector
import com.offlinevault.utils.toUserMessage
import com.offlinevault.viewmodel.SettingsViewModel
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SettingsScreen(
    viewModel: SettingsViewModel,
    sessionGeneration: Long,
    importReviewCache: ImportReviewCache,
    biometricAvailable: Boolean,
    onBack: () -> Unit,
    onEnableBiometric: (onDone: (Boolean) -> Unit) -> Unit,
    onOpenTrash: () -> Unit = {},
    onOpenHealth: () -> Unit = {}
) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val appName = stringResource(com.offlinevault.R.string.app_name)
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    val biometricEnabled by viewModel.biometricEnabled.collectAsStateWithLifecycle()
    val autoLock by viewModel.autoLockSeconds.collectAsStateWithLifecycle()
    val screenshotBlocked by viewModel.screenshotBlocked.collectAsStateWithLifecycle()
    val lockOnScreenOff by viewModel.lockOnScreenOff.collectAsStateWithLifecycle()
    val healthCheckEnabled by viewModel.healthCheckEnabled.collectAsStateWithLifecycle()
    val clipboardSeconds by viewModel.clipboardClearSeconds.collectAsStateWithLifecycle()
    val legacyAnswerPending by viewModel.legacyAnswerPending.collectAsStateWithLifecycle()
    val mnemonicEnabled by viewModel.mnemonicEnabled.collectAsStateWithLifecycle()
    val credentialType by viewModel.credentialType.collectAsStateWithLifecycle()
    val vaults by viewModel.vaults.collectAsStateWithLifecycle()
    val mnemonicManager = remember { MnemonicManager() }

    var importReview by remember(sessionGeneration) { mutableStateOf<ImportReview?>(null) }
    fun toast(msg: String) = scope.launch { snackbar.showSnackbar(msg) }
    fun showImportResult(result: ImportResult, forMigration: Boolean = false) {
        if (result.commitReceipt == null) toast(result.toUserMessage(resources))
        else importReview = importReviewCache.record(result, forMigration)
    }

    // ---- Dialog state ----
    var showAutoLock by remember { mutableStateOf(false) }
    var showClipboard by remember { mutableStateOf(false) }
    var showChangeMaster by remember { mutableStateOf(false) }
    var showMnemonicPasswordPrompt by remember { mutableStateOf(false) }
    var showDisableMnemonicPrompt by remember { mutableStateOf(false) }
    var showCsvWarning by remember { mutableStateOf(false) }
    var showAbout by remember { mutableStateOf(false) }
    var showMigration by remember { mutableStateOf(false) }
    var pendingMnemonicWords by remember { mutableStateOf<List<String>?>(null) }
    var pendingMnemonicError by remember { mutableStateOf<String?>(null) }
    var pendingMnemonicSaving by remember { mutableStateOf(false) }
    var verifyingMnemonicMaster by remember { mutableStateOf(false) }

    // A regenerated phrase is just as sensitive as the first-run phrase. Force screenshot
    // protection while it is visible even if the user disabled the general screen setting.
    SecureWindowEffect(enabled = pendingMnemonicWords != null)

    // Pending values across file picker round-trips.
    var pendingJsonBackup by remember { mutableStateOf<SettingsBackupExport?>(null) }
    var pendingCsvExport by remember { mutableStateOf<SettingsCsvExport?>(null) }
    var importPasswordPrompt by remember { mutableStateOf(false) }
    var pendingImportJson by remember { mutableStateOf<String?>(null) }
    var importForMigration by remember { mutableStateOf(false) }
    var pendingImportCsv by remember { mutableStateOf<String?>(null) }
    val importPreview = remember(sessionGeneration) { ImportPreviewState(sessionGeneration) }
    var csvImportTargetPick by remember { mutableStateOf(false) }
    var csvExportTargetPick by remember { mutableStateOf(false) }
    var askExportPassword by remember { mutableStateOf(false) }
    var csvFormatPick by remember { mutableStateOf(false) }
    // Chosen CSV export shape: true = slim browser-compatible (name,url,username,password).
    var pendingCsvSlim by remember { mutableStateOf(false) }

    // ---- File launchers ----
    val saveJsonLauncher = rememberLauncherForActivityResult(
        FilePickerCompat.LocalCreateDocument("application/json")
    ) { uri ->
        com.offlinevault.security.LockGuard.suppressNextBackground = false
        val backup = pendingJsonBackup
        pendingJsonBackup = null
        if (uri != null && backup != null && SessionManager.activeGeneration.value == backup.generation) {
            val json = backup.content
            val generation = backup.generation
            scope.launch {
                val ok = try {
                    FileIo.writeText(context, uri, json, generation)
                } catch (_: com.offlinevault.security.VaultLockedException) {
                    toast("密码库已锁定，请解锁后重新导出")
                    return@launch
                }
                if (!ok) {
                    toast("无法写入文件")
                    return@launch
                }
                // Provider completion is not proof of durable bytes; actual restore is a
                // separate verification. Compare the saved ciphertext without retaining keys.
                val checked = try {
                    FileIo.readText(context, uri, generation) == json
                } catch (_: com.offlinevault.security.VaultLockedException) {
                    false
                }
                if (checked) viewModel.recordBackupWritten()
                toast(resources.getString(if (checked) R.string.backup_file_verified else R.string.backup_file_unverified))
            }
        } else if (uri != null) {
            toast(if (backup == null) "导出状态已失效，请重新导出；所选文件可能为空" else "密码库已锁定，请解锁后重新导出")
        }
    }

    val saveCsvLauncher = rememberLauncherForActivityResult(
        FilePickerCompat.LocalCreateDocument("text/csv")
    ) { uri ->
        com.offlinevault.security.LockGuard.suppressNextBackground = false
        val export = pendingCsvExport
        pendingCsvExport = null
        if (uri != null && export != null && SessionManager.activeGeneration.value == export.generation) {
            val generation = export.generation
            scope.launch {
                val ok = try {
                    val result = viewModel.buildCsv(export.vaultId, export.slim, generation)
                    val csv = result.content
                    if (csv == null) {
                        result.errorMessage?.let(::toast)
                        return@launch
                    }
                    FileIo.writeText(context, uri, csv, generation, requireTruncatableFile = true)
                } catch (_: VaultLockedException) {
                    toast("导出中断：密码库已锁定。请核对并删除未完成的文件。")
                    return@launch
                }
                toast(if (ok) "CSV 已导出（包含明文密码）"
                else "无法安全写入 CSV。请核对并删除未完成的文件，改选本机文件夹或加密 JSON。")
            }
        } else if (uri != null) {
            toast(if (export == null) "导出状态已失效，请重新导出；所选文件可能为空" else "密码库已锁定，请解锁后重新导出")
        }
    }

    fun previewCsvImport(text: String, vaultId: String) {
        importPreview.prepare(
            submit = { strategy ->
                viewModel.importCsv(text, vaultId, sessionGeneration, strategy) { showImportResult(it) }
            },
            onError = { toast(it ?: "无法预览 CSV") }
        ) { publish ->
            viewModel.previewCsvImport(text, vaultId, sessionGeneration) { result ->
                publish(result.preview, result.errorMessage)
            }
        }
    }

    fun showImportOptions(text: String, kind: ImportFormatDetector.Kind, forMigration: Boolean) {
        if (kind == ImportFormatDetector.Kind.EMPTY) {
            toast("导入内容为空")
            return
        }
        if (kind == ImportFormatDetector.Kind.TOO_LARGE) {
            toast("导入内容超过 10 MB 限制")
            return
        }
        if (kind == ImportFormatDetector.Kind.CSV) {
            if (forMigration) {
                toast(resources.getString(R.string.backup_migration_encrypted_only))
                return
            }
            if (vaults.isEmpty()) {
                previewCsvImport(text, "")
            } else {
                pendingImportCsv = text
                csvImportTargetPick = true
            }
        } else {
            pendingImportJson = text
            importForMigration = forMigration
            importPasswordPrompt = true
        }
    }

    suspend fun handleImportText(text: String, sourceName: String, generation: Long, forMigration: Boolean = false) {
        val kind = withContext(Dispatchers.Default) { ImportFormatDetector.inspect(sourceName, text) }
        try {
            SessionManager.withActiveSessionNow(generation) { showImportOptions(text, kind, forMigration) }
        } catch (_: com.offlinevault.security.VaultLockedException) {
            toast("密码库已锁定，请解锁后重新导入")
        }
    }

    fun previewJsonImport(text: String, password: String, forMigration: Boolean) {
        importPreview.prepare(
            submit = { strategy ->
                viewModel.importJson(text, password, sessionGeneration, strategy) { result ->
                    showImportResult(result, forMigration)
                }
            },
            onError = { toast(it ?: "无法预览备份") }
        ) { publish ->
            viewModel.previewJsonImport(text, password, sessionGeneration) { result ->
                publish(result.preview, result.errorMessage)
            }
        }
    }

    val startImport = rememberBackupImportEntry(
        generation = sessionGeneration,
        canStart = {
            !viewModel.isImporting && importReview == null &&
                pendingImportJson == null && pendingImportCsv == null && !importPreview.hasRequest
        },
        pendingReview = viewModel::pendingImportReview,
        onReview = { importReview = importReviewCache.reopen(it) },
        onImportText = ::handleImportText,
        onMessage = { toast(it) }
    )

    fun launchCsvSave(vaultId: String) {
        if (pendingCsvExport != null || SessionManager.activeGeneration.value != sessionGeneration) return
        pendingCsvExport = SettingsCsvExport(vaultId, pendingCsvSlim, sessionGeneration)
        com.offlinevault.security.LockGuard.suppressNextBackground = true
        try {
            saveCsvLauncher.launch("offline-vault-export-${Formatters.fileStamp()}.csv")
        } catch (_: Exception) {
            com.offlinevault.security.LockGuard.suppressNextBackground = false
            pendingCsvExport = null
            toast("未找到可用的文件管理器，无法导出")
        }
    }

    // ---- Autofill enablement ----
    val autofillManager = remember { context.getSystemService(AutofillManager::class.java) }
    val autofillSupported = remember {
        runCatching { autofillManager?.isAutofillSupported == true }.getOrDefault(false)
    }
    var autofillServiceEnabled by remember {
        mutableStateOf(runCatching { autofillManager?.hasEnabledAutofillServices() == true }.getOrDefault(false))
    }
    val autofillDiagnostics by AutofillDiagnostics.state.collectAsStateWithLifecycle()
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        autofillServiceEnabled = runCatching { autofillManager?.hasEnabledAutofillServices() == true }.getOrDefault(false)
    }
    val autofillSettingsLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        com.offlinevault.security.LockGuard.suppressNextBackground = false
        autofillServiceEnabled =
            runCatching { autofillManager?.hasEnabledAutofillServices() == true }.getOrDefault(false)
    }
    fun openAutofillSettings() {
        com.offlinevault.security.LockGuard.suppressNextBackground = true
        // Try, in order: the autofill-service picker scoped to us, the generic autofill picker,
        // then this app's details page. Some ROMs throw SecurityException/RuntimeException (not
        // ActivityNotFoundException) for the autofill intents, so every attempt must catch broadly
        // or the app crashes when the system refuses the intent.
        val candidates = listOf(
            Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE)
                .setData(Uri.parse("package:${context.packageName}")),
            Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE),
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                .setData(Uri.parse("package:${context.packageName}"))
        )
        for (intent in candidates) {
            try {
                autofillSettingsLauncher.launch(intent)
                return
            } catch (_: Exception) {
                // Intent unsupported or blocked on this ROM — try the next one.
            }
        }
        com.offlinevault.security.LockGuard.suppressNextBackground = false
        toast("无法打开自动填充设置，请在系统设置中手动开启")
    }

    Scaffold(
        containerColor = androidx.compose.ui.graphics.Color.Transparent,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text("设置", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = androidx.compose.ui.graphics.Color.Transparent,
                    titleContentColor = MaterialTheme.colorScheme.onBackground
                )
            )
        }
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .wrapContentWidth()
                .widthIn(max = 720.dp)
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp)
        ) {
            SectionHeader("安全")
            SectionCard {
                Column {
                    if (biometricAvailable || biometricEnabled) {
                        ToggleSetting(
                            title = "指纹解锁",
                            subtitle = if (biometricAvailable) "使用生物识别解锁" else "当前不可用，仍可关闭",
                            checked = biometricEnabled,
                            onChange = { enabled ->
                                if (enabled) {
                                    onEnableBiometric { ok ->
                                        toast(if (ok) "已启用指纹解锁" else "无法启用指纹解锁")
                                    }
                                } else {
                                    viewModel.disableBiometric { ok ->
                                        toast(if (ok) "已关闭指纹解锁" else "无法关闭指纹解锁")
                                    }
                                }
                            }
                        )
                        SettingDivider()
                    }
                    ToggleSetting(
                        title = "禁止截屏和录屏",
                        subtitle = if (screenshotBlocked) "已开启，当前界面无法被捕获"
                        else "已关闭，允许截屏",
                        checked = screenshotBlocked,
                        onChange = {
                            viewModel.setScreenshotBlocked(it, sessionGeneration) { ok ->
                                toast(
                                    if (!ok) "设置失败"
                                    else if (it) "已禁止截屏和录屏"
                                    else "警告：当前允许截屏"
                                )
                            }
                        }
                    )
                    SettingDivider()
                    ClickSetting("自动锁定", autoLockLabel(autoLock)) { showAutoLock = true }
                    SettingDivider()
                    ToggleSetting(
                        title = "锁屏时立即锁定",
                        subtitle = "屏幕关闭后立刻锁定密码库，不等待自动锁定时间",
                        checked = lockOnScreenOff,
                        onChange = { enabled ->
                            viewModel.setLockOnScreenOff(enabled, sessionGeneration) { ok -> if (!ok) toast("设置失败") }
                        }
                    )
                    SettingDivider()
                    ClickSetting(
                        "自动清除剪贴板",
                        "${clipboardSeconds} 秒；后台清除可能延迟"
                    ) { showClipboard = true }
                    SettingDivider()
                    ClickSetting("修改${credentialType.noun}", credentialType.displayName) { showChangeMaster = true }
                    SettingDivider()
                    Column(Modifier.fillMaxWidth().padding(vertical = 12.dp)) {
                        Text("助记词与恢复", style = MaterialTheme.typography.bodyLarge)
                        if (legacyAnswerPending != false) {
                            Text(
                                if (legacyAnswerPending == true)
                                    "旧密保包装尚未移除，仍有离线猜测风险。请重新生成、离线备份并确认助记词；成功后将原子移除旧密保包装。仅修改主密码不会撤销它。"
                                else "旧恢复材料状态暂不可读取，不能确认是否已移除。",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                        Text(
                            if (mnemonicEnabled) "已启用 12 个助记词恢复，仅用于最终恢复"
                            else "未启用 12 个助记词恢复",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton(onClick = { showMnemonicPasswordPrompt = true }) {
                                Text(if (mnemonicEnabled) "重新生成" else "启用")
                            }
                            if (mnemonicEnabled) {
                                TextButton(onClick = { showDisableMnemonicPrompt = true }) {
                                    Text("关闭", color = MaterialTheme.colorScheme.error)
                                }
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(20.dp))
            SectionHeader("自动填充")
            SectionCard {
                Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    Text("在其他应用和网页中自动填充与保存账号密码", style = MaterialTheme.typography.bodyLarge)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        when {
                            !autofillSupported -> "当前设备不支持系统自动填充"
                            autofillServiceEnabled -> "已将本应用设为系统自动填充服务"
                            else -> "尚未启用：需在系统设置中将「$appName」设为自动填充服务后才能使用"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (autofillServiceEnabled || !autofillSupported)
                            MaterialTheme.colorScheme.onSurfaceVariant
                        else MaterialTheme.colorScheme.error
                    )
                    if (autofillSupported) {
                        Spacer(Modifier.height(8.dp))
                        TextButton(onClick = { openAutofillSettings() }) {
                            Text(if (autofillServiceEnabled) "重新打开系统设置" else "去系统设置开启")
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "开启步骤：点击上方按钮 → 选择 $appName → 返回本应用。若按钮打不开，请手动进入「系统设置 → 系统 → 语言和输入法 → 自动填充服务」选择 $appName。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "使用时，在浏览器或其他 App 的账号/密码输入框中点击，系统会显示 Offline Vault 的填充建议。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(12.dp))
                        Text(stringResource(R.string.autofill_diag_title), style = MaterialTheme.typography.titleSmall)
                        Text(
                            stringResource(R.string.autofill_diag_privacy),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        TextButton(onClick = { AutofillDiagnostics.setEnabled(!autofillDiagnostics.enabled) }) {
                            Text(stringResource(if (autofillDiagnostics.enabled) R.string.autofill_diag_stop else R.string.autofill_diag_start))
                        }
                        if (autofillDiagnostics.enabled) {
                            val pending = R.string.autofill_diag_not_observed
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(stringResource(R.string.autofill_diag_latest_fill, stringResource(autofillDiagnostics.fill?.label ?: pending)))
                                Text(stringResource(R.string.autofill_diag_latest_picker, stringResource(autofillDiagnostics.picker?.label ?: pending)))
                                Text(stringResource(R.string.autofill_diag_latest_save, stringResource(autofillDiagnostics.save?.label ?: pending)))
                            }
                            TextButton(onClick = AutofillDiagnostics::clear) { Text(stringResource(R.string.autofill_diag_clear)) }
                        }
                    }
                }
            }

            Spacer(Modifier.height(20.dp))
            SectionHeader("工具")
            SectionCard {
                Column {
                    ToggleSetting(
                        title = "密码安全体检",
                        subtitle = "检查弱密码、重复使用和长期未更新；关闭后不再显示",
                        checked = healthCheckEnabled,
                        onChange = { enabled ->
                            viewModel.setHealthCheckEnabled(enabled) { ok -> if (!ok) toast("设置失败") }
                        }
                    )
                    if (healthCheckEnabled) {
                        SettingDivider()
                        ClickSetting("查看体检报告", "弱密码、重复使用、长期未更新") { onOpenHealth() }
                    }
                    SettingDivider()
                    ClickSetting("回收站", "已删除的密码可在此恢复") { onOpenTrash() }
                }
            }

            Spacer(Modifier.height(20.dp))
            SectionHeader("备份与数据")
            SectionCard {
                Column {
                    ClickSetting("导出加密备份（JSON）", "推荐") { askExportPassword = true }
                    SettingDivider()
                    ClickSetting(
                        stringResource(R.string.backup_migration_title),
                        stringResource(R.string.backup_migration_subtitle)
                    ) { showMigration = true }
                    SettingDivider()
                    ClickSetting("高级：导出明文 CSV", "可能包含密码、恢复代码及 TOTP 密钥；优先使用加密 JSON") { showCsvWarning = true }
                    SettingDivider()
                    ClickSetting("导入（加密备份 / 浏览器 CSV）", "") {
                        startImport(BackupImportSource.DOCUMENTS, false)
                    }
                    SettingDivider()
                    ClickSetting(stringResource(R.string.backup_import_file_manager), "") {
                        startImport(BackupImportSource.FILE_MANAGER, false)
                    }
                    SettingDivider()
                    ClickSetting("粘贴导入 JSON/CSV", "文件选择器不可用时使用") {
                        startImport(BackupImportSource.PASTE, false)
                    }
                }
            }

            Spacer(Modifier.height(20.dp))
            SectionHeader("关于")
            SectionCard {
                Column {
                    ClickSetting("离线更新说明", "请通过受信任渠道获取并手动安装已签名 APK") {
                        toast("为保护隐私，应用不会联网检查或下载更新")
                    }
                    SettingDivider()
                    ClickSetting(
                        "关于离线密码库",
                        "版本 ${BuildConfig.VERSION_NAME} · 完全离线"
                    ) { showAbout = true }
                }
            }
            Spacer(Modifier.height(28.dp))
        }
    }

    // ---- Auto-lock dialog ----
    if (showAutoLock) {
        ChoiceDialog(
            title = "自动锁定",
            options = listOf(
                0 to "立即锁定",
                30 to "30 秒后",
                60 to "1 分钟后",
                300 to "5 分钟后",
                600 to "10 分钟后",
                1800 to "30 分钟后"
            ),
            selected = autoLock,
            onSelect = {
                viewModel.setAutoLockSeconds(it, sessionGeneration) { ok -> if (!ok) toast("设置失败") }
                showAutoLock = false
            },
            onDismiss = { showAutoLock = false }
        )
    }
    if (showClipboard) {
        ChoiceDialog(
            title = "自动清除剪贴板",
            options = listOf(10 to "10 秒", 20 to "20 秒", 30 to "30 秒", 60 to "60 秒"),
            selected = clipboardSeconds,
            onSelect = {
                viewModel.setClipboardSeconds(it, sessionGeneration) { ok -> if (!ok) toast("设置失败") }
                showClipboard = false
            },
            onDismiss = { showClipboard = false }
        )
    }

    // ---- Change master password ----
    if (showChangeMaster) {
        ChangeMasterDialog(
            credentialType = credentialType,
            onDismiss = { showChangeMaster = false },
            onConfirm = { old, new ->
                viewModel.changeMasterPassword(old, new) { ok, msg ->
                    if (ok) { showChangeMaster = false; toast("${credentialType.noun}已修改") }
                    else toast(msg ?: "操作失败")
                }
            }
        )
    }

    if (showMnemonicPasswordPrompt) {
        MasterPasswordDialog(
            title = if (mnemonicEnabled) "重新生成助记词" else "启用助记词恢复",
            message = if (mnemonicEnabled)
                "请输入当前主密码。确认并保存新助记词后，将替换旧助记词并移除旧密保包装。历史备份或已复制的旧包装不会随之撤销。"
            else
                "请输入当前主密码后生成新的 12 个助记词。确认保存后同时移除旧密保包装；助记词不会明文保存，只展示一次。",
            confirmLabel = "继续",
            credentialType = credentialType,
            onDismiss = { if (!verifyingMnemonicMaster) showMnemonicPasswordPrompt = false },
            onConfirm = { masterPassword ->
                if (!verifyingMnemonicMaster) {
                    verifyingMnemonicMaster = true
                    viewModel.authorizeMnemonicRecoveryUpdate(masterPassword) { ok, msg ->
                        verifyingMnemonicMaster = false
                        if (ok) {
                            pendingMnemonicWords = mnemonicManager.generateWords()
                            pendingMnemonicError = null
                            pendingMnemonicSaving = false
                            showMnemonicPasswordPrompt = false
                        } else {
                            toast(msg ?: "当前密码不正确")
                        }
                    }
                }
            }
        )
    }

    if (pendingMnemonicWords != null) {
        AlertDialog(
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            onDismissRequest = {
                if (!pendingMnemonicSaving) {
                    pendingMnemonicWords = null
                    pendingMnemonicError = null
                }
            },
            title = { Text(if (mnemonicEnabled) "重新生成助记词" else "启用助记词恢复") },
            text = {
                MnemonicConfirmationContent(
                    words = pendingMnemonicWords!!,
                    actionLabel = when {
                        pendingMnemonicSaving -> "正在启用…"
                        mnemonicEnabled -> "启用新助记词"
                        else -> "启用助记词恢复"
                    },
                    enabled = !pendingMnemonicSaving,
                    errorMessage = pendingMnemonicError,
                    onBack = {
                        if (!pendingMnemonicSaving) {
                            pendingMnemonicWords = null
                            pendingMnemonicError = null
                        }
                    },
                    onConfirm = {
                        val phrase = pendingMnemonicWords?.joinToString(" ")
                        if (phrase != null) {
                            val replacingExistingMnemonic = mnemonicEnabled
                            pendingMnemonicSaving = true
                            viewModel.updateMnemonicRecoveryForUnlockedSession(phrase) { ok, msg ->
                                pendingMnemonicSaving = false
                                if (ok) {
                                    pendingMnemonicWords = null
                                    pendingMnemonicError = null
                                    toast(
                                        if (replacingExistingMnemonic) "助记词已重新生成，旧助记词已失效"
                                        else "助记词恢复已启用"
                                    )
                                } else {
                                    pendingMnemonicError = "${msg ?: "操作失败"}；此助记词尚未启用"
                                }
                            }
                        }
                    }
                )
            },
            confirmButton = {},
            dismissButton = {}
        )
    }

    if (showDisableMnemonicPrompt) {
        MasterPasswordDialog(
            title = "关闭助记词恢复",
            message = "请输入当前主密码。关闭后将删除助记词恢复材料；忘记解锁凭据且无法使用指纹时将无法恢复。请先确认已有可用的加密备份及其密码。",
            confirmLabel = "关闭",
            credentialType = credentialType,
            onDismiss = { showDisableMnemonicPrompt = false },
            onConfirm = { masterPassword ->
                showDisableMnemonicPrompt = false
                viewModel.disableMnemonicRecovery(masterPassword) { ok, msg ->
                    toast(if (ok) "已关闭助记词恢复" else (msg ?: "操作失败"))
                }
            }
        )
    }

    if (showMigration) {
        AlertDialog(
            onDismissRequest = { showMigration = false },
            title = { Text(stringResource(R.string.backup_migration_title)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(stringResource(R.string.backup_migration_steps))
                    TextButton(onClick = { showMigration = false; askExportPassword = true }) {
                        Text(stringResource(R.string.backup_migration_source))
                    }
                    TextButton(onClick = { showMigration = false; startImport(BackupImportSource.DOCUMENTS, true) }) {
                        Text(stringResource(R.string.backup_migration_target))
                    }
                    TextButton(onClick = { showMigration = false; startImport(BackupImportSource.FILE_MANAGER, true) }) {
                        Text(stringResource(R.string.backup_import_file_manager))
                    }
                    TextButton(onClick = { showMigration = false; startImport(BackupImportSource.PASTE, true) }) {
                        Text(stringResource(R.string.backup_migration_paste_backup))
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showMigration = false }) { Text(stringResource(R.string.backup_migration_close)) } }
        )
    }

    importReview?.let { review ->
        ImportReviewDialog(
            review = review,
            onDismiss = { if (importReview === review) importReview = null },
            onReviewed = { receipt ->
                if (importReview === review) {
                    viewModel.confirmImportReviewed(receipt, sessionGeneration)
                    importReviewCache.forget(receipt)
                }
            }
        )
    }

    // ---- Export JSON: ask password ----
    if (askExportPassword) {
        BackupPasswordDialog(
            title = stringResource(R.string.backup_export_password_title),
            message = stringResource(R.string.backup_export_password_hint, BackupManager.MIN_BACKUP_PASSWORD_LENGTH),
            minimumLength = BackupManager.MIN_BACKUP_PASSWORD_LENGTH,
            onDismiss = { askExportPassword = false },
            onConfirm = { pw ->
                askExportPassword = false
                viewModel.buildEncryptedJsonBackup(pw, sessionGeneration) { result ->
                    val json = result.content
                    if (json == null) {
                        result.errorMessage?.let(::toast)
                        return@buildEncryptedJsonBackup
                    }
                    if (result.validated) {
                        toast("备份已通过校验，请选择保存位置")
                    }
                    if (pendingJsonBackup != null) return@buildEncryptedJsonBackup
                    pendingJsonBackup = SettingsBackupExport(json, sessionGeneration)
                    com.offlinevault.security.LockGuard.suppressNextBackground = true
                    try {
                        saveJsonLauncher.launch("offline-vault-backup-${Formatters.fileStamp()}.json")
                    } catch (_: Exception) {
                        com.offlinevault.security.LockGuard.suppressNextBackground = false
                        pendingJsonBackup = null
                        toast("未找到可用的文件管理器，无法保存备份")
                    }
                }
            }
        )
    }

    // ---- CSV warning then vault pick ----
    if (showCsvWarning) {
        AlertDialog(
            onDismissRequest = { showCsvWarning = false },
            icon = { Icon(Icons.Filled.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
            title = { Text("导出明文 CSV？") },
            text = {
                Text("CSV 是明文文件。完整格式还包含备注、安全字段和 TOTP 密钥。请优先使用加密 JSON，仅将 CSV 保存到可信的本机位置；如果中断，请核对并删除不完整的文件。")
            },
            confirmButton = {
                TextButton(onClick = {
                    showCsvWarning = false
                    if (vaults.isEmpty()) toast("没有可导出的密码库") else csvFormatPick = true
                }) { Text("我已了解，继续导出", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { showCsvWarning = false }) { Text("取消") } }
        )
    }

    // ---- CSV export: choose format ----
    if (csvFormatPick) {
        fun proceed(slim: Boolean) {
            pendingCsvSlim = slim
            csvFormatPick = false
            if (vaults.size == 1) launchCsvSave(vaults.first().id) else csvExportTargetPick = true
        }
        AlertDialog(
            onDismissRequest = { csvFormatPick = false },
            title = { Text("选择 CSV 格式") },
            text = {
                Column {
                    Row(
                        Modifier.fillMaxWidth().clickable { proceed(false) }.padding(vertical = 12.dp)
                    ) {
                        Column {
                            Text("完整格式", style = MaterialTheme.typography.bodyLarge)
                            Text(
                                stringResource(R.string.backup_full_csv_hint),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Row(
                        Modifier.fillMaxWidth().clickable { proceed(true) }.padding(vertical = 12.dp)
                    ) {
                        Column {
                            Text("浏览器精简格式", style = MaterialTheme.typography.bodyLarge)
                            Text(
                                "仅含名称、网址、账号和密码。无法无损导出时，请使用完整格式或加密 JSON。",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton(onClick = { csvFormatPick = false }) { Text("取消") } }
        )
    }

    // ---- CSV import target picker ----
    if (csvImportTargetPick) {
        VaultPickDialog(
            title = "导入到哪个密码库？",
            vaults = vaults.map { it.id to it.name },
            onPick = { id ->
                csvImportTargetPick = false
                val csv = pendingImportCsv
                pendingImportCsv = null
                if (csv != null) previewCsvImport(csv, id)
            },
            onDismiss = { csvImportTargetPick = false; pendingImportCsv = null }
        )
    }

    // ---- CSV export vault picker ----
    if (csvExportTargetPick) {
        VaultPickDialog(
            title = "导出哪个密码库？",
            vaults = vaults.map { it.id to it.name },
            onPick = { id ->
                csvExportTargetPick = false
                launchCsvSave(id)
            },
            onDismiss = { csvExportTargetPick = false }
        )
    }

    // ---- Import JSON: ask password ----
    if (importPasswordPrompt) {
        BackupPasswordDialog(
            title = stringResource(R.string.backup_restore_title),
            message = stringResource(R.string.backup_restore_password_hint),
            minimumLength = 1, // Legacy backups could use a nonempty password shorter than eight characters.
            onDismiss = { importPasswordPrompt = false; pendingImportJson = null; importForMigration = false },
            onConfirm = { pw ->
                importPasswordPrompt = false
                val json = pendingImportJson
                val forMigration = importForMigration
                pendingImportJson = null
                importForMigration = false
                if (json != null) previewJsonImport(json, pw, forMigration)
            }
        )
    }

    importPreview.Dialog()

    if (showAbout) {
        AlertDialog(
            onDismissRequest = { showAbout = false },
            title = { Text("离线密码库") },
            text = {
                Text(
                    "完全离线的密码管理器，不申请联网权限，不使用云端或服务器。\n\n" +
                        "密码库使用 AES-256-GCM 加密，数字密码或普通密码通过 " +
                        "PBKDF2-HMAC-SHA256 派生密钥。12 个助记词仅用于最终恢复，不可用于日常解锁。\n\n" +
                        "版本 ${BuildConfig.VERSION_NAME}。"
                )
            },
            confirmButton = { TextButton(onClick = { showAbout = false }) { Text("关闭") } }
        )
    }
}

private class SettingsCsvExport(val vaultId: String, val slim: Boolean, val generation: Long)
private class SettingsBackupExport(val content: String, val generation: Long)

private fun autoLockLabel(seconds: Int): String = when {
    seconds == 0 -> "立即锁定"
    seconds < 60 -> "$seconds 秒后"
    seconds % 60 == 0 -> "${seconds / 60} 分钟后"
    else -> "$seconds 秒后"
}

@Composable
private fun SectionHeader(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(start = 4.dp, bottom = 12.dp).semantics { heading() }
    )
}

@Composable
private fun ToggleSetting(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp)
            .toggleable(checked, role = Role.Switch, onValueChange = onChange)
            .padding(vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = null)
    }
}

@Composable
private fun ClickSetting(title: String, subtitle: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable(role = Role.Button, onClick = onClick).padding(vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            if (subtitle.isNotEmpty()) {
                Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SettingDivider() {
    androidx.compose.material3.HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
}

@Composable
private fun ChoiceDialog(
    title: String,
    options: List<Pair<Int, String>>,
    selected: Int,
    onSelect: (Int) -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()).selectableGroup()) {
                options.forEach { (value, label) ->
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp)
                            .selectable(selected = selected == value, role = Role.RadioButton, onClick = { onSelect(value) })
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(selected = selected == value, onClick = null)
                        Spacer(Modifier.width(12.dp))
                        Text(label)
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("关闭") } }
    )
}

@Composable
private fun VaultPickDialog(
    title: String,
    vaults: List<Pair<String, String>>,
    onPick: (String) -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                vaults.forEach { (id, name) ->
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp)
                            .clickable(role = Role.Button) { onPick(id) }.padding(vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) { Text(name, style = MaterialTheme.typography.bodyLarge) }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("取消") } }
    )
}

@Composable
private fun ChangeMasterDialog(
    credentialType: com.offlinevault.security.CredentialType,
    onDismiss: () -> Unit,
    onConfirm: (String, String) -> Unit
) {
    var old by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val strength = PasswordStrengthChecker.evaluate(new)
    val keyboardType = if (credentialType.isNumeric)
        androidx.compose.ui.text.input.KeyboardType.NumberPassword
    else androidx.compose.ui.text.input.KeyboardType.Password

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("修改${credentialType.noun}") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                PasswordVisualField(value = old, onValueChange = { old = credentialType.sanitize(it) }, label = "当前${credentialType.noun}", revealed = false, keyboardType = keyboardType)
                Spacer(Modifier.height(10.dp))
                PasswordVisualField(value = new, onValueChange = { new = credentialType.sanitize(it) }, label = "新${credentialType.displayName}", revealed = false, keyboardType = keyboardType)
                if (credentialType == com.offlinevault.security.CredentialType.PASSWORD) {
                    Spacer(Modifier.height(8.dp))
                    com.offlinevault.ui.components.StrengthMeter(score = strength.score, level = strength.level)
                }
                Spacer(Modifier.height(10.dp))
                PasswordVisualField(value = confirm, onValueChange = { confirm = credentialType.sanitize(it) }, label = "确认${credentialType.noun}", revealed = false, keyboardType = keyboardType)
                if (error != null) {
                    Spacer(Modifier.height(8.dp))
                    Text(error!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                error = when {
                    !credentialType.isValid(new) ->
                        if (credentialType.isNumeric) "请输入${credentialType.minLength}位数字密码"
                        else "密码至少需要${credentialType.minLength}个字符"
                    new != confirm -> "两次输入的${credentialType.noun}不一致"
                    else -> null
                }
                if (error == null) onConfirm(old, new)
            }) { Text("修改") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } }
    )
}

@Composable
private fun BackupPasswordDialog(
    title: String,
    message: String,
    minimumLength: Int,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var password by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    message,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(12.dp))
                PasswordVisualField(value = password, onValueChange = { password = it }, label = stringResource(R.string.backup_export_password_title), revealed = false)
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    if (password.length >= minimumLength) {
                        onConfirm(password)
                    }
                },
                enabled = password.length >= minimumLength
            ) {
                Text(stringResource(R.string.backup_continue))
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.backup_cancel)) } }
    )
}

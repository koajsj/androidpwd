package com.offlinevault.ui.screens

import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import com.offlinevault.R
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.Lifecycle
import com.offlinevault.data.preferences.SecurityPreferences
import com.offlinevault.security.PasswordStrengthChecker
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.ui.components.SectionCard
import com.offlinevault.ui.components.StrengthMeter
import com.offlinevault.ui.components.SectionHeading
import com.offlinevault.ui.components.CustomFieldDetails
import com.offlinevault.utils.ClipboardHelper
import com.offlinevault.utils.Formatters
import com.offlinevault.viewmodel.PasswordDetailViewModel
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PasswordDetailScreen(
    viewModel: PasswordDetailViewModel,
    passwordId: String,
    clipboardSeconds: Int,
    onBack: () -> Unit,
    onEdit: () -> Unit
) {
    LaunchedEffect(passwordId) { viewModel.load(passwordId) }
    val item by viewModel.item.collectAsStateWithLifecycle()
    val error by viewModel.error.collectAsStateWithLifecycle()
    val historyCount by viewModel.historyCount.collectAsStateWithLifecycle()
    val history by viewModel.history.collectAsStateWithLifecycle()
    val historyLoading by viewModel.historyLoading.collectAsStateWithLifecycle()
    val historyReadFailed by viewModel.historyReadFailed.collectAsStateWithLifecycle()
    val historyUpdating by viewModel.historyUpdating.collectAsStateWithLifecycle()
    val historyKeep by viewModel.historyKeep.collectAsStateWithLifecycle()

    val context = LocalContext.current
    val generation = remember(passwordId) { SessionManager.sessionGeneration }
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var reveal by remember(passwordId) { mutableStateOf(false) }
    var revealNote by remember(passwordId) { mutableStateOf(false) }
    var revealedHistoryId by remember(passwordId) { mutableStateOf<String?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }
    var showHistory by remember(passwordId) { mutableStateOf(false) }
    var showHistorySettings by remember(passwordId) { mutableStateOf(false) }
    var restoreHistoryId by remember(passwordId) { mutableStateOf<String?>(null) }
    var historyMessage by remember(passwordId) { mutableStateOf<String?>(null) }

    fun closeHistory() {
        showHistory = false
        showHistorySettings = false
        restoreHistoryId = null
        revealedHistoryId = null
        historyMessage = null
        viewModel.clearHistory()
    }

    DisposableEffect(viewModel, passwordId) {
        onDispose { viewModel.clearHistory() }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) {
        reveal = false
        revealNote = false
        closeHistory()
    }

    fun toast(message: String) = scope.launch { snackbar.showSnackbar(message) }

    fun copySensitive(label: String, value: String, successMessage: String) {
        val copied = try {
            SessionManager.withActiveSessionNow(generation) {
                ClipboardHelper.copySensitive(context, label, value, clipboardSeconds)
            }
        } catch (_: VaultLockedException) {
            return
        }
        toast(if (copied) successMessage else "复制失败，请重试")
    }

    Scaffold(
        containerColor = androidx.compose.ui.graphics.Color.Transparent,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text("详情", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    IconButton(onClick = onEdit, enabled = item != null) {
                        Icon(Icons.Filled.Edit, contentDescription = "编辑")
                    }
                    IconButton(onClick = { confirmDelete = true }, enabled = item != null) {
                        Icon(Icons.Filled.Delete, contentDescription = "删除", tint = MaterialTheme.colorScheme.error)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = androidx.compose.ui.graphics.Color.Transparent,
                    titleContentColor = MaterialTheme.colorScheme.onBackground
                )
            )
        }
    ) { padding ->
        val current = item
        if (current == null) {
            if (error != null) {
                Box(
                    Modifier.fillMaxSize().padding(padding).padding(24.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(error!!, color = MaterialTheme.colorScheme.error)
                        TextButton(onClick = onBack) { Text("返回列表") }
                    }
                }
            } else {
                Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
            }
            return@Scaffold
        }
        val hasPassword = current.password.isNotEmpty()
        val strength = remember(current.password) {
            if (hasPassword) PasswordStrengthChecker.evaluate(current.password) else null
        }

        Column(
            Modifier
                .fillMaxSize()
                .wrapContentWidth()
                .widthIn(max = 720.dp)
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp)
        ) {
            Text(current.title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(8.dp))
            Text("更新于 ${Formatters.fullDate(current.updatedAt)}", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(24.dp))
            SectionHeading("登录凭据")

            SectionCard {
                Column {
                    FieldRow(
                        label = "用户名",
                        value = current.username.ifEmpty { "—" },
                        onCopy = if (current.username.isNotEmpty()) {
                            {
                                copySensitive("用户名", current.username, "用户名已复制")
                            }
                        } else null
                    )
                    Divider()
                    // Password with reveal + copy.
                    Row(
                        Modifier.fillMaxWidth().padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("密码", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(2.dp))
                            // Do not animate a secret out of the composition: a crossfade keeps
                            // the plaintext branch alive briefly after the user hides it.
                            Text(
                                when {
                                    !hasPassword -> "未设置密码"
                                    reveal -> current.password
                                    else -> "••••••••••••"
                                },
                                style = MaterialTheme.typography.titleMedium,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        IconButton(onClick = { reveal = !reveal }, enabled = hasPassword) {
                            Icon(
                                if (reveal) ImageVector.vectorResource(R.drawable.ic_visibility_off) else ImageVector.vectorResource(R.drawable.ic_visibility),
                                contentDescription = if (reveal) "隐藏密码" else "显示密码",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        IconButton(onClick = {
                            copySensitive("密码", current.password, "密码已复制，后台清除可能延迟")
                        }, enabled = hasPassword) {
                            Icon(ImageVector.vectorResource(R.drawable.ic_content_copy), contentDescription = "复制密码", tint = MaterialTheme.colorScheme.primary)
                        }
                    }
                    if (strength != null) {
                        Spacer(Modifier.height(4.dp))
                        StrengthMeter(score = strength.score, level = strength.level)
                    }
                    val firstStrengthWarning = strength?.warnings?.firstOrNull()
                    if (firstStrengthWarning != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            firstStrengthWarning,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            if (current.url.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                SectionCard {
                    FieldRow(
                        label = "网站",
                        value = current.url,
                        onCopy = {
                            copySensitive("网址", current.url, "网址已复制")
                        }
                    )
                }
            }

            if (current.tags.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                SectionCard {
                    Column {
                        Text("标签", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(4.dp))
                        Text(current.tags.joinToString(", "), style = MaterialTheme.typography.bodyLarge)
                    }
                }
            }

            if (current.note.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                SectionCard {
                    Column {
                        Text("备注", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(4.dp))
                        Text(if (revealNote) current.note else "••••••••", style = MaterialTheme.typography.bodyLarge)
                        TextButton(onClick = { revealNote = !revealNote }) { Text(if (revealNote) "隐藏备注" else "显示备注") }
                    }
                }
            }

            if (current.customFields.isNotEmpty()) {
                Spacer(Modifier.height(24.dp))
                SectionHeading("安全字段")
                CustomFieldDetails(current.customFields) { message -> toast(message) }
            }

            Spacer(Modifier.height(12.dp))
            SectionCard {
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !historyUpdating) {
                            revealedHistoryId = null
                            viewModel.loadHistory()
                            showHistory = true
                        }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(stringResource(R.string.history_title), style = MaterialTheme.typography.bodyLarge)
                        Text(
                            stringResource(R.string.history_summary, historyCount),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Icon(
                        Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }

    if (showHistory && item != null) {
        val restoreFailed = stringResource(R.string.history_restore_failed)
        val restored = stringResource(R.string.history_restored)
        val alreadyCurrent = stringResource(R.string.history_already_current)
        val policyFailed = stringResource(R.string.history_policy_failed)
        val askedId = restoreHistoryId
        val historyTitle = stringResource(R.string.history_title)
        val copied = stringResource(R.string.history_copied)
        AlertDialog(
            onDismissRequest = {
                if (!historyUpdating) when {
                    askedId != null -> restoreHistoryId = null
                    showHistorySettings -> showHistorySettings = false
                    else -> closeHistory()
                }
            },
            title = {
                Text(when {
                    askedId != null -> stringResource(R.string.history_confirm_title)
                    showHistorySettings -> stringResource(R.string.history_policy)
                    else -> historyTitle
                })
            },
            text = {
                LazyColumn(Modifier.heightIn(max = 360.dp)) {
                    when {
                        askedId != null -> item {
                            Text(stringResource(R.string.history_confirm_body))
                        }
                        showHistorySettings -> {
                            item { Text(stringResource(R.string.history_policy_explanation)) }
                            items(SecurityPreferences.PASSWORD_HISTORY_KEEP_OPTIONS) { limit ->
                                androidx.compose.material3.FilterChip(
                                    selected = limit == historyKeep,
                                    onClick = {
                                        historyMessage = null
                                        viewModel.changeHistoryKeep(limit) { changed, _ ->
                                            if (changed == true) showHistorySettings = false
                                            else historyMessage = policyFailed
                                        }
                                    },
                                    enabled = !historyUpdating,
                                    label = { Text(stringResource(R.string.history_policy_count, limit)) }
                                )
                            }
                        }
                        else -> {
                            item {
                                TextButton(onClick = {
                                    revealedHistoryId = null
                                    historyMessage = null
                                    showHistorySettings = true
                                }, enabled = !historyUpdating) {
                                    Text(
                                        historyKeep?.let { stringResource(R.string.history_policy_current, it) }
                                            ?: stringResource(R.string.history_policy)
                                    )
                                }
                            }
                            if (historyLoading) item { CircularProgressIndicator() }
                            else if (historyReadFailed || history.size < historyCount) {
                                item { Text(stringResource(R.string.history_read_failed)) }
                            } else if (history.isEmpty()) item {
                                Text(stringResource(R.string.history_empty))
                            }
                            items(history, key = { it.id }) { entry ->
                                val visible = revealedHistoryId == entry.id
                                Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Column(Modifier.weight(1f)) {
                                            Text(
                                                if (visible) entry.password else "••••••••••••",
                                                style = MaterialTheme.typography.titleMedium,
                                                fontFamily = FontFamily.Monospace
                                            )
                                            Text(
                                                android.text.format.DateUtils.formatDateTime(
                                                    context, entry.changedAt,
                                                    android.text.format.DateUtils.FORMAT_SHOW_DATE or
                                                        android.text.format.DateUtils.FORMAT_SHOW_YEAR or
                                                        android.text.format.DateUtils.FORMAT_SHOW_TIME
                                                ),
                                                style = MaterialTheme.typography.labelMedium,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        IconButton(onClick = {
                                            revealedHistoryId = if (visible) null else entry.id
                                        }, enabled = !historyUpdating) {
                                            Icon(
                                                ImageVector.vectorResource(
                                                    if (visible) R.drawable.ic_visibility_off else R.drawable.ic_visibility
                                                ),
                                                contentDescription = stringResource(
                                                    if (visible) R.string.history_hide else R.string.history_reveal
                                                )
                                            )
                                        }
                                        IconButton(onClick = {
                                            copySensitive(historyTitle, entry.password, copied)
                                        }, enabled = !historyUpdating) {
                                            Icon(
                                                ImageVector.vectorResource(R.drawable.ic_content_copy),
                                                contentDescription = stringResource(R.string.history_copy)
                                            )
                                        }
                                    }
                                    TextButton(
                                        modifier = Modifier.align(Alignment.End),
                                        enabled = !historyUpdating && entry.password != item?.password,
                                        onClick = {
                                            revealedHistoryId = null
                                            historyMessage = null
                                            restoreHistoryId = entry.id
                                        }
                                    ) {
                                        Text(stringResource(
                                            if (entry.password == item?.password) R.string.history_already_current
                                            else R.string.history_restore
                                        ))
                                    }
                                }
                            }
                        }
                    }
                    if (historyUpdating) item { CircularProgressIndicator() }
                    historyMessage?.let { message ->
                        item { Text(message, color = MaterialTheme.colorScheme.error) }
                    }
                }
            },
            confirmButton = {
                if (askedId != null) {
                    TextButton(enabled = !historyUpdating, onClick = {
                        viewModel.restoreHistory(askedId) { changed, message ->
                            when {
                                changed != null -> {
                                    closeHistory()
                                    toast(if (changed) restored else alreadyCurrent)
                                }
                                message != null -> {
                                    closeHistory()
                                    toast(message)
                                }
                                else -> {
                                    restoreHistoryId = null
                                    historyMessage = restoreFailed
                                }
                            }
                        }
                    }) { Text(stringResource(R.string.history_restore)) }
                } else {
                    TextButton(enabled = !historyUpdating, onClick = {
                        if (showHistorySettings) {
                            historyMessage = null
                            showHistorySettings = false
                        } else closeHistory()
                    }) { Text(stringResource(R.string.history_close)) }
                }
            },
            dismissButton = if (askedId != null) {
                {
                    TextButton(enabled = !historyUpdating, onClick = { restoreHistoryId = null }) {
                        Text(stringResource(R.string.history_cancel))
                    }
                }
            } else null
        )
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("删除密码？") },
            text = { Text("此项目将被移到回收站，30 天后自动永久删除。期间可在「设置 → 回收站」中恢复。") },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = false
                    viewModel.delete { ok, message ->
                        if (ok) onBack()
                        else if (!message.isNullOrBlank()) toast(message)
                    }
                }) { Text("删除", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("取消") } }
        )
    }
}

@Composable
private fun FieldRow(label: String, value: String, onCopy: (() -> Unit)?) {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(2.dp))
            Text(value, style = MaterialTheme.typography.titleMedium)
        }
        if (onCopy != null) {
            IconButton(onClick = onCopy) {
                Icon(ImageVector.vectorResource(R.drawable.ic_content_copy), contentDescription = "复制$label", tint = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

@Composable
private fun Divider() {
    androidx.compose.material3.HorizontalDivider(
        color = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f)
    )
}

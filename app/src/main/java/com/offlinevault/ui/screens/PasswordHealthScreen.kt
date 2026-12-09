package com.offlinevault.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.offlinevault.R
import com.offlinevault.security.SecurityLevel
import com.offlinevault.security.SecurityReportExport
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.security.WeakPasswordReason
import com.offlinevault.ui.components.SectionCard
import com.offlinevault.utils.FileIo
import com.offlinevault.viewmodel.PasswordHealthViewModel
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.launch

private enum class HealthFilter(val label: Int) {
    ACTIONABLE(R.string.health_filter_all),
    WEAK(R.string.health_filter_weak),
    REUSED(R.string.health_filter_reused),
    AGE(R.string.health_filter_age)
}

private class PendingHealthExport(val generation: Long, val summary: SecurityReportExport)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PasswordHealthScreen(
    viewModel: PasswordHealthViewModel,
    onBack: () -> Unit,
    onOpenItem: (String) -> Unit,
    onEditItem: (String) -> Unit,
    onOpenSettings: () -> Unit
) {
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { viewModel.load() }
    val state by viewModel.state.collectAsStateWithLifecycle()
    val generation by SessionManager.activeGeneration.collectAsStateWithLifecycle()
    val recovery by viewModel.recoveryStatus.collectAsStateWithLifecycle()
    var filter by rememberSaveable { mutableStateOf(HealthFilter.ACTIONABLE) }
    val currentSession = generation != null && generation == state.generation
    val report = state.report.takeIf { currentSession }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }
    var confirmExport by remember(generation) { mutableStateOf(false) }
    var pendingExport by remember(generation) { mutableStateOf<PendingHealthExport?>(null) }
    var writingReport by remember(generation) { mutableStateOf(false) }
    val exportFailed = stringResource(R.string.health_export_failed)
    val exportSaved = stringResource(R.string.health_export_saved)
    val pickerUnavailable = stringResource(R.string.health_export_picker_unavailable)
    val reportUnavailable = stringResource(R.string.health_export_report_unavailable)

    val reportPicker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        val pending = pendingExport
        pendingExport = null
        if (uri != null && pending != null) {
            writingReport = true
            scope.launch {
                try {
                    val saved = FileIo.writeText(context, uri, pending.summary.toJson(), pending.generation)
                    SessionManager.requireActiveSession(pending.generation)
                    snackbar.showSnackbar(if (saved) exportSaved else exportFailed)
                } catch (_: VaultLockedException) {
                    // Existing auto-lock policy applies while the system picker is open.
                    // Never publish or resume a report generated under an old session.
                } finally {
                    writingReport = false
                }
            }
        }
    }

    if (confirmExport && generation != null) {
        val selectedGeneration = requireNotNull(generation)
        AlertDialog(
            onDismissRequest = { confirmExport = false },
            title = { Text(stringResource(R.string.health_export_title)) },
            text = { Text(stringResource(R.string.health_export_confirm_body)) },
            confirmButton = {
                TextButton(onClick = {
                    if (!confirmExport || pendingExport != null || writingReport) return@TextButton
                    confirmExport = false
                    val summary = viewModel.captureReportExport(selectedGeneration)
                    if (summary == null) {
                        scope.launch { snackbar.showSnackbar(reportUnavailable) }
                        return@TextButton
                    }
                    pendingExport = PendingHealthExport(selectedGeneration, summary)
                    try {
                        reportPicker.launch("offline-vault-security-report.json")
                    } catch (_: Exception) {
                        pendingExport = null
                        scope.launch { snackbar.showSnackbar(pickerUnavailable) }
                    }
                }) { Text(stringResource(R.string.health_export_choose)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmExport = false }) { Text(stringResource(R.string.health_export_cancel)) }
            }
        )
    }

    Scaffold(
        containerColor = Color.Transparent,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.health_title), fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.health_back))
                    }
                },
                actions = {
                    TextButton(onClick = viewModel::load, enabled = currentSession && !state.loading) {
                        Text(stringResource(R.string.health_refresh))
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent)
            )
        }
    ) { padding ->
        if (report == null) {
            Box(Modifier.fillMaxSize().padding(padding).padding(24.dp), contentAlignment = Alignment.Center) {
                if (currentSession && state.error) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(stringResource(R.string.health_read_failed), color = MaterialTheme.colorScheme.error)
                        TextButton(onClick = viewModel::load) { Text(stringResource(R.string.health_retry)) }
                    }
                } else if (generation != null) {
                    CircularProgressIndicator()
                }
            }
        } else {
            val entries = remember(report, filter) {
                report.entries.filter { entry ->
                    when (filter) {
                        HealthFilter.ACTIONABLE -> entry.weakReason != null || entry.reuseGroupSize != null
                        HealthFilter.WEAK -> entry.weakReason != null
                        HealthFilter.REUSED -> entry.reuseGroupSize != null
                        HealthFilter.AGE -> entry.stale
                    }
                }
            }
            val initial = state.initialRiskIds
            val improved = remember(report, initial) {
                if (report.unreadableCredentials != 0 || initial.isNullOrEmpty()) null
                else initial.count { it !in report.security.weakCredentialIds && it !in report.security.reusedCredentialIds }
            }
            val actionableCount = remember(report) {
                report.entries.count { it.weakReason != null || it.reuseGroupSize != null }
            }

            LazyColumn(
                Modifier.fillMaxSize().padding(padding),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                if (state.loading) item(key = "loading") {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                item(key = "health-summary") {
                    SummaryCard(report)
                }
                item(key = "health-export") {
                    SectionCard(Modifier.fillMaxWidth()) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                stringResource(R.string.health_export_affected, actionableCount),
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                stringResource(if (report.isComplete) R.string.health_export_description else R.string.health_export_incomplete),
                                style = MaterialTheme.typography.bodySmall,
                                color = if (report.isComplete) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error
                            )
                            TextButton(
                                enabled = report.isComplete && !state.loading && pendingExport == null && !writingReport,
                                onClick = { confirmExport = true }
                            ) {
                                Text(stringResource(if (writingReport) R.string.health_export_writing else R.string.health_export_action))
                            }
                        }
                    }
                }
                item(key = "health-settings") { SecurityConfigurationCard(recovery, report, onOpenSettings) }
                item(key = "health-filters") {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            stringResource(R.string.health_findings),
                            modifier = Modifier.semantics { heading() },
                            style = MaterialTheme.typography.titleMedium
                        )
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            HealthFilter.entries.forEach { option ->
                                val count = when (option) {
                                    HealthFilter.ACTIONABLE -> actionableCount
                                    HealthFilter.WEAK -> report.security.weakCredentialIds.size
                                    HealthFilter.REUSED -> report.security.reusedCredentialIds.size
                                    HealthFilter.AGE -> report.security.staleCredentialIds.size
                                }
                                FilterChip(
                                    selected = filter == option,
                                    onClick = { filter = option },
                                    label = { Text(stringResource(R.string.health_filter_count, stringResource(option.label), count)) }
                                )
                            }
                        }
                        if (improved != null && initial != null) {
                            Text(stringResource(R.string.health_progress, improved, initial.size), style = MaterialTheme.typography.bodySmall)
                        }
                        if (filter == HealthFilter.AGE) {
                            Text(
                                stringResource(R.string.health_age_context),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                if (entries.isEmpty()) item(key = "health-empty") {
                    SectionCard(Modifier.fillMaxWidth()) {
                        Text(stringResource(
                            if (report.unreadableCredentials > 0) R.string.health_no_analyzed_findings
                            else if (report.total == 0) R.string.health_no_credentials
                            else R.string.health_no_findings
                        ))
                    }
                }
                items(entries, key = { entry -> "health-account-${entry.id}" }) { entry ->
                    HealthEntryCard(entry, filter, onOpenItem, onEditItem)
                }
            }
        }
    }
}

@Composable
private fun SummaryCard(report: PasswordHealthViewModel.HealthReport) {
    val security = report.security
    val scoreColor = when (security.level) {
        SecurityLevel.LOW -> MaterialTheme.colorScheme.primary
        SecurityLevel.MEDIUM -> MaterialTheme.colorScheme.tertiary
        SecurityLevel.HIGH, SecurityLevel.CRITICAL -> MaterialTheme.colorScheme.error
    }
    SectionCard(Modifier.fillMaxWidth()) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(R.string.health_report),
                modifier = Modifier.semantics { heading() },
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold
            )
            if (report.total > 0) {
                Text(
                    stringResource(R.string.health_score, security.score),
                    style = MaterialTheme.typography.headlineMedium,
                    color = scoreColor
                )
                val components = security.components
                Text(
                    stringResource(R.string.health_score_components, components.length, components.complexity, components.uniqueness),
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Text(
                stringResource(R.string.health_checked, report.total),
                style = MaterialTheme.typography.bodyMedium
            )
            if (report.unreadableCredentials > 0) {
                Text(
                    stringResource(R.string.health_incomplete, report.unreadableCredentials),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
            Text(
                stringResource(R.string.health_offline_context),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun HealthEntryCard(
    entry: PasswordHealthViewModel.HealthEntry,
    filter: HealthFilter,
    onOpenItem: (String) -> Unit,
    onEditItem: (String) -> Unit
) {
    SectionCard(Modifier.fillMaxWidth(), padding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)) {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(
                Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(
                    onClickLabel = stringResource(R.string.health_open_account),
                    onClick = { onOpenItem(entry.id) }
                ),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        entry.title.ifBlank { stringResource(R.string.health_untitled) },
                        style = MaterialTheme.typography.titleSmall,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (entry.username.isNotBlank()) {
                        Text(
                            entry.username,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null)
            }
            entry.weakReason?.let { reason ->
                val label = when (reason) {
                    WeakPasswordReason.EMPTY -> R.string.health_weak_empty
                    WeakPasswordReason.COMMON -> R.string.health_weak_common
                    WeakPasswordReason.SHORT -> R.string.health_weak_short
                    WeakPasswordReason.LOW_STRENGTH -> R.string.health_weak_low
                }
                Text(stringResource(label), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            }
            entry.reuseGroupSize?.let { count ->
                Text(stringResource(R.string.health_reuse_reason, count), style = MaterialTheme.typography.bodyMedium)
            }
            if (filter == HealthFilter.AGE) {
                Text(stringResource(R.string.health_stale_reason), style = MaterialTheme.typography.bodyMedium)
            }
            if (entry.weakReason != null || entry.reuseGroupSize != null) {
                TextButton(
                    onClick = { onEditItem(entry.id) },
                    modifier = Modifier.align(Alignment.End)
                ) { Text(stringResource(R.string.health_edit_account)) }
            }
        }
    }
}

@Composable
private fun SecurityConfigurationCard(
    settings: PasswordHealthViewModel.RecoveryStatus?,
    report: PasswordHealthViewModel.HealthReport,
    onOpenSettings: () -> Unit
) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    SectionCard(Modifier.fillMaxWidth()) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(R.string.health_configuration),
                modifier = Modifier.semantics { heading() },
                style = MaterialTheme.typography.titleMedium
            )
            TextButton(onClick = { expanded = !expanded }) {
                Text(stringResource(if (expanded) R.string.health_hide_configuration else R.string.health_show_configuration))
            }
            if (!expanded) return@Column
            if (settings != null) {
                if (settings.credentialType.isNumeric) {
                    Text(stringResource(R.string.health_pin_notice), color = MaterialTheme.colorScheme.error)
                }
                Text(stringResource(if (settings.mnemonic) R.string.health_mnemonic_set else R.string.health_mnemonic_unavailable))
                when (settings.legacyAnswerPending) {
                    true -> Text(stringResource(R.string.health_answer_pending), color = MaterialTheme.colorScheme.error)
                    null -> Text(stringResource(R.string.health_answer_unknown))
                    false -> Unit
                }
                Text(stringResource(if (settings.biometricEnabled) R.string.health_biometric_set else R.string.health_biometric_unavailable))
                val backupAt = settings.lastBackupAt
                Text(when (backupAt) {
                    null -> stringResource(R.string.health_backup_unknown)
                    0L -> stringResource(R.string.health_backup_none)
                    else -> stringResource(R.string.health_backup_written, remember(backupAt) {
                        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(backupAt))
                    })
                })
                Text(
                    stringResource(R.string.health_backup_context),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                val historyKeep = settings.historyKeep
                Text(if (historyKeep == null) stringResource(R.string.health_history_unknown)
                    else stringResource(R.string.health_history_limit, historyKeep))
            }
            Text(stringResource(R.string.health_totp_accounts, report.totpConfiguredCredentials))
            if (report.unreadableCustomFields > 0) {
                Text(
                    stringResource(R.string.health_totp_incomplete, report.unreadableCustomFields),
                    color = MaterialTheme.colorScheme.error
                )
            }
            Text(
                stringResource(R.string.health_totp_context),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            TextButton(onClick = onOpenSettings) { Text(stringResource(R.string.health_open_settings)) }
        }
    }
}

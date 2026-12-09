package com.offlinevault.autofill

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import com.offlinevault.OfflineVaultApp
import com.offlinevault.OfflineVaultApp.AutofillSaveResult
import com.offlinevault.R
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Only installed in the unlocked, generation-keyed navigation tree. */
@Composable
internal fun PendingAutofillSaveReview(app: OfflineVaultApp, generation: Long, lifecycle: Lifecycle) {
    val readyGeneration by app.autofillReadyGeneration.collectAsStateWithLifecycle()
    val revision by PendingAutofillSave.revision.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var preview by remember { mutableStateOf<PendingAutofillSave.Preview?>(null) }
    var busy by remember { mutableStateOf(false) }

    LaunchedEffect(generation, readyGeneration, revision, busy, lifecycle) {
        if (readyGeneration != generation || busy) return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            try {
                val next = app.previewPendingAutofill(generation)
                SessionManager.withActiveSessionNow(generation) { preview = next }
                if (next != null) {
                    delay((next.expiresAt - System.currentTimeMillis()).coerceIn(0L, 5 * 60_000L))
                    withContext(Dispatchers.IO) { PendingAutofillSave.discard(next.receipt) }
                }
            } catch (_: VaultLockedException) {
                preview = null
            }
        }
    }

    val capture = preview ?: return
    val vaultFlow = remember(app) { app.container.vaultRepository.allVaults() }
    val vaults by vaultFlow.collectAsStateWithLifecycle(initialValue = emptyList())
    val duplicateNames = remember(vaults) { vaults.groupingBy { it.name }.eachCount() }
    var vaultId by remember(capture.receipt) { mutableStateOf<String?>(null) }
    var allowUpdate by remember(capture.receipt) { mutableStateOf(false) }
    var message by remember(capture.receipt) { mutableStateOf<Int?>(null) }
    val webDomain = capture.identifier.takeUnless { it.startsWith(OriginMatcher.APP_SCHEME) }
    val targetLabel = OriginMatcher.targetLabel(webDomain, capture.requester).take(300)
    val username = capture.username.take(120).ifBlank { stringResource(R.string.autofill_review_no_username) }

    fun discard() {
        if (busy) return
        busy = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    SessionManager.requireActiveSession(generation)
                    if (PendingAutofillSave.discard(capture.receipt)) {
                        AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.DISCARDED)
                    }
                }
                preview = null
            } catch (_: VaultLockedException) {
                preview = null
            } finally {
                busy = false
            }
        }
    }

    AlertDialog(
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn, dismissOnClickOutside = false),
        onDismissRequest = ::discard,
        title = { Text(stringResource(R.string.autofill_review_title)) },
        text = {
            LazyColumn(
                modifier = Modifier.fillMaxWidth().heightIn(max = 400.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                item {
                    Text(stringResource(R.string.autofill_review_source, targetLabel))
                    Text(stringResource(R.string.autofill_review_account, username))
                }
                item {
                    Text(
                        stringResource(if (vaults.isEmpty()) R.string.autofill_review_no_vault else R.string.autofill_review_choose),
                        style = MaterialTheme.typography.labelLarge
                    )
                }
                item {
                    Column(Modifier.selectableGroup()) {
                        vaults.forEach { vault ->
                            val selected = vault.id == vaultId
                            Row(
                                Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                    .selectable(selected = selected, enabled = !busy, role = Role.RadioButton) {
                                        vaultId = vault.id
                                        allowUpdate = false
                                        message = null
                                    }.padding(horizontal = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                RadioButton(selected = selected, enabled = !busy, onClick = null)
                                Text(if ((duplicateNames[vault.name] ?: 0) > 1) "${vault.name} · ${vault.id.take(8)}" else vault.name)
                            }
                        }
                    }
                }
                if (vaultId != null) item {
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp)
                            .toggleable(value = allowUpdate, enabled = !busy, role = Role.Checkbox) {
                                allowUpdate = it
                                message = null
                            }.padding(horizontal = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Checkbox(checked = allowUpdate, enabled = !busy, onCheckedChange = null)
                        Text(stringResource(R.string.autofill_review_allow_update))
                    }
                }
                message?.let { error ->
                    item { Text(stringResource(error), color = MaterialTheme.colorScheme.error) }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && vaults.any { it.id == vaultId },
                onClick = {
                    val targetVaultId = vaultId ?: return@TextButton
                    if (busy) return@TextButton
                    val updateConfirmed = allowUpdate
                    busy = true
                    message = null
                    scope.launch {
                        try {
                            val result = app.confirmPendingAutofill(generation, capture.receipt, targetVaultId, updateConfirmed)
                            val notice = SessionManager.withActiveSessionNow(generation) {
                                AutofillDiagnostics.recordSave(when (result) {
                                    AutofillSaveResult.SAVED -> AutofillDiagnostics.Save.SAVED
                                    AutofillSaveResult.UNKNOWN -> AutofillDiagnostics.Save.COMMIT_UNKNOWN
                                    AutofillSaveResult.UNAVAILABLE -> AutofillDiagnostics.Save.UNAVAILABLE
                                    else -> AutofillDiagnostics.Save.REVIEW_NEEDS_ACTION
                                })
                                when (result) {
                                    AutofillSaveResult.SAVED,
                                    AutofillSaveResult.UNKNOWN,
                                    AutofillSaveResult.UNAVAILABLE -> {
                                        preview = null
                                        when (result) {
                                            AutofillSaveResult.SAVED -> R.string.autofill_review_saved
                                            AutofillSaveResult.UNKNOWN -> R.string.autofill_review_unknown
                                            else -> R.string.autofill_review_unavailable
                                        }
                                    }
                                    else -> {
                                        message = when (result) {
                                            AutofillSaveResult.NEEDS_UPDATE_CONFIRMATION -> R.string.autofill_review_existing
                                            AutofillSaveResult.AMBIGUOUS -> R.string.autofill_review_ambiguous
                                            AutofillSaveResult.DESTINATION_MISSING -> R.string.autofill_review_missing
                                            else -> R.string.autofill_review_failed
                                        }
                                        null
                                    }
                                }
                            }
                            if (notice != null) Toast.makeText(app, notice, Toast.LENGTH_LONG).show()
                        } catch (_: VaultLockedException) {
                            preview = null
                        } catch (e: CancellationException) {
                            throw e
                        } finally {
                            busy = false
                        }
                    }
                }
            ) { Text(stringResource(if (busy) R.string.autofill_review_working else R.string.autofill_review_confirm)) }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = ::discard) {
                Text(stringResource(R.string.autofill_review_discard))
            }
        }
    )
}

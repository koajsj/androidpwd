package com.offlinevault.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import com.offlinevault.R
import com.offlinevault.data.repository.CredentialMoveConflictException
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import com.offlinevault.data.repository.FolderRepository
import com.offlinevault.data.repository.PASSWORD_MOVE_LIMIT
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.PasswordSearchRef
import com.offlinevault.data.repository.VaultFolder
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
internal fun CredentialMoveDialog(
    selected: Set<PasswordSearchRef>,
    vaultNames: Map<String, String>,
    folders: FolderRepository,
    passwords: PasswordRepository,
    generation: Long,
    initialVaultId: String?,
    onDismiss: () -> Unit,
    onFinished: (String) -> Unit
) {
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    var targetVaultId by remember { mutableStateOf(initialVaultId?.takeIf(vaultNames::containsKey)) }
    var choosingVault by remember { mutableStateOf(targetVaultId == null) }
    var targetFolderId by remember(targetVaultId) { mutableStateOf<String?>(null) }
    var options by remember(targetVaultId) { mutableStateOf<List<VaultFolder>?>(null) }
    var folderReadFailed by remember(targetVaultId) { mutableStateOf(false) }
    var retry by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableIntStateOf(0) }
    val sources = remember(selected) { selected.groupingBy { it.vaultId }.eachCount() }
    val crossesVaults = sources.keys.any { it != targetVaultId }
    LaunchedEffect(targetVaultId, generation, retry) {
        options = null
        folderReadFailed = false
        val vaultId = targetVaultId ?: return@LaunchedEffect
        try {
            folders.observe(vaultId).collect { rows ->
                SessionManager.withActiveSessionNow(generation) { options = rows }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: VaultLockedException) {
            options = null
        } catch (_: Exception) {
            folderReadFailed = true
        }
    }

    fun move() {
        val destination = targetVaultId ?: return
        if (busy || selected.size !in 1..PASSWORD_MOVE_LIMIT) return
        val folder = targetFolderId
        busy = true
        error = 0
        scope.launch {
            try {
                val count = passwords.moveCredentials(selected, destination, folder, generation)
                SessionManager.withActiveSessionNow(generation) {
                    onFinished(if (count == 0) resources.getString(R.string.move_no_changes)
                    else resources.getString(R.string.move_done, count))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: VaultLockedException) {
                // Navigation is keyed to the active session. A revoked request publishes nothing.
            } catch (e: DatabaseWriteOutcomeException) {
                // Clear selection and refresh after an uncertain commit; never replay a move.
                try {
                    SessionManager.withActiveSessionNow(generation) {
                        onFinished(resources.getString(if (e.committed) R.string.vault_search_batch_committed
                        else R.string.move_result_uncertain))
                    }
                } catch (_: VaultLockedException) { /* A locked screen no longer owns the result. */ }
            } catch (_: CredentialMoveConflictException) {
                error = R.string.move_conflict
            } catch (_: Exception) {
                error = R.string.move_failed
            } finally {
                busy = false
            }
        }
    }

    val available = options
    val targetName = vaultNames[targetVaultId]
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        properties = DialogProperties(dismissOnBackPress = !busy, dismissOnClickOutside = !busy),
        title = { Text(stringResource(R.string.move_title, selected.size)) },
        text = {
            LazyColumn(
                modifier = Modifier.fillMaxWidth().heightIn(max = 360.dp).selectableGroup(),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                item("source") {
                    Text(stringResource(R.string.move_sources),
                        Modifier.semantics { heading() }, style = MaterialTheme.typography.labelLarge)
                }
                for ((id, count) in sources) {
                    item("source:$id") {
                        Text(stringResource(R.string.move_source_count,
                            vaultNames[id] ?: stringResource(R.string.vault_search_unnamed), count))
                    }
                }
                item("destination") {
                    Text(stringResource(R.string.move_destination),
                        Modifier.padding(top = 8.dp).semantics { heading() }, style = MaterialTheme.typography.labelLarge)
                }
                if (choosingVault) {
                    items(vaultNames.entries.toList(), key = { "vault:${it.key}" }) { entry ->
                        OrganizationChoice(entry.value, entry.key == targetVaultId, !busy) {
                            targetVaultId = entry.key
                            choosingVault = false
                            error = 0
                        }
                    }
                } else {
                    item("vault-button") {
                        TextButton(onClick = { choosingVault = true; error = 0 }, enabled = !busy) {
                            Text(stringResource(R.string.move_change_vault, targetName.orEmpty()))
                        }
                    }
                    when {
                        folderReadFailed -> item("read-failed") {
                            TextButton(onClick = { retry++ }) { Text(stringResource(R.string.folder_load_retry)) }
                        }
                        available == null -> item("loading") {
                            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                        }
                        else -> {
                            item("unfiled") {
                                OrganizationChoice(stringResource(R.string.folder_unfiled), targetFolderId == null, !busy) {
                                    targetFolderId = null
                                    error = 0
                                }
                            }
                            items(available, key = { "folder:${it.id}" }) { folder ->
                                OrganizationChoice(folder.name, folder.id == targetFolderId, !busy) {
                                    targetFolderId = folder.id
                                    error = 0
                                }
                            }
                        }
                    }
                }
                if (crossesVaults && targetName != null && !choosingVault) {
                    item("hint") {
                        Text(stringResource(R.string.move_cross_vault_hint), style = MaterialTheme.typography.bodySmall)
                    }
                }
                if (selected.size > PASSWORD_MOVE_LIMIT || error != 0) {
                    item("failure") {
                        Text(
                            if (error != 0) stringResource(error) else stringResource(R.string.move_limit, PASSWORD_MOVE_LIMIT),
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = ::move, enabled = !busy && !choosingVault && targetName != null &&
                selected.size in 1..PASSWORD_MOVE_LIMIT && available != null &&
                (targetFolderId == null || available.any { it.id == targetFolderId })) {
                Text(stringResource(if (busy) R.string.move_in_progress else R.string.move_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) { Text(stringResource(R.string.organization_cancel)) }
        }
    )
}

@Composable
internal fun OrganizationChoice(title: String, selected: Boolean, enabled: Boolean = true, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp)
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        RadioButton(selected = selected, onClick = null, enabled = enabled)
        Text(title, modifier = Modifier.weight(1f))
    }
}

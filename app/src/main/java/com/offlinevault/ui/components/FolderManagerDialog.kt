package com.offlinevault.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import com.offlinevault.R
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import com.offlinevault.data.repository.DuplicateFolderNameException
import com.offlinevault.data.repository.FolderRepository
import com.offlinevault.data.repository.MAX_FOLDER_NAME_LENGTH
import com.offlinevault.data.repository.VaultFolder
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

private sealed interface FolderEdit {
    data object Create : FolderEdit
    data class Rename(val folder: VaultFolder) : FolderEdit
    data class Delete(val folder: VaultFolder) : FolderEdit
}

@Composable
internal fun FolderManagerDialog(
    vaultId: String,
    generation: Long,
    repository: FolderRepository,
    folders: List<VaultFolder>,
    filtered: Boolean,
    selectedFolderId: String?,
    onSelect: (Boolean, String?) -> Unit,
    onDismiss: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var edit by remember { mutableStateOf<FolderEdit?>(null) }
    var name by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableIntStateOf(0) }
    val action = edit
    fun returnToList() {
        edit = null
        name = ""
    }
    if (action == null) {
        AlertDialog(
            onDismissRequest = onDismiss,
            title = { Text(stringResource(R.string.folder_title)) },
            text = {
                LazyColumn(Modifier.fillMaxWidth().heightIn(max = 350.dp).selectableGroup()) {
                    if (error != 0) item("feedback") {
                        Text(stringResource(error), color = MaterialTheme.colorScheme.error)
                    }
                    item("all") {
                        OrganizationChoice(stringResource(R.string.folder_all_items), !filtered) { onSelect(false, null) }
                    }
                    item("unfiled") {
                        OrganizationChoice(stringResource(R.string.folder_unfiled), filtered && selectedFolderId == null) {
                            onSelect(true, null)
                        }
                    }
                    if (folders.isEmpty()) item("empty") { Text(stringResource(R.string.folder_empty)) }
                    items(folders, key = { "folder:${it.id}" }) { folder ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                OrganizationChoice(folder.name, filtered && selectedFolderId == folder.id) {
                                    onSelect(true, folder.id)
                                }
                            }
                            IconButton(onClick = {
                                name = folder.name
                                error = 0
                                edit = FolderEdit.Rename(folder)
                            }) { Icon(Icons.Filled.Edit, stringResource(R.string.folder_rename_named, folder.name)) }
                            IconButton(onClick = {
                                error = 0
                                edit = FolderEdit.Delete(folder)
                            }) { Icon(Icons.Filled.Delete, stringResource(R.string.folder_delete_named, folder.name)) }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { error = 0; name = ""; edit = FolderEdit.Create }) {
                    Text(stringResource(R.string.folder_create))
                }
            },
            dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.organization_close)) } }
        )
        return
    }

    fun submit() {
        if (busy) return
        val draft = name.trim()
        if (action !is FolderEdit.Delete && draft.length !in 1..MAX_FOLDER_NAME_LENGTH) return
        busy = true
        error = 0
        scope.launch {
            try {
                when (action) {
                    FolderEdit.Create -> repository.create(vaultId, draft, generation)
                    is FolderEdit.Rename -> repository.rename(vaultId, action.folder.id, draft, generation)
                    is FolderEdit.Delete -> repository.delete(vaultId, action.folder.id, generation)
                }
                SessionManager.withActiveSessionNow(generation) { returnToList() }
            } catch (e: CancellationException) {
                throw e
            } catch (_: VaultLockedException) {
            } catch (e: DatabaseWriteOutcomeException) {
                if (SessionManager.activeGeneration.value == generation) {
                    error = if (e.committed) R.string.vault_search_batch_committed else R.string.folder_result_uncertain
                    returnToList()
                }
            } catch (_: DuplicateFolderNameException) {
                error = R.string.folder_duplicate
            } catch (_: Exception) {
                error = R.string.folder_mutation_failed
            } finally {
                busy = false
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) { error = 0; returnToList() } },
        properties = DialogProperties(dismissOnBackPress = !busy, dismissOnClickOutside = !busy),
        title = { Text(stringResource(when (action) {
            FolderEdit.Create -> R.string.folder_create
            is FolderEdit.Rename -> R.string.folder_rename
            is FolderEdit.Delete -> R.string.folder_delete
        })) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (action is FolderEdit.Delete) {
                    Text(stringResource(R.string.folder_delete_confirmation, action.folder.name))
                } else {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it.take(MAX_FOLDER_NAME_LENGTH); error = 0 },
                        label = { Text(stringResource(R.string.folder_name)) },
                        enabled = !busy,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (error != 0) Text(stringResource(error), color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            TextButton(onClick = ::submit, enabled = !busy && (action is FolderEdit.Delete || name.isNotBlank())) {
                Text(stringResource(when {
                    busy -> R.string.folder_saving
                    action is FolderEdit.Delete -> R.string.folder_delete
                    else -> R.string.folder_save
                }))
            }
        },
        dismissButton = {
            TextButton(onClick = { error = 0; returnToList() }, enabled = !busy) {
                Text(stringResource(R.string.organization_cancel))
            }
        }
    )
}

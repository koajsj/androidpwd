package com.offlinevault.ui.components

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.offlinevault.R
import com.offlinevault.data.backup.ImportConflictStrategy
import com.offlinevault.data.backup.ImportPreview
import com.offlinevault.data.backup.ImportResult
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.utils.toUserMessage
import kotlinx.coroutines.launch
import java.io.IOException

/** Keep a preview and its exact write request together, from preparation through confirmation. */
internal class ImportPreviewState(private val generation: Long) {
    private class Request(val submit: (ImportConflictStrategy) -> Unit) {
        var preview by mutableStateOf<ImportPreview?>(null)
    }

    private var current by mutableStateOf<Request?>(null)
    val hasRequest: Boolean get() = current != null

    fun prepare(
        submit: (ImportConflictStrategy) -> Unit,
        onError: (String?) -> Unit,
        load: ((ImportPreview?, String?) -> Unit) -> Unit
    ) {
        if (hasRequest) return
        val request = Request(submit)
        current = request
        load { preview, error ->
            if (current === request) {
                if (preview != null) request.preview = preview
                else {
                    current = null
                    onError(error)
                }
            }
        }
    }

    @Composable
    fun Dialog() {
        val request = current ?: return
        val preview = request.preview ?: return
        ImportPreviewDialog(
            preview = preview,
            onDismiss = { if (current === request) current = null },
            onConfirm = { strategy ->
                if (current === request) {
                    // Consume before launching the write. Late clicks cannot submit this draft
                    // again or act on a newer one while the dialog is being recomposed.
                    current = null
                    if (SessionManager.activeGeneration.value == generation) request.submit(strategy)
                }
            }
        )
    }
}

@Composable
private fun ImportPreviewDialog(
    preview: ImportPreview,
    onDismiss: () -> Unit,
    onConfirm: (ImportConflictStrategy) -> Unit
) {
    var strategy by remember(preview) { mutableStateOf(ImportConflictStrategy.SKIP) }
    val validItems = (preview.totalItems - preview.invalidItems).coerceAtLeast(0)
    val summary = if (preview.totalItems == 0 && preview.canConfirm) {
        stringResource(R.string.backup_empty_organization,
            preview.backup?.newVaultCount ?: 0, preview.backup?.newFolderCount ?: 0)
    } else when (strategy) {
        ImportConflictStrategy.SKIP ->
            stringResource(R.string.backup_import_skip_summary, preview.newItems, preview.duplicateItems)
        ImportConflictStrategy.OVERWRITE ->
            stringResource(R.string.backup_import_overwrite_summary)
        ImportConflictStrategy.KEEP_BOTH ->
            "将导入 $validItems 项，并保留重复项"
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("导入预览") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(preview.formatLabel, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(6.dp))
                preview.backup?.let { backup ->
                    Text(
                        stringResource(R.string.backup_preflight_authenticated, backup.version, backup.vaultCount),
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        stringResource(R.string.backup_preflight_contents,
                            backup.historyCount, backup.totpCount, backup.customFieldCount),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (backup.folderCount > 0) {
                        Text(
                            stringResource(R.string.backup_folder_preview, backup.folderCount, backup.newFolderCount),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                }
                Text("目标：${preview.targetLabel}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(10.dp))
                Text(
                    "共 ${preview.totalItems} 项，有效 $validItems 项，无效 ${preview.invalidItems} 项。",
                    style = MaterialTheme.typography.bodyMedium
                )
                Spacer(Modifier.height(10.dp))
                Text(summary, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
                if (strategy == ImportConflictStrategy.SKIP && preview.sampleTitles.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "示例：${preview.sampleTitles.joinToString("、")}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (preview.warnings.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    preview.warnings.forEach { warning ->
                        Text(warning, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                    }
                }
                Spacer(Modifier.height(12.dp))
                if (validItems > 0) Column(Modifier.selectableGroup()) {
                    StrategyOption(
                        title = "跳过重复",
                        subtitle = stringResource(R.string.backup_import_skip_hint),
                        selected = strategy == ImportConflictStrategy.SKIP,
                        onSelect = { strategy = ImportConflictStrategy.SKIP }
                    )
                    StrategyOption(
                        title = "覆盖已有",
                        subtitle = "更新同一目标和账号下匹配的现有项目",
                        selected = strategy == ImportConflictStrategy.OVERWRITE,
                        onSelect = { strategy = ImportConflictStrategy.OVERWRITE }
                    )
                    StrategyOption(
                        title = "保留两份",
                        subtitle = "重复项目也会再导入一份",
                        selected = strategy == ImportConflictStrategy.KEEP_BOTH,
                        onSelect = { strategy = ImportConflictStrategy.KEEP_BOTH }
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(strategy) }, enabled = preview.canConfirm) {
                Text("开始导入")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } }
    )
}

internal class ImportReview(val result: ImportResult, val forMigration: Boolean = false)

/** Retain display details only for this unlock. DataStore still owns the pending receipt. */
internal class ImportReviewCache {
    private var latest: ImportReview? = null

    fun record(result: ImportResult, forMigration: Boolean = false): ImportReview =
        ImportReview(result, forMigration).also { latest = it }

    fun reopen(pending: ImportResult): ImportReview {
        val saved = latest?.takeIf { it.result.commitReceipt == pending.commitReceipt }
        // A fresh presentation lets the destination reject callbacks from the closed dialog.
        return ImportReview(saved?.result ?: pending, saved?.forMigration ?: false)
    }

    fun forget(receipt: String) {
        if (latest?.result?.commitReceipt == receipt) latest = null
    }
}

/** Closing this dialog is not an acknowledgement and does not resume an import. */
@Composable
internal fun ImportReviewDialog(
    review: ImportReview,
    onDismiss: () -> Unit,
    onReviewed: suspend (String) -> Unit
) {
    val receipt = checkNotNull(review.result.commitReceipt)
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    var busy by remember(review) { mutableStateOf(false) }
    var saveFailed by remember(review) { mutableStateOf(false) }
    fun dismiss() {
        if (!busy) onDismiss()
    }
    AlertDialog(
        onDismissRequest = ::dismiss,
        title = { Text(stringResource(if (review.forMigration) R.string.backup_migration_review else R.string.backup_import_review)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(review.result.toUserMessage(resources))
                Spacer(Modifier.height(8.dp))
                if (review.forMigration) {
                    Text(stringResource(R.string.backup_migration_review_hint))
                    Spacer(Modifier.height(8.dp))
                }
                Text(stringResource(R.string.backup_import_review_hint))
                if (saveFailed) {
                    Text(stringResource(R.string.backup_import_review_failed), color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy, onClick = {
                if (busy) return@TextButton
                busy = true
                saveFailed = false
                scope.launch {
                    try {
                        onReviewed(receipt)
                        onDismiss()
                    } catch (_: VaultLockedException) {
                        onDismiss()
                    } catch (_: IOException) {
                        saveFailed = true
                    } finally {
                        busy = false
                    }
                }
            }) { Text(stringResource(R.string.backup_import_review_confirm)) }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = ::dismiss) { Text(stringResource(R.string.backup_migration_close)) }
        }
    )
}

@Composable
private fun StrategyOption(
    title: String,
    subtitle: String,
    selected: Boolean,
    onSelect: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(selected = selected, onClick = null)
        Column(Modifier.padding(start = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

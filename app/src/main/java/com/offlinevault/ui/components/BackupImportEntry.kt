package com.offlinevault.ui.components

import android.app.Activity
import android.content.ActivityNotFoundException
import android.util.AndroidRuntimeException
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.result.ActivityResult
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.MainThread
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.withResumed
import com.offlinevault.R
import com.offlinevault.data.backup.ImportResult
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.utils.FileIo
import com.offlinevault.utils.FilePickerCompat
import com.offlinevault.utils.toUserMessage
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import java.io.IOException
import java.util.UUID

internal enum class BackupImportSource { DOCUMENTS, FILE_MANAGER, PASTE }

/** Both entry points use the same receipt check and accept only a current session's selection. */
@Composable
internal fun rememberBackupImportEntry(
    generation: Long,
    canStart: () -> Boolean,
    pendingReview: suspend (Long) -> ImportResult?,
    onReview: (ImportResult) -> Unit,
    onImportText: suspend (String, String, Long, Boolean) -> Unit,
    onMessage: (String) -> Unit
): (BackupImportSource, Boolean) -> Unit {
    val context = LocalContext.current
    val resources = LocalResources.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val registry = checkNotNull(LocalActivityResultRegistryOwner.current).activityResultRegistry
    val scope = rememberCoroutineScope()
    var busy by remember(generation) { mutableStateOf(false) }
    var pastingForMigration by remember(generation) { mutableStateOf<Boolean?>(null) }

    pastingForMigration?.let { forMigration ->
        PasteImportDialog(
            onDismiss = { pastingForMigration = null },
            onImport = submitPaste@{ content ->
                if (pastingForMigration != forMigration) return@submitPaste
                pastingForMigration = null
                busy = true
                scope.launch {
                    try {
                        SessionManager.requireActiveSession(generation)
                        onImportText(content, "", generation, forMigration)
                    } catch (_: VaultLockedException) {
                        onMessage(resources.getString(R.string.backup_import_locked))
                    } finally {
                        busy = false
                    }
                }
            }
        )
    }

    return start@{ source, forMigration ->
        if (busy || pastingForMigration != null) return@start
        if (!canStart()) {
            onMessage(resources.getString(R.string.backup_import_preview_in_progress))
            return@start
        }
        busy = true
        scope.launch {
            try {
                val review = pendingReview(generation)
                // Reading the receipt can suspend. Don't open system UI for a page which was
                // left in the meantime, or for an unlock which no longer owns this request.
                SessionManager.requireActiveSession(generation)
                if (!lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) return@launch
                if (review != null) {
                    SessionManager.withActiveSessionNow(generation) {
                        if (review.commitReceipt != null) onReview(review)
                        else onMessage(review.toUserMessage(resources))
                    }
                    return@launch
                }
                if (source == BackupImportSource.PASTE) {
                    pastingForMigration = forMigration
                    return@launch
                }
                val documentResult = if (source == BackupImportSource.DOCUMENTS) {
                    registry.pickBackupFile(useFileManager = false)
                } else null
                val result = documentResult ?: run {
                    SessionManager.requireActiveSession(generation)
                    registry.pickBackupFile(useFileManager = true)
                }
                // RESULT_CANCELED may be the user's Back action. Clear busy in finally without
                // opening another picker. Only a known launch failure automatically falls back.
                if (result != null && result.resultCode != Activity.RESULT_OK) return@launch
                SessionManager.requireActiveSession(generation)
                if (result == null) {
                    pastingForMigration = forMigration
                    onMessage(resources.getString(R.string.backup_import_picker_unavailable))
                    return@launch
                }
                // A result can arrive before the host resumes. Wait for its return-time lock
                // check and for the originating destination, without keeping a persistent grant.
                val uri = lifecycle.withResumed {
                    SessionManager.requireActiveSession(generation)
                    FilePickerCompat.extractUri(result.data)
                }
                if (uri == null) {
                    onMessage(resources.getString(R.string.backup_import_picker_no_file))
                    return@launch
                }
                val text = FileIo.readText(context, uri, generation)
                SessionManager.requireActiveSession(generation)
                if (text == null) onMessage(resources.getString(R.string.backup_import_file_unreadable))
                else onImportText(text, uri.toString(), generation, forMigration)
            } catch (_: VaultLockedException) {
                onMessage(resources.getString(R.string.backup_import_locked))
            } catch (_: IOException) {
                onMessage(resources.getString(R.string.backup_import_review_unavailable))
            } finally {
                busy = false
            }
        }
    }
}

/** Null means launch failed, not that the user canceled an activity that did launch. */
@MainThread
private suspend fun ActivityResultRegistry.pickBackupFile(useFileManager: Boolean): ActivityResult? {
    val result = CompletableDeferred<ActivityResult>()
    // Do not re-register a restored request key. A late system result must not complete a new
    // selection made after relock or Activity/process recreation, even if generation repeats.
    val launcher = register("backup-import:${UUID.randomUUID()}", ActivityResultContracts.StartActivityForResult()) {
        result.complete(it)
    }
    return try {
        val intent = FilePickerCompat.createImportIntent(useFileManager)
        try {
            launcher.launch(intent)
        } catch (_: ActivityNotFoundException) {
            return null
        } catch (_: IllegalArgumentException) {
            return null
        } catch (_: SecurityException) {
            return null
        } catch (_: AndroidRuntimeException) {
            // Instrumentation can throw this on START_CANCELED, before a result exists.
            return null
        }
        result.await()
    } finally {
        launcher.unregister()
    }
}

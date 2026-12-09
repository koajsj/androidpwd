package com.offlinevault.ui.components

import android.app.Activity
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.offlinevault.R
import com.offlinevault.security.SessionManager
import com.offlinevault.security.TotpProvisioning
import com.offlinevault.security.VaultLockedException
import com.offlinevault.utils.TotpQrImage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

internal enum class TotpImageAddResult { Added, Duplicate, Unavailable }

private class TotpImagePreview(val generation: Long, val proposal: TotpProvisioning)

@Composable
internal fun TotpImageImport(enabled: Boolean, onAdd: (TotpProvisioning) -> TotpImageAddResult) {
    val resolver = LocalContext.current.contentResolver
    val scope = rememberCoroutineScope()
    var pendingGeneration by remember { mutableStateOf<Long?>(null) }
    var preview by remember { mutableStateOf<TotpImagePreview?>(null) }
    var work by remember { mutableStateOf<Job?>(null) }
    var message by remember { mutableStateOf<Int?>(null) }

    LifecycleEventEffect(Lifecycle.Event.ON_STOP) {
        // The picker may stop this window. Keep only the generation needed to validate its return.
        work?.cancel()
        preview = null
        message = null
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val generation = pendingGeneration
        pendingGeneration = null
        if (result.resultCode != Activity.RESULT_OK || generation == null || !enabled) return@rememberLauncherForActivityResult
        val uri = result.data?.data
        if (uri == null) {
            message = R.string.totp_qr_invalid
            return@rememberLauncherForActivityResult
        }
        work = scope.launch {
            try {
                val proposal = TotpQrImage.read(resolver, uri, generation)
                SessionManager.withActiveSessionNow(generation) { preview = TotpImagePreview(generation, proposal) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: VaultLockedException) {
                preview = null
            } catch (_: Exception) {
                message = R.string.totp_qr_invalid
            } finally {
                work = null
            }
        }
    }

    TextButton(
        enabled = enabled && pendingGeneration == null && work == null && preview == null,
        onClick = {
            try {
                pendingGeneration = SessionManager.requireActiveSession()
                message = null
                picker.launch(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "image/*"
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    putExtra(Intent.EXTRA_LOCAL_ONLY, true)
                })
            } catch (_: VaultLockedException) {
                pendingGeneration = null
            } catch (_: Exception) {
                pendingGeneration = null
                message = R.string.totp_qr_picker_unavailable
            }
        }
    ) { Text(stringResource(if (work == null) R.string.totp_qr_import else R.string.totp_qr_reading)) }

    message?.let { Text(stringResource(it), style = MaterialTheme.typography.bodySmall) }

    val candidate = preview ?: return
    val proposal = candidate.proposal
    SecureWindowEffect(enabled = true)
    AlertDialog(
        onDismissRequest = { preview = null },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text(stringResource(R.string.totp_qr_confirm_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                proposal.issuer?.let { Text(stringResource(R.string.totp_qr_issuer, it)) }
                Text(stringResource(R.string.totp_qr_account, proposal.account))
                Text(stringResource(R.string.totp_qr_parameters, proposal.config.algorithm,
                    proposal.config.digits, proposal.config.period))
                Text(stringResource(R.string.totp_qr_confirm_hint))
            }
        },
        confirmButton = {
            TextButton(enabled = enabled, onClick = {
                if (preview !== candidate) return@TextButton
                preview = null
                try {
                    SessionManager.withActiveSessionNow(candidate.generation) {
                        message = when (onAdd(proposal)) {
                            TotpImageAddResult.Added -> R.string.totp_qr_added
                            TotpImageAddResult.Duplicate -> R.string.totp_qr_duplicate
                            TotpImageAddResult.Unavailable -> R.string.totp_qr_add_unavailable
                        }
                    }
                } catch (_: VaultLockedException) {
                    message = null
                }
            }) { Text(stringResource(R.string.totp_qr_add)) }
        },
        dismissButton = {
            TextButton(onClick = { preview = null }) { Text(stringResource(R.string.totp_qr_cancel)) }
        }
    )
}

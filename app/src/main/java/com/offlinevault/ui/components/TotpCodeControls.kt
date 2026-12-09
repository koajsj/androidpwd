package com.offlinevault.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.offlinevault.R
import com.offlinevault.security.SessionManager
import com.offlinevault.security.Totp
import com.offlinevault.security.TotpCode
import com.offlinevault.security.VaultLockedException
import com.offlinevault.utils.ClipboardHelper
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Drives both the directory and detail UI. No generated code is saved to instance state. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun TotpCodeControls(
    generation: Long,
    reloadKey: Any?,
    revealed: Boolean,
    onRevealChanged: (Boolean) -> Unit,
    onMessage: (String) -> Unit,
    clipboardClearSeconds: Int = 10,
    loadCode: suspend (Long) -> TotpCode?
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val load by rememberUpdatedState(loadCode)
    val currentKey by rememberUpdatedState(reloadKey)
    val codeLabel = stringResource(R.string.totp_code)
    val copiedMessage = stringResource(R.string.totp_copied)
    val copyFailedMessage = stringResource(R.string.totp_copy_failed)
    var foreground by remember { mutableStateOf(false) }
    var foregroundEpoch by remember { mutableIntStateOf(0) }
    var copying by remember { mutableStateOf(false) }
    var code by remember(generation, reloadKey) { mutableStateOf<TotpCode?>(null) }
    var remaining by remember(generation, reloadKey) { mutableIntStateOf(0) }
    var failed by remember(generation, reloadKey) { mutableStateOf(false) }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { foreground = true }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) {
        foregroundEpoch++
        foreground = false
        code = null
        onRevealChanged(false)
    }
    LaunchedEffect(generation, reloadKey, foreground, revealed) {
        code = null
        failed = false
        if (!foreground || !revealed) return@LaunchedEffect
        try {
            while (true) {
                SessionManager.requireActiveSession(generation)
                val now = System.currentTimeMillis()
                val current = code?.takeIf { it.isCurrentAt(now) } ?: run {
                    // Never continue to display the previous code while calculating the next one.
                    code = null
                    withContext(Dispatchers.Default) { load(now) } ?: error("Missing TOTP field")
                }
                val displayAt = System.currentTimeMillis()
                if (!current.isCurrentAt(displayAt)) continue
                SessionManager.withActiveSessionNow(generation) {
                    code = current
                    remaining = Totp.remainingSeconds(current.period, displayAt)
                }
                delay(1000L - displayAt % 1000)
            }
        } catch (_: VaultLockedException) {
            onRevealChanged(false)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            failed = true
        } finally {
            code = null
        }
    }

    val visibleCode = code?.takeIf { it.isCurrentAt(System.currentTimeMillis()) }
        ?.takeIf { foreground && revealed && SessionManager.sessionGeneration == generation }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            when {
                visibleCode != null -> visibleCode.value.groupTotpDigits()
                revealed && failed -> "—"
                revealed && foreground -> stringResource(R.string.totp_refreshing)
                else -> "••••••"
            },
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.headlineSmall
        )
        if (visibleCode != null) {
            Text(stringResource(R.string.totp_remaining, remaining), style = MaterialTheme.typography.bodySmall)
        } else if (revealed && failed) {
            Text(
                stringResource(R.string.totp_generate_failed),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(
                onClick = {
                    if (revealed) code = null
                    onRevealChanged(!revealed)
                },
                enabled = foreground
            ) { Text(stringResource(if (revealed) R.string.totp_hide else R.string.totp_show)) }
            TextButton(onClick = {
                if (!foreground || copying) return@TextButton
                copying = true
                val epoch = foregroundEpoch
                scope.launch {
                    try {
                        val sample = withContext(Dispatchers.Default) { load(System.currentTimeMillis()) }
                        if (!foreground || epoch != foregroundEpoch || currentKey != reloadKey) return@launch
                        val copied = SessionManager.withActiveSessionNow(generation) {
                            // A slow read crossing the clock boundary must not copy an expired code.
                            sample != null && sample.isCurrentAt(System.currentTimeMillis()) &&
                                ClipboardHelper.copySensitive(context, codeLabel, sample.value, minOf(clipboardClearSeconds, 10))
                        }
                        onMessage(if (copied) copiedMessage else copyFailedMessage)
                    } catch (_: VaultLockedException) {
                        // A result from a locked or replaced session must not reach the clipboard.
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        if (foreground && epoch == foregroundEpoch) onMessage(copyFailedMessage)
                    } finally {
                        copying = false
                    }
                }
            }, enabled = foreground && !copying) { Text(stringResource(R.string.totp_copy)) }
        }
    }
}

private fun String.groupTotpDigits(): String = when (length) {
    6 -> chunked(3).joinToString(" ")
    8 -> chunked(4).joinToString(" ")
    else -> this
}

package com.offlinevault.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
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
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.offlinevault.R
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.TotpAccount
import com.offlinevault.data.repository.TotpDirectory
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.ui.components.SectionCard
import com.offlinevault.ui.components.SecureWindowEffect
import com.offlinevault.ui.components.TotpCodeControls
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.launch

private sealed interface DirectoryState {
    data object Loading : DirectoryState
    data object Failed : DirectoryState
    data class Ready(val directory: TotpDirectory) : DirectoryState
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TotpScreen(
    repository: PasswordRepository,
    onBack: () -> Unit,
    onEdit: (String) -> Unit,
    clipboardClearSeconds: Int
) {
    SecureWindowEffect(enabled = true)
    val generation by SessionManager.activeGeneration.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var retry by remember { mutableIntStateOf(0) }
    var revealed by remember(generation) { mutableStateOf<TotpAccount?>(null) }
    val directoryFlow = remember(repository, retry) {
        repository.observeTotpDirectory()
            .map<TotpDirectory?, DirectoryState> { it?.let { directory -> DirectoryState.Ready(directory) } ?: DirectoryState.Loading }
            .onStart { emit(DirectoryState.Loading) }
            .catch { cause ->
                if (cause is CancellationException) throw cause
                emit(DirectoryState.Failed)
            }
    }
    val state by directoryFlow.collectAsStateWithLifecycle(initialValue = DirectoryState.Loading)
    val directory = (state as? DirectoryState.Ready)?.directory?.takeIf { it.generation == generation }
    val loadingLabel = stringResource(R.string.totp_loading)

    Scaffold(
        topBar = {
            TopAppBar(title = { Text(stringResource(R.string.totp_title)) }, navigationIcon = {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.totp_back))
                }
            })
        },
        snackbarHost = { SnackbarHost(snackbar) }
    ) { insets ->
        when {
            state == DirectoryState.Failed -> Box(Modifier.fillMaxSize().padding(insets), contentAlignment = Alignment.Center) {
                Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(stringResource(R.string.totp_load_failed))
                    TextButton(onClick = { retry++ }) { Text(stringResource(R.string.totp_retry)) }
                }
            }
            directory == null -> Box(Modifier.fillMaxSize().padding(insets), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.semantics { contentDescription = loadingLabel })
            }
            else -> LazyColumn(
                Modifier.fillMaxSize().padding(insets),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                item(key = "guide") {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(stringResource(R.string.totp_clock_hint), style = MaterialTheme.typography.bodyMedium)
                        Text(
                            stringResource(R.string.totp_second_factor_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                if (directory.unreadableRecords > 0) {
                    item(key = "unreadable") {
                        SectionCard(Modifier.fillMaxWidth()) {
                            Text(stringResource(R.string.totp_unreadable, directory.unreadableRecords),
                                color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
                if (directory.accounts.isEmpty()) {
                    item(key = "empty") {
                        SectionCard(Modifier.fillMaxWidth()) {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(stringResource(R.string.totp_empty_title), style = MaterialTheme.typography.titleMedium)
                                Text(stringResource(R.string.totp_empty_body), style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }
                items(directory.accounts, key = { "${it.passwordId.length}:${it.passwordId}${it.fieldId}" }) { account ->
                    SectionCard(Modifier.fillMaxWidth()) {
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(account.label, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
                            Text(account.title, style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                            if (account.username.isNotBlank()) Text(
                                account.username, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            TotpCodeControls(
                                generation = directory.generation,
                                reloadKey = account,
                                revealed = revealed == account,
                                onRevealChanged = { show ->
                                    if (show) revealed = account else if (revealed == account) revealed = null
                                },
                                onMessage = { message -> scope.launch { snackbar.showSnackbar(message) } },
                                clipboardClearSeconds = clipboardClearSeconds
                            ) { now -> repository.generateTotpCode(account, directory.generation, now) }
                            TextButton(onClick = {
                                try {
                                    SessionManager.withActiveSessionNow(directory.generation) {
                                        revealed = null
                                        onEdit(account.passwordId)
                                    }
                                } catch (_: VaultLockedException) {
                                    // Never navigate from an expired directory.
                                }
                            }) { Text(stringResource(R.string.totp_edit_account)) }
                        }
                    }
                }
            }
        }
    }
}

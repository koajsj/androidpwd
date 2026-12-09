package com.offlinevault.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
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
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import com.offlinevault.R
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import com.offlinevault.data.repository.FolderRepository
import com.offlinevault.data.repository.PASSWORD_SEARCH_INPUT_LIMIT
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.PasswordSearchCollection
import com.offlinevault.data.repository.PasswordSearchMatches
import com.offlinevault.data.repository.PasswordSearchRef
import com.offlinevault.data.repository.PasswordSearchSnapshot
import com.offlinevault.data.repository.VaultRepository
import com.offlinevault.data.repository.filterSearchRows
import com.offlinevault.data.repository.passwordSearchTerms
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.ui.components.CredentialMoveDialog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private class SearchContent(val snapshot: PasswordSearchSnapshot, val vaultNames: Map<String, String>)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun VaultSearchScreen(
    generation: Long,
    currentVaultId: String,
    lifecycle: Lifecycle,
    passwords: PasswordRepository,
    vaults: VaultRepository,
    folders: FolderRepository,
    onBack: () -> Unit,
    onOpenItem: (String) -> Unit
) {
    val focusManager = LocalFocusManager.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }
    var currentOnly by remember(generation) { mutableStateOf(false) }
    var collection by remember(generation) { mutableStateOf(PasswordSearchCollection.ALL) }
    var query by remember(generation) { mutableStateOf("") }
    var tag by remember(generation) { mutableStateOf("") }
    var retry by remember { mutableIntStateOf(0) }
    val selectedVault = if (currentOnly) currentVaultId else null
    var content by remember(generation, selectedVault, retry) { mutableStateOf<SearchContent?>(null) }
    var failed by remember(generation, selectedVault, retry) { mutableStateOf(false) }
    val loaded = content
    var matches by remember(loaded, query, tag, collection) { mutableStateOf<PasswordSearchMatches?>(null) }
    var selecting by remember(generation) { mutableStateOf(false) }
    var selected by remember(generation, loaded, query, tag, collection) {
        mutableStateOf<Set<PasswordSearchRef>>(emptySet())
    }
    var busy by remember(generation) { mutableStateOf(false) }
    var moveRequest by remember(generation, loaded) { mutableStateOf<Set<PasswordSearchRef>?>(null) }

    moveRequest?.let { selection ->
        CredentialMoveDialog(
            selected = selection,
            vaultNames = loaded?.vaultNames.orEmpty(),
            folders = folders,
            passwords = passwords,
            generation = generation,
            initialVaultId = null,
            onDismiss = { moveRequest = null },
            onFinished = { message ->
                moveRequest = null
                selected = emptySet()
                selecting = false
                retry++
                scope.launch { snackbar.showSnackbar(message) }
            }
        )
    }

    fun exitSelection() {
        if (busy) return
        selected = emptySet()
        selecting = false
    }

    BackHandler(enabled = selecting || busy) { exitSelection() }

    fun changeFavorites(favorite: Boolean) {
        if (busy || selected.isEmpty()) return
        val requested = selected.toSet()
        busy = true
        scope.launch {
            val message = try {
                val updated = passwords.setSearchFavorites(requested, favorite, generation)
                SessionManager.withActiveSessionNow(generation) {
                    resources.getString(R.string.vault_search_batch_done, updated)
                }
            } catch (e: DatabaseWriteOutcomeException) {
                resources.getString(
                    if (e.committed) R.string.vault_search_batch_committed
                    else R.string.vault_search_batch_uncertain
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: VaultLockedException) {
                null
            } catch (_: Exception) {
                resources.getString(R.string.vault_search_batch_failed)
            } finally {
                busy = false
                exitSelection()
                // Refresh the flags even after an uncertain commit; never replay the operation.
                retry++
            }
            if (message != null) snackbar.showSnackbar(message)
        }
    }

    LaunchedEffect(generation, lifecycle, selectedVault, retry) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            failed = false
            try {
                val snapshot = withContext(Dispatchers.Default) {
                    SessionManager.requireActiveSession(generation)
                    val names = vaults.allOnce().associate { it.id to it.name }
                    val data = passwords.searchSnapshot(selectedVault, generation)
                    SearchContent(data, names)
                }
                SessionManager.withActiveSessionNow(generation) { content = snapshot }
                // Drop the metadata cache when leaving this destination or the foreground.
                awaitCancellation()
            } catch (e: CancellationException) {
                throw e
            } catch (_: VaultLockedException) {
                // The generation-keyed navigation host will leave this destination on lock.
            } catch (_: Exception) {
                failed = true
            } finally {
                content = null
            }
        }
    }

    LaunchedEffect(loaded, query, tag, collection, generation) {
        if (loaded == null) return@LaunchedEffect
        try {
            val result = withContext(Dispatchers.Default) {
                filterSearchRows(loaded.snapshot.rows, query, tag, collection)
            }
            SessionManager.withActiveSessionNow(generation) { matches = result }
        } catch (_: VaultLockedException) {
            matches = null
        }
    }

    val terms = remember(query) { passwordSearchTerms(query) }
    val result = matches
    val grouped = remember(result) { result?.rows.orEmpty().groupBy { it.vaultId } }
    val noName = stringResource(R.string.vault_search_unnamed)
    val loading = stringResource(R.string.vault_search_loading)
    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            if (selecting && selected.isNotEmpty()) {
                Surface(tonalElevation = 2.dp) {
                    Column(Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal = 16.dp)) {
                        Text(stringResource(R.string.vault_search_selected, selected.size),
                            style = MaterialTheme.typography.labelLarge)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton(onClick = { moveRequest = selected.toSet() }, enabled = !busy) {
                                Text(stringResource(R.string.move_action))
                            }
                            TextButton(onClick = { changeFavorites(true) }, enabled = !busy) {
                                Text(stringResource(R.string.vault_search_batch_favorite))
                            }
                            TextButton(onClick = { changeFavorites(false) }, enabled = !busy) {
                                Text(stringResource(R.string.vault_search_batch_unfavorite))
                            }
                        }
                    }
                }
            }
        },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.vault_search_title)) },
                navigationIcon = {
                    IconButton(onClick = { if (selecting) exitSelection() else onBack() }, enabled = !busy) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.vault_search_back))
                    }
                },
                actions = {
                    if (selecting || result?.rows?.isNotEmpty() == true) {
                        TextButton(
                            enabled = !busy,
                            onClick = { if (selecting) exitSelection() else selecting = true }
                        ) {
                            Text(stringResource(
                                if (selecting) R.string.vault_search_cancel_selection else R.string.vault_search_select
                            ))
                        }
                    }
                }
            )
        }
    ) { insets ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(insets),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
        ) {
            item("controls") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = query, onValueChange = { query = it.take(PASSWORD_SEARCH_INPUT_LIMIT) },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(stringResource(R.string.vault_search_query)) },
                        singleLine = true, keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                        keyboardActions = KeyboardActions(onSearch = { focusManager.clearFocus() })
                    )
                    OutlinedTextField(
                        value = tag, onValueChange = { tag = it.take(PASSWORD_SEARCH_INPUT_LIMIT) },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(stringResource(R.string.vault_search_tag)) },
                        singleLine = true, keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                        keyboardActions = KeyboardActions(onSearch = { focusManager.clearFocus() })
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = !currentOnly, onClick = { currentOnly = false },
                            enabled = !busy,
                            label = { Text(stringResource(R.string.vault_search_all)) }
                        )
                        FilterChip(
                            selected = currentOnly, enabled = !busy && currentVaultId.isNotBlank(), onClick = { currentOnly = true },
                            label = { Text(stringResource(R.string.vault_search_current)) }
                        )
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        PasswordSearchCollection.entries.forEach { candidate ->
                            val title = when (candidate) {
                                PasswordSearchCollection.ALL -> R.string.vault_search_any
                                PasswordSearchCollection.FAVORITES -> R.string.vault_search_favorite
                                PasswordSearchCollection.RECENTLY_ADDED -> R.string.vault_search_recent_added
                                PasswordSearchCollection.RECENTLY_UPDATED -> R.string.vault_search_recent_updated
                            }
                            FilterChip(
                                selected = collection == candidate,
                                enabled = !busy,
                                onClick = { collection = candidate },
                                label = { Text(stringResource(title)) }
                            )
                        }
                    }
                }
            }
            when {
                failed -> item("status") {
                    Column(Modifier.padding(vertical = 16.dp)) {
                        Text(stringResource(R.string.vault_search_failed), color = MaterialTheme.colorScheme.error)
                        TextButton(onClick = { retry++ }) { Text(stringResource(R.string.vault_search_retry)) }
                    }
                }
                result == null -> item("status") {
                    Box(Modifier.fillMaxWidth().padding(16.dp), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(Modifier.semantics { contentDescription = loading })
                    }
                }
                else -> {
                    item("status") {
                        Column(Modifier.padding(vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                if (result.matchCount == 0) stringResource(R.string.vault_search_empty)
                                else stringResource(R.string.vault_search_count, result.matchCount),
                                style = MaterialTheme.typography.bodyMedium
                            )
                            if (result.matchCount > result.rows.size) {
                                Text(stringResource(R.string.vault_search_limited, result.rows.size),
                                    style = MaterialTheme.typography.bodySmall)
                            }
                            val unreadable = loaded?.snapshot?.unreadableCount ?: 0
                            if (unreadable > 0) {
                                Text(stringResource(R.string.vault_search_unreadable, unreadable),
                                    color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    for ((vaultId, rows) in grouped) {
                        item("vault:$vaultId") {
                            Text(
                                loaded?.vaultNames?.get(vaultId) ?: noName,
                                modifier = Modifier.padding(top = 12.dp, bottom = 4.dp).semantics { heading() },
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 2, overflow = TextOverflow.Ellipsis
                            )
                        }
                        items(rows, key = { "record:${it.id}" }) { row ->
                            val ref = PasswordSearchRef(row.id, row.vaultId)
                            val checked = ref in selected
                            ListItem(
                                modifier = if (selecting) Modifier.toggleable(
                                    value = checked, enabled = !busy, role = Role.Checkbox,
                                    onValueChange = { next ->
                                        if (!busy) selected = if (next) selected + ref else selected - ref
                                    }
                                ) else Modifier.clickable {
                                    try {
                                        SessionManager.withActiveSessionNow(generation) { onOpenItem(row.id) }
                                    } catch (_: VaultLockedException) { /* No navigation from a stale result. */ }
                                },
                                leadingContent = if (selecting) {
                                    { Checkbox(checked = checked, onCheckedChange = null, enabled = !busy) }
                                } else null,
                                headlineContent = {
                                    Text(highlightSearch(row.title.ifBlank { noName }, terms),
                                        maxLines = 2, overflow = TextOverflow.Ellipsis)
                                },
                                supportingContent = {
                                    Column {
                                        if (row.username.isNotBlank()) Text(highlightSearch(row.username, terms),
                                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        if (row.url.isNotBlank()) Text(highlightSearch(row.url, terms),
                                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        if (row.tags.isNotEmpty()) Text(
                                            highlightSearch(row.tags.joinToString(" · "), terms + listOfNotNull(tag.trim().takeIf { it.isNotEmpty() })),
                                            maxLines = 1, overflow = TextOverflow.Ellipsis,
                                            style = MaterialTheme.typography.labelMedium
                                        )
                                    }
                                }
                            )
                            HorizontalDivider()
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun highlightSearch(text: String, terms: List<String>): AnnotatedString {
    val foreground = MaterialTheme.colorScheme.onTertiaryContainer
    val background = MaterialTheme.colorScheme.tertiaryContainer
    return remember(text, terms, foreground, background) {
        buildAnnotatedString {
            append(text)
            for (term in terms) {
                val start = text.indexOf(term, ignoreCase = true)
                if (start >= 0) addStyle(SpanStyle(color = foreground, background = background), start, start + term.length)
            }
        }
    }
}

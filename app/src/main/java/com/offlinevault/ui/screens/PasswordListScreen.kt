package com.offlinevault.ui.screens

import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import com.offlinevault.R
import android.view.autofill.AutofillManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.ripple
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.offlinevault.data.backup.ImportResult
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.model.TagCodec
import com.offlinevault.data.repository.FolderRepository
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.PasswordSearchRef
import com.offlinevault.data.repository.VaultFolder
import com.offlinevault.security.PasswordStrengthChecker
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.ui.components.BackupImportSource
import com.offlinevault.ui.components.CardShape
import com.offlinevault.ui.components.CredentialMoveDialog
import com.offlinevault.ui.components.FolderManagerDialog
import com.offlinevault.ui.components.ImportPreviewState
import com.offlinevault.ui.components.ImportReview
import com.offlinevault.ui.components.ImportReviewCache
import com.offlinevault.ui.components.ImportReviewDialog
import com.offlinevault.ui.components.PasswordVisualField
import com.offlinevault.ui.components.RiskChip
import com.offlinevault.ui.components.rememberBackupImportEntry
import com.offlinevault.utils.ImportFormatDetector
import com.offlinevault.utils.toUserMessage
import com.offlinevault.viewmodel.PasswordListViewModel
import com.offlinevault.viewmodel.SortOrder
import com.offlinevault.viewmodel.ListFilter
import com.offlinevault.ui.components.VaultTextField
import kotlinx.coroutines.launch
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun PasswordListScreen(
    viewModel: PasswordListViewModel,
    generation: Long,
    importReviewCache: ImportReviewCache,
    passwords: PasswordRepository,
    folders: FolderRepository,
    onOpenItem: (String) -> Unit,
    onAddItem: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenSearch: () -> Unit,
    onOpenHealth: () -> Unit,
    onOpenTotp: () -> Unit,
    onLock: () -> Unit
) {
    val items by viewModel.tiaomu.collectAsStateWithLifecycle()
    val query by viewModel.sousuoChaxun.collectAsStateWithLifecycle()
    val tags by viewModel.biaoqianLiebiao.collectAsStateWithLifecycle()
    val activeTags by viewModel.activeTags.collectAsStateWithLifecycle()
    val vaultName by viewModel.mimakuMingcheng.collectAsStateWithLifecycle()
    val vaults by viewModel.vaults.collectAsStateWithLifecycle()
    val currentVaultId by viewModel.currentVaultId.collectAsStateWithLifecycle()
    val activeFolder by viewModel.activeFolder.collectAsStateWithLifecycle()
    val currentFolder = activeFolder?.takeIf { it.vaultId == currentVaultId }
    val errorMessage by viewModel.cuowuXinxi.collectAsStateWithLifecycle()
    val selectedIds by viewModel.selectedIds.collectAsStateWithLifecycle()
    val sortOrder by viewModel.sortOrder.collectAsStateWithLifecycle()
    val listFilter by viewModel.listFilter.collectAsStateWithLifecycle()
    val batchBusy by viewModel.batchBusy.collectAsStateWithLifecycle()
    val selectionMode = selectedIds.isNotEmpty()

    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    var importJsonPasswordPrompt by remember { mutableStateOf(false) }
    var pendingImportJson by remember { mutableStateOf<String?>(null) }
    val importPreview = remember(generation) { ImportPreviewState(generation) }
    var importReview by remember(generation) { mutableStateOf<ImportReview?>(null) }
    var showSort by remember { mutableStateOf(false) }
    var confirmBatchDelete by remember { mutableStateOf(false) }
    var showBatchMenu by remember { mutableStateOf(false) }
    var showBatchTags by remember { mutableStateOf(false) }
    var batchTags by remember { mutableStateOf("") }
    var showVaultPicker by remember { mutableStateOf(false) }
    var showCreateVault by remember { mutableStateOf(false) }
    var showRenameVault by remember { mutableStateOf(false) }
    var confirmVaultDelete by remember { mutableStateOf(false) }
    var vaultNameDraft by remember { mutableStateOf("") }
    var manageFolders by remember(currentVaultId) { mutableStateOf(false) }
    var moveRequest by remember(currentVaultId) { mutableStateOf<Set<PasswordSearchRef>?>(null) }
    var folderOptions by remember(currentVaultId) { mutableStateOf<List<VaultFolder>?>(null) }
    var foldersFailed by remember(currentVaultId) { mutableStateOf(false) }
    var folderLoadAttempts by remember(currentVaultId) { mutableStateOf(0) }

    LaunchedEffect(currentVaultId, generation, folderLoadAttempts) {
        if (currentVaultId.isBlank()) return@LaunchedEffect
        foldersFailed = false
        folderOptions = null
        val vaultId = currentVaultId
        try {
            folders.observe(vaultId).collect { rows ->
                SessionManager.withActiveSessionNow(generation) {
                    folderOptions = rows
                    val id = viewModel.activeFolder.value?.takeIf { it.vaultId == vaultId }?.folderId
                    if (id != null && rows.none { it.id == id }) viewModel.filterFolder(vaultId, false, null)
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: VaultLockedException) {
            folderOptions = null
        } catch (_: Exception) {
            foldersFailed = true
        }
    }

    // While selecting, the system back button exits selection instead of leaving the screen.
    BackHandler(enabled = selectionMode) { viewModel.clearSelection() }

    // Autofill enablement nudge: shown until the user enables Offline Vault as the system service.
    val autofillManager = remember { context.getSystemService(AutofillManager::class.java) }
    val autofillSupported = remember {
        runCatching { autofillManager?.isAutofillSupported == true }.getOrDefault(false)
    }
    var autofillEnabled by remember {
        mutableStateOf(runCatching { autofillManager?.hasEnabledAutofillServices() == true }.getOrDefault(false))
    }
    // Session dismiss (✕) hides until next launch; "不再提示" persists across launches.
    var autofillBannerDismissed by remember { mutableStateOf(false) }
    val autofillBannerHidden by viewModel.autofillBannerHidden.collectAsStateWithLifecycle()
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        autofillEnabled = runCatching { autofillManager?.hasEnabledAutofillServices() == true }.getOrDefault(false)
    }

    fun toast(msg: String) = scope.launch { snackbar.showSnackbar(msg) }
    fun showImportResult(result: ImportResult) {
        if (result.commitReceipt == null) toast(result.toUserMessage(resources))
        else importReview = importReviewCache.record(result)
    }

    if (manageFolders && folderOptions != null) {
        FolderManagerDialog(
            vaultId = currentVaultId,
            generation = generation,
            repository = folders,
            folders = folderOptions.orEmpty(),
            filtered = currentFolder != null,
            selectedFolderId = currentFolder?.folderId,
            onSelect = { filter, id ->
                viewModel.filterFolder(currentVaultId, filter, id)
                manageFolders = false
            },
            onDismiss = { manageFolders = false }
        )
    }
    moveRequest?.let { selection ->
        CredentialMoveDialog(
            selected = selection,
            vaultNames = vaults.associate { it.id to it.name },
            folders = folders,
            passwords = passwords,
            generation = generation,
            initialVaultId = currentVaultId,
            onDismiss = { moveRequest = null },
            onFinished = { message ->
                moveRequest = null
                viewModel.clearSelection()
                toast(message)
            }
        )
    }

    androidx.compose.runtime.LaunchedEffect(errorMessage) {
        errorMessage?.let {
            snackbar.showSnackbar(it)
            viewModel.qingchuCuowu()
        }
    }

    fun showImportOptions(text: String, kind: ImportFormatDetector.Kind) {
        if (kind == ImportFormatDetector.Kind.EMPTY) {
            toast("导入内容为空")
            return
        }
        if (kind == ImportFormatDetector.Kind.TOO_LARGE) {
            toast("导入内容超过 10 MB 限制")
            return
        }
        if (kind == ImportFormatDetector.Kind.CSV) {
            val targetVaultId = viewModel.dangqianMimakuId()
            importPreview.prepare(
                submit = { strategy ->
                    viewModel.daoruCsv(text, targetVaultId, generation, strategy, ::showImportResult)
                },
                onError = { toast(it ?: "无法预览 CSV") }
            ) { publish ->
                viewModel.yulanCsvDaoru(text, targetVaultId, generation) { result ->
                    publish(result.preview, result.errorMessage)
                }
            }
        } else {
            pendingImportJson = text
            importJsonPasswordPrompt = true
        }
    }

    suspend fun handleImportText(text: String, sourceName: String, generation: Long) {
        val kind = withContext(Dispatchers.Default) { ImportFormatDetector.inspect(sourceName, text) }
        try {
            SessionManager.withActiveSessionNow(generation) { showImportOptions(text, kind) }
        } catch (_: com.offlinevault.security.VaultLockedException) {
            toast("密码库已锁定，请解锁后重新导入")
        }
    }

    fun previewJsonImport(text: String, password: String) {
        importPreview.prepare(
            submit = { strategy ->
                viewModel.daoruJson(text, password, generation, strategy, ::showImportResult)
            },
            onError = { toast(it ?: "无法预览备份") }
        ) { publish ->
            viewModel.yulanJsonDaoru(text, password, generation) { result ->
                publish(result.preview, result.errorMessage)
            }
        }
    }

    val startImport = rememberBackupImportEntry(
        generation = generation,
        canStart = {
            !viewModel.isImporting && importReview == null && pendingImportJson == null && !importPreview.hasRequest
        },
        pendingReview = viewModel::pendingImportReview,
        onReview = { importReview = importReviewCache.reopen(it) },
        onImportText = { text, sourceName, requestGeneration, _ ->
            handleImportText(text, sourceName, requestGeneration)
        },
        onMessage = { toast(it) }
    )

    Scaffold(
        containerColor = androidx.compose.ui.graphics.Color.Transparent,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            val barColors = TopAppBarDefaults.topAppBarColors(
                containerColor = androidx.compose.ui.graphics.Color.Transparent,
                titleContentColor = MaterialTheme.colorScheme.onBackground
            )
            if (selectionMode) {
                TopAppBar(
                    title = { Text("已选 ${selectedIds.size} 项", fontWeight = FontWeight.Bold) },
                    navigationIcon = {
                        IconButton(onClick = { viewModel.clearSelection() }) {
                            Icon(Icons.Filled.Close, contentDescription = "退出多选")
                        }
                    },
                    actions = {
                        Box {
                            IconButton(onClick = { showBatchMenu = true }, enabled = !batchBusy) { Icon(Icons.Filled.MoreVert, contentDescription = "批量管理") }
                            DropdownMenu(expanded = showBatchMenu, onDismissRequest = { showBatchMenu = false }) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.list_select_visible)) },
                                    onClick = { showBatchMenu = false; viewModel.selectVisible() }
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.move_action)) },
                                    enabled = currentVaultId.isNotBlank() && vaults.isNotEmpty(),
                                    onClick = {
                                        showBatchMenu = false
                                        moveRequest = selectedIds.mapTo(linkedSetOf()) { PasswordSearchRef(it, currentVaultId) }
                                    }
                                )
                                listOf("收藏所选" to true, "取消收藏" to false).forEach { (title, favorite) ->
                                    DropdownMenuItem(text = { Text(title) }, onClick = {
                                        showBatchMenu = false
                                        viewModel.updateSelected(favorite = favorite) { ok, count -> toast(if (ok) "已更新 $count 项" else "更新失败，未完成批量修改") }
                                    })
                                }
                                DropdownMenuItem(text = { Text("替换所选标签") }, onClick = { showBatchMenu = false; batchTags = ""; showBatchTags = true })
                            }
                        }
                        IconButton(onClick = { confirmBatchDelete = true }, enabled = !batchBusy) {
                            Icon(Icons.Filled.Delete, contentDescription = "删除所选", tint = MaterialTheme.colorScheme.error)
                        }
                    },
                    colors = barColors
                )
            } else {
                TopAppBar(
                    title = {
                        TextButton(
                            onClick = { showVaultPicker = true },
                            contentPadding = PaddingValues(0.dp)
                        ) {
                            Text(vaultName.ifEmpty { "我的密码" }, fontWeight = FontWeight.SemiBold,
                                style = MaterialTheme.typography.titleLarge,
                                maxLines = 1, overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false))
                            Icon(Icons.Filled.ArrowDropDown, contentDescription = "切换密码库")
                        }
                    },
                    actions = {
                        Box {
                            IconButton(onClick = { showSort = true }) {
                                Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.list_actions))
                            }
                            DropdownMenu(expanded = showSort, onDismissRequest = { showSort = false }) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.vault_search_title)) },
                                    onClick = { showSort = false; onOpenSearch() }
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.list_open_health)) },
                                    onClick = { showSort = false; onOpenHealth() }
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.list_open_totp)) },
                                    onClick = { showSort = false; onOpenTotp() }
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.list_lock_now)) },
                                    onClick = { showSort = false; onLock() }
                                )
                                androidx.compose.material3.HorizontalDivider()
                                DropdownMenuItem(
                                    text = { Text("导入密码") },
                                    leadingIcon = { Icon(ImageVector.vectorResource(R.drawable.ic_download), contentDescription = null) },
                                    onClick = { showSort = false; startImport(BackupImportSource.DOCUMENTS, false) }
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.backup_import_file_manager)) },
                                    onClick = { showSort = false; startImport(BackupImportSource.FILE_MANAGER, false) }
                                )
                                DropdownMenuItem(
                                    text = { Text("粘贴导入") },
                                    onClick = { showSort = false; startImport(BackupImportSource.PASTE, false) }
                                )
                                androidx.compose.material3.HorizontalDivider()
                                SortMenuItem("最近更新", SortOrder.UPDATED, sortOrder) {
                                    viewModel.setSortOrder(it); showSort = false
                                }
                                SortMenuItem("标题", SortOrder.TITLE, sortOrder) {
                                    viewModel.setSortOrder(it); showSort = false
                                }
                                SortMenuItem("密码强度（弱在前）", SortOrder.STRENGTH, sortOrder) {
                                    viewModel.setSortOrder(it); showSort = false
                                }
                            }
                        }
                        IconButton(onClick = onOpenSettings) {
                            Icon(Icons.Filled.Settings, contentDescription = "设置")
                        }
                    },
                    colors = barColors
                )
            }
        },
        floatingActionButton = {
            if (!selectionMode) {
                ExtendedFloatingActionButton(
                    onClick = onAddItem,
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                    icon = { Icon(Icons.Filled.Add, contentDescription = null) },
                    text = { Text("添加密码") }
                )
            }
        }
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .wrapContentWidth()
                .widthIn(max = 840.dp)
                .padding(padding)
                .padding(horizontal = 16.dp)
        ) {
            if (autofillSupported && !autofillEnabled && !autofillBannerDismissed && !autofillBannerHidden) {
                Column(
                    Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(start = 14.dp, end = 4.dp, top = 8.dp, bottom = 4.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("开启自动填充", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            Text(
                                "在其他应用和网页中自动填充、保存账号，需先在系统设置中启用。",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        IconButton(onClick = { autofillBannerDismissed = true }) {
                            Icon(Icons.Filled.Close, contentDescription = "忽略", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
                        TextButton(onClick = { viewModel.buZaiTishiZidongTianchong() }) {
                            Text("不再提示", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        TextButton(onClick = onOpenSettings) { Text("去设置") }
                    }
                }
                Spacer(Modifier.height(8.dp))
            }

            OutlinedTextField(
                value = query,
                onValueChange = viewModel::shezhiChaxun,
                label = { Text(stringResource(R.string.list_search_label)) },
                placeholder = { Text("搜索标题、账号、网址或标签…") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                trailingIcon = {
                    if (query.isNotEmpty()) IconButton(onClick = { viewModel.shezhiChaxun("") }) {
                        Icon(Icons.Filled.Close, contentDescription = "清除搜索")
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = MaterialTheme.colorScheme.primary,
                    unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant,
                    focusedContainerColor = MaterialTheme.colorScheme.surface,
                    unfocusedContainerColor = MaterialTheme.colorScheme.surface
                )
            )

            val folderLabel = when {
                currentFolder == null -> stringResource(R.string.folder_all_items)
                currentFolder.folderId == null -> stringResource(R.string.folder_unfiled)
                else -> folderOptions?.firstOrNull { it.id == currentFolder.folderId }?.name
                    ?: stringResource(R.string.folder_title)
            }
            TextButton(
                onClick = {
                    if (foldersFailed) folderLoadAttempts++ else manageFolders = true
                },
                enabled = !batchBusy && !selectionMode && (foldersFailed || folderOptions != null)
            ) {
                Text(if (foldersFailed) stringResource(R.string.folder_load_retry)
                else stringResource(R.string.folder_filter_label, folderLabel), maxLines = 2, overflow = TextOverflow.Ellipsis)
            }

            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                items(ListFilter.entries.toList()) { filter ->
                    FilterChip(selected = listFilter == filter, enabled = !batchBusy, onClick = { viewModel.setFilter(filter) },
                        label = {
                            Text(when (filter) {
                                ListFilter.ALL -> "全部"
                                ListFilter.FAVORITES -> "收藏"
                                ListFilter.WEAK -> "弱密码"
                                ListFilter.RECENT -> stringResource(R.string.list_recently_changed)
                            })
                        })
                }
            }
            if (tags.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(tags, key = { it.lowercase(Locale.ROOT) }) { tag ->
                        FilterChip(
                            selected = activeTags.any { it.equals(tag, ignoreCase = true) },
                            enabled = !batchBusy,
                            onClick = { viewModel.qiehuanBiaoqian(tag) },
                            label = { Text(tag) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                                selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer
                            )
                        )
                    }
                }
            }

            Spacer(Modifier.height(12.dp))
            Text(
                "${items.size} 项密码",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 4.dp)
            )
            Spacer(Modifier.height(8.dp))

            if (items.isEmpty()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.padding(24.dp)) {
                        Icon(Icons.Filled.Search, contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(32.dp))
                        Spacer(Modifier.height(16.dp))
                        val hasFilters = query.isNotBlank() || activeTags.isNotEmpty() || listFilter != ListFilter.ALL ||
                            currentFolder != null
                        Text(if (!hasFilters) "第一项密码，从这里开始" else "没有匹配的密码",
                            style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(8.dp))
                        Text(if (!hasFilters) "点击“添加密码”，或从右上角菜单导入。" else "试试其他关键词，或取消筛选。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                        if (hasFilters) {
                            TextButton(onClick = viewModel::clearSearchFilters) {
                                Text(stringResource(R.string.list_clear_filters))
                            }
                        }
                    }
                }
            } else {
                LazyColumn(
                    contentPadding = PaddingValues(bottom = 90.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    items(items, key = { it.id }, contentType = { "password" }) { item ->
                        PasswordCard(
                            item = item,
                            query = query.trim(),
                            modifier = Modifier.animateItem(fadeInSpec = null, fadeOutSpec = null, placementSpec = tween(180)),
                            selected = item.id in selectedIds,
                            selectionMode = selectionMode,
                            onClick = {
                                if (!batchBusy) {
                                    if (selectionMode) viewModel.toggleSelected(item.id) else onOpenItem(item.id)
                                }
                            },
                            onLongClick = { if (!batchBusy) viewModel.toggleSelected(item.id) },
                            onToggleFavorite = { viewModel.toggleFavorite(item.id, !item.favorite) }
                        )
                    }
                }
            }
        }
    }

    if (showVaultPicker) {
        AlertDialog(
            onDismissRequest = { showVaultPicker = false },
            title = { Text("密码库") },
            text = {
                Column(
                    Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp)
                        .verticalScroll(rememberScrollState())
                        .selectableGroup()
                ) {
                    Text(
                        "选择要查看的密码库。每个密码库的数据独立保存。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(8.dp))
                    vaults.forEach { vault ->
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .heightIn(min = 48.dp)
                                .selectable(
                                    selected = vault.id == viewModel.dangqianMimakuId(),
                                    role = androidx.compose.ui.semantics.Role.RadioButton,
                                    onClick = {
                                        viewModel.qiehuanMimaku(vault.id)
                                        showVaultPicker = false
                                    }
                                )
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            RadioButton(
                                selected = vault.id == viewModel.dangqianMimakuId(),
                                onClick = null
                            )
                            Spacer(Modifier.size(12.dp))
                            Text(
                                vault.name,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    TextButton(onClick = {
                        showVaultPicker = false
                        vaultNameDraft = ""
                        showCreateVault = true
                    }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Spacer(Modifier.size(6.dp))
                        Text("新建密码库")
                    }
                    TextButton(
                        onClick = {
                            showVaultPicker = false
                            vaultNameDraft = vaultName
                            showRenameVault = true
                        },
                        enabled = vaultName.isNotBlank()
                    ) {
                        Icon(Icons.Filled.Edit, contentDescription = null)
                        Spacer(Modifier.size(6.dp))
                        Text("重命名当前密码库")
                    }
                    TextButton(
                        onClick = {
                            showVaultPicker = false
                            confirmVaultDelete = true
                        },
                        enabled = vaults.size > 1,
                        colors = androidx.compose.material3.ButtonDefaults.textButtonColors(
                            contentColor = MaterialTheme.colorScheme.error
                        )
                    ) {
                        Icon(Icons.Filled.Delete, contentDescription = null)
                        Spacer(Modifier.size(6.dp))
                        Text(if (vaults.size > 1) "删除当前密码库" else "至少保留一个密码库")
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showVaultPicker = false }) { Text("完成") } }
        )
    }

    if (showCreateVault || showRenameVault) {
        val creating = showCreateVault
        AlertDialog(
            onDismissRequest = {
                showCreateVault = false
                showRenameVault = false
            },
            title = { Text(if (creating) "新建密码库" else "重命名密码库") },
            text = {
                Column {
                    Text(
                        if (creating) "创建后会自动切换到新密码库。" else "仅修改显示名称，不影响其中的密码数据。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = vaultNameDraft,
                        onValueChange = { vaultNameDraft = it.take(40) },
                        label = { Text("密码库名称") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val action: ((Boolean, String?) -> Unit) -> Unit = if (creating) {
                        { callback -> viewModel.xinjianMimaku(vaultNameDraft, callback) }
                    } else {
                        { callback -> viewModel.chongmingmingMimaku(vaultNameDraft, callback) }
                    }
                    action { success, message ->
                        if (success) {
                            showCreateVault = false
                            showRenameVault = false
                            toast(if (creating) "已创建密码库" else "已重命名密码库")
                        } else {
                            toast(message ?: "操作失败")
                        }
                    }
                }, enabled = vaultNameDraft.isNotBlank()) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = {
                    showCreateVault = false
                    showRenameVault = false
                }) { Text("取消") }
            }
        )
    }

    if (confirmVaultDelete) {
        AlertDialog(
            onDismissRequest = { confirmVaultDelete = false },
            title = { Text("删除“${vaultName.ifBlank { "当前密码库" }}”吗？") },
            text = {
                Text(
                    "其中的所有密码、回收站项目和密码历史都会永久删除，无法恢复。将自动切换到另一个密码库。"
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.shanchuDangqianMimaku { success, message ->
                        confirmVaultDelete = false
                        toast(if (success) "已删除密码库" else (message ?: "删除失败"))
                    }
                }) { Text("永久删除", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmVaultDelete = false }) { Text("取消") } }
        )
    }

    if (importJsonPasswordPrompt) {
        var password by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { importJsonPasswordPrompt = false; pendingImportJson = null },
            title = { Text("恢复备份") },
            text = {
                Column {
                    Text(
                        "请输入创建此备份时使用的密码。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(12.dp))
                    PasswordVisualField(value = password, onValueChange = { password = it }, label = "备份密码", revealed = false)
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        importJsonPasswordPrompt = false
                        val json = pendingImportJson
                        pendingImportJson = null
                        if (json != null) previewJsonImport(json, password)
                    },
                    enabled = password.isNotEmpty()
                ) { Text("继续") }
            },
            dismissButton = {
                TextButton(onClick = { importJsonPasswordPrompt = false; pendingImportJson = null }) { Text("取消") }
            }
        )
    }

    importPreview.Dialog()

    importReview?.let { review ->
        ImportReviewDialog(
            review = review,
            onDismiss = { if (importReview === review) importReview = null },
            onReviewed = { receipt ->
                if (importReview === review) {
                    viewModel.confirmImportReviewed(receipt, generation)
                    importReviewCache.forget(receipt)
                }
            }
        )
    }

    if (showBatchTags) {
        AlertDialog(onDismissRequest = { showBatchTags = false }, title = { Text("替换所选标签") },
            text = { Column {
                Text("将替换 ${selectedIds.size} 项的全部标签；留空会清除标签。每行一个标签。")
                VaultTextField(batchTags, { batchTags = it }, "新标签", singleLine = false)
            } }, confirmButton = { TextButton(onClick = {
                showBatchTags = false
                viewModel.updateSelected(tags = batchTags) { ok, count -> toast(if (ok) "已更新 $count 项标签" else "标签更新失败") }
            }, enabled = !batchBusy) { Text("确认替换") } },
            dismissButton = { TextButton(onClick = { showBatchTags = false }) { Text("取消") } })
    }
    if (confirmBatchDelete) {
        AlertDialog(
            onDismissRequest = { confirmBatchDelete = false },
            title = { Text("删除所选密码？") },
            text = { Text("选中的 ${selectedIds.size} 项将被移到回收站，30 天后自动永久删除。期间可在「设置 → 回收站」中恢复。") },
            confirmButton = {
                TextButton(onClick = {
                    confirmBatchDelete = false
                    viewModel.deleteSelected { ok, count ->
                        toast(if (ok) "已移到回收站 $count 项" else "删除失败")
                    }
                }) { Text("移到回收站", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmBatchDelete = false }) { Text("取消") } }
        )
    }
}

@Composable
private fun SortMenuItem(
    label: String,
    order: SortOrder,
    current: SortOrder,
    onPick: (SortOrder) -> Unit
) {
    DropdownMenuItem(
        text = { Text(label) },
        onClick = { onPick(order) },
        leadingIcon = {
            if (order == current) {
                Icon(Icons.Filled.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            }
        }
    )
}

@OptIn(ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)
@Composable
private fun PasswordCard(
    item: PasswordEntity,
    query: String,
    modifier: Modifier = Modifier,
    selected: Boolean,
    selectionMode: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
    onToggleFavorite: () -> Unit
) {
    val level = PasswordStrengthChecker.levelFor(item.strengthScore)
    val tagList = remember(item.tags) { TagCodec.decode(item.tags) }

    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.99f else 1f, tween(140), label = "cardPress")

    val borderColor = if (selected) MaterialTheme.colorScheme.primary
    else MaterialTheme.colorScheme.outlineVariant
    val containerColor by animateColorAsState(
        if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
        tween(160), label = "credentialSelection")
    val favoriteTint by animateColorAsState(
        if (item.favorite) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant,
        tween(160), label = "favoriteTint")

    Row(
        modifier
            .fillMaxWidth()
            .scale(scale)
            .clip(CardShape)
            .background(containerColor)
            .border(1.dp, borderColor, CardShape)
            .combinedClickable(
                interactionSource = interaction,
                indication = ripple(),
                onClick = onClick,
                onLongClickLabel = "选择密码",
                onLongClick = onLongClick
            )
            .semantics { this.selected = selected }
            .padding(horizontal = 14.dp, vertical = 16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier
                .size(32.dp),
            contentAlignment = Alignment.Center
        ) {
            if (selected) {
                Icon(Icons.Filled.Check, contentDescription = "已选中", tint = MaterialTheme.colorScheme.primary)
            } else {
                Text(
                    item.title.take(1).uppercase(Locale.ROOT).ifEmpty { "?" },
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = FontWeight.Bold,
                    style = MaterialTheme.typography.titleMedium
                )
            }
        }
        Spacer(Modifier.size(14.dp))
        Column(Modifier.weight(1f)) {
            Text(searchHighlight(item.title.ifEmpty { "无标题" }, query), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (item.username.isNotEmpty()) {
                Text(searchHighlight(item.username, query), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            if (item.url.isNotEmpty()) {
                Text(searchHighlight(item.url, query), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.height(6.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                RiskChip(level = level)
                tagList.take(3).forEach { tag ->
                    Box(
                        Modifier
                            .widthIn(max = 140.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                            .padding(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Text(
                            searchHighlight(tag, query),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                if (tagList.size > 3) {
                    Text("+${tagList.size - 3}", style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        Spacer(Modifier.size(8.dp))
        if (!selectionMode) {
            IconButton(onClick = onToggleFavorite) {
                Icon(
                    if (item.favorite) Icons.Filled.Star else ImageVector.vectorResource(R.drawable.ic_star_border),
                    contentDescription = if (item.favorite) "取消收藏" else "收藏",
                    tint = favoriteTint
                )
            }
        }
    }
}

@Composable
private fun searchHighlight(value: String, query: String): AnnotatedString {
    val foreground = MaterialTheme.colorScheme.onTertiaryContainer
    val background = MaterialTheme.colorScheme.tertiaryContainer
    return remember(value, query, foreground, background) {
        val start = if (query.isBlank()) -1 else value.indexOf(query, ignoreCase = true)
        buildAnnotatedString {
            append(value)
            if (start >= 0) addStyle(SpanStyle(color = foreground, background = background), start, start + query.length)
        }
    }
}

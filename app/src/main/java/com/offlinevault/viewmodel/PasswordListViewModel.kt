package com.offlinevault.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.offlinevault.data.backup.BackupManager
import com.offlinevault.data.backup.ImportConflictStrategy
import com.offlinevault.data.backup.ImportPreview
import com.offlinevault.data.backup.ImportResult
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.preferences.SecurityPreferences
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import com.offlinevault.security.VaultLockedException
import com.offlinevault.data.model.TagCodec
import com.offlinevault.data.repository.VaultDeleteResult
import com.offlinevault.data.repository.VaultRepository
import com.offlinevault.security.SessionManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.shareIn
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Job
import java.util.Locale

/** List ordering options. Favorites always pin above these. */
enum class SortOrder { UPDATED, TITLE, STRENGTH }
enum class ListFilter { ALL, FAVORITES, WEAK, RECENT }
internal data class ListFolderFilter(val vaultId: String, val folderId: String?)

private const val RECENT_CHANGE_WINDOW = 30L * 24L * 60L * 60L * 1000L

@OptIn(ExperimentalCoroutinesApi::class, FlowPreview::class)
class PasswordListViewModel(
    private val mimaCangku: PasswordRepository,
    private val mimakuCangku: VaultRepository,
    private val beifenGuanli: BackupManager,
    private val anquanPianhao: SecurityPreferences
) : ViewModel() {

    data class ImportPreviewPayload(
        val preview: ImportPreview? = null,
        val errorMessage: String? = null
    )

    /** Persisted: user permanently hid the autofill enablement banner. */
    val autofillBannerHidden: StateFlow<Boolean> =
        anquanPianhao.autofillBannerDismissedFlow
            .stateIn(viewModelScope, SharingStarted.Eagerly, false)

    fun buZaiTishiZidongTianchong() {
        viewModelScope.launch {
            try {
                anquanPianhao.setAutofillBannerDismissed(true)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Non-critical UI preference; ignore persistence failures.
            }
        }
    }

    private fun publishForSession(generation: Long, block: () -> Unit) {
        try {
            SessionManager.withActiveSessionNow(generation, block)
        } catch (_: VaultLockedException) {
            // Results from an old page must not alter a subsequent session.
        }
    }

    private val mimakuId = MutableStateFlow("")
    internal val currentVaultId = mimakuId.asStateFlow()
    private val chaxun = MutableStateFlow("")
    private val biaoqianGuolv = MutableStateFlow<Set<String>>(emptySet())
    private val folderSelection = MutableStateFlow<ListFolderFilter?>(null)
    internal val activeFolder = folderSelection.asStateFlow()

    internal fun filterFolder(vaultId: String, filter: Boolean, id: String?) {
        if (mimakuId.value != vaultId) return
        folderSelection.value = if (filter) ListFolderFilter(vaultId, id) else null
        clearSelection()
    }

    val sousuoChaxun: StateFlow<String> = chaxun.asStateFlow()
    val activeTags = biaoqianGuolv.asStateFlow()

    private val _mimakuMingcheng = MutableStateFlow("")
    val mimakuMingcheng: StateFlow<String> = _mimakuMingcheng.asStateFlow()

    /** All vaults for the switcher. Their names are decrypted only while the session is unlocked. */
    val vaults = mimakuCangku.allVaults()
        .catch { yichang ->
            if (yichang is CancellationException) throw yichang
            emit(emptyList())
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000, replayExpirationMillis = 0), emptyList())

    private val _cuowuXinxi = MutableStateFlow<String?>(null)
    val cuowuXinxi: StateFlow<String?> = _cuowuXinxi.asStateFlow()

    // Debounce only the typed query (blank emits immediately so the initial load isn't delayed).
    private val chaxunFangdou = chaxun.debounce { if (it.isBlank()) 0L else 200L }

    private val paixu = MutableStateFlow(SortOrder.UPDATED)
    val sortOrder: StateFlow<SortOrder> = paixu.asStateFlow()
    fun setSortOrder(order: SortOrder) { paixu.value = order }
    private val filter = MutableStateFlow(ListFilter.ALL)
    val listFilter = filter.asStateFlow()
    fun setFilter(value: ListFilter) { filter.value = value; clearSelection() }

    // Vault mutations are destructive or change the active destination. Keep them serial so a
    // rapid double-tap cannot create duplicate vaults or race a deletion against a rename.
    private var vaultMutationJob: Job? = null
    private var importJob: Job? = null
    internal val isImporting: Boolean get() = importJob?.isActive == true

    init {
        viewModelScope.launch {
            SessionManager.unlocked.collect { unlocked ->
                if (!unlocked) {
                    vaultMutationJob?.cancel()
                    batchJob?.cancel()
                    mimakuId.value = ""
                    _mimakuMingcheng.value = ""
                    chaxun.value = ""
                    biaoqianGuolv.value = emptySet()
                    folderSelection.value = null
                    xuanzhong.value = emptySet()
                }
            }
        }
    }

    // Share one decrypted metadata stream between the visible list and tag chips. Previously every
    // query/tag change re-subscribed to Room and decrypted the complete vault again.
    private val currentVaultRows =
        mimakuId.flatMapLatest { kuId ->
            if (kuId.isEmpty()) kotlinx.coroutines.flow.flowOf(emptyList())
            else mimaCangku.passwordsByVault(kuId)
        }
            .flowOn(Dispatchers.Default)
            .catch { yichang ->
                if (yichang is CancellationException) throw yichang
                _cuowuXinxi.value = "无法读取密码数据"
                emit(emptyList())
            }
            // Keep the shared stream alive for the ViewModel lifetime so SessionManager's lock
            // emission immediately replaces replayed decrypted metadata with an empty list.
            .shareIn(viewModelScope, SharingStarted.Eagerly, replay = 1)

    private val listScope = combine(filter, folderSelection, mimakuId, ::Triple)

    val tiaomu: StateFlow<List<PasswordEntity>> =
        combine(currentVaultRows, chaxunFangdou, biaoqianGuolv, paixu, listScope) {
                rows, cxWen, selectedTags, sort, (selectedFilter, folder, vaultId) ->
            val query = cxWen.trim()
            val recentCutoff = System.currentTimeMillis() - RECENT_CHANGE_WINDOW
            rows.asSequence()
                .filter { it.vaultId == vaultId && (folder == null || it.folderId == folder.folderId) }
                .filter { item ->
                    when (selectedFilter) {
                        ListFilter.ALL -> true
                        ListFilter.FAVORITES -> item.favorite
                        ListFilter.WEAK -> item.strengthScore < 40
                        ListFilter.RECENT -> item.updatedAt >= recentCutoff
                    }
                }
                .filter { it.matchesFilters(query, selectedTags) }
                .toList()
                .let { sortItems(it, sort) }
            }
            // Filtering and sorting also stay off the main thread for large vaults.
            .flowOn(Dispatchers.Default)
            .catch { yichang ->
                if (yichang is CancellationException) throw yichang
                _cuowuXinxi.value = "无法读取密码数据"
                emit(emptyList())
            }
            .stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    // Favorites always float to the top, then the chosen order applies.
    private fun sortItems(list: List<PasswordEntity>, order: SortOrder): List<PasswordEntity> {
        val base = when (order) {
            SortOrder.UPDATED -> compareByDescending<PasswordEntity> { it.updatedAt }
            SortOrder.TITLE -> Comparator<PasswordEntity> { left, right -> left.title.compareTo(right.title, ignoreCase = true) }
            SortOrder.STRENGTH -> compareBy<PasswordEntity> { it.strengthScore }
        }
        return list.sortedWith(compareByDescending<PasswordEntity> { it.favorite }.then(base))
    }

    private fun PasswordEntity.matchesFilters(query: String, selectedTags: Set<String>): Boolean {
        val matchesMetadata = query.isEmpty() || title.contains(query, ignoreCase = true) ||
            username.contains(query, ignoreCase = true) || url.contains(query, ignoreCase = true)
        if (matchesMetadata && selectedTags.isEmpty()) return true

        val itemTags = TagCodec.decode(tags)
        return selectedTags.all { selected -> itemTags.any { it.equals(selected, ignoreCase = true) } } &&
            (matchesMetadata || itemTags.any { it.contains(query, ignoreCase = true) })
    }

    // ---- Selection (batch operations) ----
    private val xuanzhong = MutableStateFlow<Set<String>>(emptySet())
    val selectedIds: StateFlow<Set<String>> = xuanzhong.asStateFlow()
    private var batchJob: Job? = null
    private val _batchBusy = MutableStateFlow(false)
    val batchBusy = _batchBusy.asStateFlow()

    fun toggleSelected(id: String) {
        val cur = xuanzhong.value
        xuanzhong.value = if (id in cur) cur - id else cur + id
    }

    fun clearSelection() { xuanzhong.value = emptySet() }

    fun selectVisible() {
        if (batchJob?.isActive == true) return
        val vaultId = mimakuId.value
        xuanzhong.value = tiaomu.value.asSequence().filter { it.vaultId == vaultId }.map { it.id }.toSet()
    }

    fun deleteSelected(onResult: (Boolean, Int) -> Unit) {
        if (batchJob?.isActive == true) return
        val ids = xuanzhong.value.toList()
        val vaultId = mimakuId.value
        if (ids.isEmpty()) return
        batchJob = viewModelScope.launch {
            _batchBusy.value = true
            val generation = SessionManager.sessionGeneration
            try {
                val count = mimaCangku.deleteMany(ids, vaultId)
                SessionManager.withActiveSessionNow(generation) {
                    xuanzhong.value = emptySet()
                    onResult(true, count)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                publishForSession(generation) {
                    xuanzhong.value = emptySet()
                    _cuowuXinxi.value = e.message
                }
            } catch (_: VaultLockedException) {
                // A late write result must not change a subsequent session.
            } catch (_: Exception) {
                onResult(false, 0)
            } finally {
                _batchBusy.value = false
            }
        }
    }

    fun updateSelected(favorite: Boolean? = null, tags: String? = null, onResult: (Boolean, Int) -> Unit) {
        if (batchJob?.isActive == true) return
        val ids = xuanzhong.value
        val vaultId = mimakuId.value
        if (ids.isEmpty()) return
        batchJob = viewModelScope.launch {
            _batchBusy.value = true
            val generation = SessionManager.sessionGeneration
            try {
                SessionManager.requireActiveSession(generation)
                val count = withContext(Dispatchers.Default) {
                    SessionManager.requireActiveSession(generation)
                    mimaCangku.updateMany(vaultId, ids, favorite, tags?.lines())
                }
                SessionManager.withActiveSessionNow(generation) {
                    xuanzhong.value = emptySet()
                    onResult(true, count)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                publishForSession(generation) {
                    xuanzhong.value = emptySet()
                    _cuowuXinxi.value = e.message
                }
            } catch (_: VaultLockedException) {
                // A late write result must not change a subsequent session.
            } catch (_: Exception) {
                onResult(false, 0)
            } finally { _batchBusy.value = false }
        }
    }

    fun toggleFavorite(id: String, favorite: Boolean) {
        viewModelScope.launch {
            val generation = SessionManager.sessionGeneration
            try {
                mimaCangku.setFavorite(id, favorite)
            } catch (e: CancellationException) {
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                publishForSession(generation) {
                    _cuowuXinxi.value = e.message
                }
            } catch (_: VaultLockedException) {
                // A late write result must not change a subsequent session.
            } catch (_: Exception) {
                _cuowuXinxi.value = "收藏操作失败，请重试"
            }
        }
    }

    /** All distinct tags present in the current vault, for the filter row. */
    val biaoqianLiebiao: StateFlow<List<String>> =
        currentVaultRows.map { liebiao ->
            liebiao.flatMap { TagCodec.decode(it.tags) }
                .distinctBy { it.lowercase(Locale.ROOT) }
                .sortedBy { it.lowercase(Locale.ROOT) }
        }.flowOn(Dispatchers.Default)
            .onEach { availableTags ->
                // If the last item carrying the selected tag was deleted or edited, remove the
                // now-invisible filter instead of leaving the user on an empty list with no chip
                // available to clear it.
                val selected = biaoqianGuolv.value
                biaoqianGuolv.value = selected.filterTo(mutableSetOf()) { tag ->
                    availableTags.any { it.equals(tag, ignoreCase = true) }
                }
            }
            .catch { yichang ->
                if (yichang is CancellationException) throw yichang
                emit(emptyList())
            }
            .stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    /** Opens the single default vault, creating it on first run. Used as the app's home. */
    fun jiazaiMoren() {
        // A configuration change recreates the composition and re-runs the launch effect. Keep
        // the vault the user already selected instead of silently jumping back to the first one.
        if (mimakuId.value.isNotBlank()) return
        viewModelScope.launch {
            val generation = SessionManager.sessionGeneration
            try {
                val mimaku = mimakuCangku.ensureDefault()
                SessionManager.withActiveSessionNow(generation) {
                    mimakuId.value = mimaku.id
                    _mimakuMingcheng.value = mimaku.name
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: VaultLockedException) {
            } catch (e: DatabaseWriteOutcomeException) {
                publishForSession(generation) { _cuowuXinxi.value = e.message }
            } catch (_: Exception) {
                _cuowuXinxi.value = "无法打开密码库，请重新锁定后再试"
            }
        }
    }

    fun qiehuanMimaku(vaultId: String) {
        if (vaultId == mimakuId.value) return
        viewModelScope.launch {
            val generation = SessionManager.sessionGeneration
            try {
                val vault = mimakuCangku.getById(vaultId) ?: run {
                    _cuowuXinxi.value = "未找到密码库"
                    return@launch
                }
                SessionManager.withActiveSessionNow(generation) {
                    mimakuId.value = vault.id
                    _mimakuMingcheng.value = vault.name
                    biaoqianGuolv.value = emptySet()
                    folderSelection.value = null
                    xuanzhong.value = emptySet()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: VaultLockedException) {
            } catch (_: Exception) {
                _cuowuXinxi.value = "无法切换密码库"
            }
        }
    }

    fun xinjianMimaku(name: String, onResult: (Boolean, String?) -> Unit) {
        if (vaultMutationJob?.isActive == true) return
        val normalized = name.trim()
        if (normalized.isEmpty()) {
            onResult(false, "请输入密码库名称")
            return
        }
        if (normalized.length > VaultRepository.MAX_NAME_LENGTH) {
            onResult(false, "名称不能超过 ${VaultRepository.MAX_NAME_LENGTH} 个字符")
            return
        }
        vaultMutationJob = viewModelScope.launch {
            val generation = SessionManager.sessionGeneration
            try {
                if (mimakuCangku.allOnce().any { it.name.equals(normalized, ignoreCase = true) }) {
                    onResult(false, "已存在同名密码库")
                    return@launch
                }
                val vault = mimakuCangku.create(normalized, "lock")
                SessionManager.withActiveSessionNow(generation) {
                    mimakuId.value = vault.id
                    _mimakuMingcheng.value = vault.name
                    biaoqianGuolv.value = emptySet()
                    folderSelection.value = null
                    xuanzhong.value = emptySet()
                    onResult(true, null)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                publishForSession(generation) {
                    onResult(false, e.message)
                }
            } catch (_: VaultLockedException) {
                // A late write result must not change a subsequent session.
            } catch (_: Exception) {
                onResult(false, "无法创建密码库")
            }
        }
    }

    fun chongmingmingMimaku(name: String, onResult: (Boolean, String?) -> Unit) {
        if (vaultMutationJob?.isActive == true) return
        val vaultId = mimakuId.value
        val normalized = name.trim()
        if (vaultId.isEmpty()) {
            onResult(false, "当前密码库尚未加载")
            return
        }
        if (normalized.isEmpty()) {
            onResult(false, "请输入密码库名称")
            return
        }
        if (normalized.length > VaultRepository.MAX_NAME_LENGTH) {
            onResult(false, "名称不能超过 ${VaultRepository.MAX_NAME_LENGTH} 个字符")
            return
        }
        vaultMutationJob = viewModelScope.launch {
            val generation = SessionManager.sessionGeneration
            try {
                if (mimakuCangku.allOnce().any { it.id != vaultId && it.name.equals(normalized, ignoreCase = true) }) {
                    onResult(false, "已存在同名密码库")
                    return@launch
                }
                val vault = mimakuCangku.rename(vaultId, normalized)
                if (vault == null) {
                    onResult(false, "未找到当前密码库")
                } else {
                    SessionManager.withActiveSessionNow(generation) {
                        _mimakuMingcheng.value = vault.name
                        onResult(true, null)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                publishForSession(generation) {
                    onResult(false, e.message)
                }
            } catch (_: VaultLockedException) {
                // A late write result must not change a subsequent session.
            } catch (_: Exception) {
                onResult(false, "无法重命名密码库")
            }
        }
    }

    fun shanchuDangqianMimaku(onResult: (Boolean, String?) -> Unit) {
        if (vaultMutationJob?.isActive == true) return
        val vaultId = mimakuId.value
        if (vaultId.isEmpty()) {
            onResult(false, "当前密码库尚未加载")
            return
        }
        vaultMutationJob = viewModelScope.launch {
            val generation = SessionManager.sessionGeneration
            try {
                when (val result = mimakuCangku.deleteKeepingOne(vaultId)) {
                    is VaultDeleteResult.Deleted -> {
                        SessionManager.withActiveSessionNow(generation) {
                            mimakuId.value = result.fallbackVault.id
                            _mimakuMingcheng.value = result.fallbackVault.name
                            biaoqianGuolv.value = emptySet()
                            folderSelection.value = null
                            xuanzhong.value = emptySet()
                            onResult(true, null)
                        }
                    }
                    VaultDeleteResult.LastVault -> onResult(false, "至少保留一个密码库")
                    VaultDeleteResult.NotFound -> onResult(false, "未找到当前密码库")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                publishForSession(generation) {
                    onResult(false, e.message)
                }
            } catch (_: VaultLockedException) {
                // A late write result must not change a subsequent session.
            } catch (_: Exception) {
                onResult(false, "无法删除密码库")
            }
        }
    }

    /** Current vault id, or empty if not loaded yet. */
    fun dangqianMimakuId(): String = mimakuId.value

    fun yulanJsonDaoru(neirong: String, mima: String, generation: Long, huidiao: (ImportPreviewPayload) -> Unit) {
        viewModelScope.launch {
            val jieguo = try {
                ImportPreviewPayload(
                    preview = withContext(Dispatchers.Default) { beifenGuanli.previewJsonBackup(neirong, mima, generation) }
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ImportPreviewPayload(errorMessage = "无法预览备份：密码错误、格式无效或文件已损坏")
            }
            publishForSession(generation) { huidiao(jieguo) }
        }
    }

    fun yulanCsvDaoru(neirong: String, mubiao: String, generation: Long, huidiao: (ImportPreviewPayload) -> Unit) {
        viewModelScope.launch {
            val jieguo = try {
                ImportPreviewPayload(
                    preview = withContext(Dispatchers.Default) { beifenGuanli.previewChromeCsv(neirong, mubiao, generation) }
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: IllegalArgumentException) {
                ImportPreviewPayload(errorMessage = e.message ?: "无法预览 CSV")
            } catch (_: Exception) {
                ImportPreviewPayload(errorMessage = "无法预览 CSV")
            }
            publishForSession(generation) { huidiao(jieguo) }
        }
    }

    fun daoruJson(
        neirong: String,
        mima: String,
        generation: Long,
        celue: ImportConflictStrategy = ImportConflictStrategy.SKIP,
        huidiao: (ImportResult) -> Unit
    ) {
        if (isImporting) return
        importJob = viewModelScope.launch {
            val jieguo = try {
                withContext(Dispatchers.Default) {
                    beifenGuanli.importJsonBackup(neirong, mima, celue, generation)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                ImportResult(0, 0, 0, listOf(requireNotNull(e.message)))
            } catch (_: Exception) {
                ImportResult(0, 0, 0, listOf("导入失败，请检查文件后重试"))
            }
            publishForSession(generation) { huidiao(jieguo) }
        }
    }

    fun daoruCsv(
        neirong: String,
        mubiao: String,
        generation: Long,
        celue: ImportConflictStrategy = ImportConflictStrategy.SKIP,
        huidiao: (ImportResult) -> Unit
    ) {
        if (isImporting) return
        importJob = viewModelScope.launch {
            val jieguo = try {
                withContext(Dispatchers.Default) {
                    beifenGuanli.importChromeCsv(neirong, mubiao, celue, generation)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                ImportResult(0, 0, 0, listOf(requireNotNull(e.message)))
            } catch (_: Exception) {
                ImportResult(0, 0, 0, listOf("导入失败，请检查文件后重试"))
            }
            publishForSession(generation) { huidiao(jieguo) }
        }
    }

    internal suspend fun pendingImportReview(generation: Long) = beifenGuanli.pendingImportReview(generation)

    internal suspend fun confirmImportReviewed(receipt: String, generation: Long) =
        beifenGuanli.confirmImportReviewed(receipt, generation)

    fun qingchuCuowu() {
        _cuowuXinxi.value = null
    }

    fun shezhiChaxun(zhi: String) {
        if (chaxun.value != zhi) xuanzhong.value = emptySet()
        chaxun.value = zhi
    }

    fun qiehuanBiaoqian(biaoqian: String) {
        val current = biaoqianGuolv.value
        val selected = current.firstOrNull { it.equals(biaoqian, ignoreCase = true) }
        biaoqianGuolv.value = if (selected == null) current + biaoqian else current - selected
        xuanzhong.value = emptySet()
    }

    fun clearSearchFilters() {
        shezhiChaxun("")
        biaoqianGuolv.value = emptySet()
        folderSelection.value = null
        setFilter(ListFilter.ALL)
    }
}

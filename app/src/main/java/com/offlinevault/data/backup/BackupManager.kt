package com.offlinevault.data.backup

import com.google.gson.Gson
import com.google.gson.JsonParser
import com.offlinevault.autofill.OriginMatcher
import com.offlinevault.data.db.AppDatabase
import com.offlinevault.data.model.VaultEntity
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.model.PasswordHistoryEntity
import com.offlinevault.data.model.CredentialLimits
import com.offlinevault.data.model.CustomField
import com.offlinevault.data.model.CustomFieldCodec
import com.offlinevault.data.model.CustomFieldType
import com.offlinevault.data.model.TagCodec
import com.offlinevault.data.preferences.SecurityPreferences
import com.offlinevault.data.repository.DecryptedPassword
import com.offlinevault.data.repository.DatabaseWriteGate
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import com.offlinevault.data.repository.FolderRepository
import com.offlinevault.data.repository.MAX_FOLDER_NAME_LENGTH
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.PasswordHistoryItem
import com.offlinevault.data.repository.VaultRepository
import com.offlinevault.data.repository.VaultFolder
import com.offlinevault.data.repository.folderNameKey
import com.offlinevault.security.CryptoManager
import com.offlinevault.security.KdfVersions
import com.offlinevault.security.VaultLockedException
import com.offlinevault.security.SessionManager
import com.offlinevault.utils.WipeableByteStream
import com.google.gson.stream.JsonWriter
import androidx.room.withTransaction
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.SecretKey
import kotlin.coroutines.coroutineContext

/**
 * Handles JSON (encrypted) and CSV import/export. Everything runs locally; nothing is uploaded.
 */
class BackupManager internal constructor(
    private val vaultRepository: VaultRepository,
    private val passwordRepository: PasswordRepository,
    /** Present in production so creation of an import vault and its credentials commits atomically. */
    private val database: AppDatabase? = null,
    private val folders: FolderRepository? = database?.let { FolderRepository(it.folderDao(), it.vaultDao(), it) },
    private val preferences: SecurityPreferences? = null
) {
    companion object {
        const val MIN_BACKUP_PASSWORD_LENGTH = 8
        private const val MAX_IMPORT_VAULTS = 1_000
        private const val MAX_IMPORT_FOLDERS = 5_000
        private const val MAX_FOLDER_ID_CHARS = 64
        private const val BACKUP_VERSION_LEGACY = 1
        private const val BACKUP_VERSION_CURRENT = 2
        private const val BACKUP_VERSION_FOLDERS = 3
        // Bind the newer format to its envelope version; changing the JSON version must not
        // make a folder backup look like an older backup to an older client.
        private val FOLDER_BACKUP_AAD = "offline-vault-backup:v3".toByteArray(Charsets.UTF_8)
        private const val MAX_IMPORT_ITEMS = 50_000
        private const val MAX_CSV_ROWS = MAX_IMPORT_ITEMS + 1
        private const val OWN_CSV_VERSION_COLUMN = "offline_vault_csv_version"
        private const val OWN_CSV_VERSION = "1"
        private const val MAX_CSV_COLUMNS = 128
        private const val MAX_VAULT_ID_CHARS = 200
        private const val MAX_VAULT_NAME_CHARS = 40
        private const val MAX_ICON_CHARS = 64
        private const val MAX_CSV_FIELD_CHARS = 1024 * 1024
        private const val PREVIEW_SAMPLE_LIMIT = 5
        // Bound each encryption batch. Invalid input rows are counted during preparation;
        // an unexpected write failure must abort the transaction instead of replaying writes.
        private const val IMPORT_WRITE_BATCH_SIZE = 200
        private const val PENDING_IMPORT_ID_PREFIX = "__pending_import__"
    }

    private data class ImportCandidate(
        val vaultId: String,
        val title: String,
        val username: String,
        val password: String,
        val url: String,
        val tags: List<String>?,
        val note: String?,
        val favorite: Boolean? = null,
        val customFields: List<CustomField>? = null,
        val history: List<PasswordHistoryItem>? = null,
        val folderId: String? = null,
        val folderAssignmentKnown: Boolean = false,
        val canOverwrite: Boolean = true
    ) {
        fun toDecrypted(existing: DecryptedPassword? = null, id: String = existing?.id.orEmpty()) = DecryptedPassword(
            id = id,
            vaultId = vaultId,
            title = title,
            username = username,
            password = password,
            url = url,
            tags = tags ?: existing?.tags.orEmpty(),
            note = note ?: existing?.note.orEmpty(),
            strengthScore = 0,
            createdAt = 0,
            updatedAt = 0,
            favorite = favorite ?: existing?.favorite ?: false,
            customFields = customFields ?: existing?.customFields.orEmpty(),
            folderId = if (folderAssignmentKnown) folderId else existing?.folderId
        )

        // Title, username and URL have already matched in the destination vault's bucket.
        // An omitted field (e.g. notes in browser CSV) does not describe the existing value.
        fun sameProvidedContent(item: DecryptedPassword): Boolean =
            password == item.password &&
                (tags == null || tags == item.tags) &&
                (note == null || note.ifBlank { "" } == item.note.ifBlank { "" }) &&
                (favorite == null || favorite == item.favorite) &&
                (customFields == null || customFields == item.customFields) &&
                (!folderAssignmentKnown || folderId == item.folderId)

        fun sameProvidedHistory(versions: List<PasswordHistoryItem>): Boolean =
            history == null || (history.size == versions.size && history.indices.all { i ->
                history[i].password == versions[i].password && history[i].changedAt == versions[i].changedAt
            })
    }

    private data class PendingCredential(
        val item: DecryptedPassword,
        val history: List<PasswordHistoryItem>
    )

    private data class BackupSnapshot(
        val vaults: List<BackupVault>,
        val credentials: List<PasswordEntity>,
        val history: Map<String, List<PasswordHistoryEntity>>,
        val folders: List<BackupFolder>
    )

    private class ParsedBackup(val data: BackupData, val version: Int)
    private class FolderRestorePlan(
        val destinations: Map<String, String> = emptyMap(),
        val newFolders: List<VaultFolder> = emptyList()
    )

    private data class PreparedImport(
        val formatLabel: String,
        val targetLabel: String,
        val candidates: List<ImportCandidate>,
        val invalidItems: Int,
        val warnings: List<String>,
        val preserveLocalHistory: Boolean = false,
        val backup: BackupPreflight? = null
    )

    private val gson = Gson()
    // Imports may be launched from either UI. Keep review reads behind an in-flight write,
    // but don't queue another write which could start after the first receipt is cleared.
    private val importMutex = Mutex()
    private val importReviewGeneration = AtomicLong(-1)
    private data class PendingImportResult(val generation: Long, val receipt: String)
    private val pendingImportResult = AtomicReference<PendingImportResult?>(null)

    internal fun requireImportResultReview(generation: Long) {
        importReviewGeneration.updateAndGet { maxOf(it, generation) }
    }

    internal fun acknowledgeImportResult(result: ImportResult) {
        val pending = pendingImportResult.get() ?: return
        if (pending.receipt == result.commitReceipt) {
            pendingImportResult.compareAndSet(pending, null)
        }
    }

    internal suspend fun confirmImportReviewed(receipt: String, generation: Long) {
        checkNotNull(preferences).clearImportReview(receipt, generation)
    }

    // A marker is armed before Room starts. Do not offer it for review while the write is
    // still in flight, and do not require the user to supply another file to find it.
    internal suspend fun pendingImportReview(generation: Long): ImportResult? = importMutex.withLock {
        SessionManager.withActiveSession(generation) { blockedImportResult(generation) }
    }

    private suspend fun blockedImportResult(generation: Long): ImportResult? {
        if (preferences != null) {
            val pending = preferences.pendingImportReview() ?: return null
            return ImportResult(0, 0, 0, listOf("上次导入的结果尚未确认，请先核对密码库。"), commitReceipt = pending)
        }
        // In-memory stores have no restart recovery; retain their generation-scoped guard.
        if (importReviewGeneration.get() == generation || pendingImportResult.get()?.generation == generation) {
            return ImportResult(0, 0, 0, listOf("上次导入结果需核对，请先查看密码库"))
        }
        return null
    }

    private suspend fun runImport(generation: Long, block: suspend () -> ImportResult): ImportResult {
        SessionManager.requireActiveSession(generation)
        if (!importMutex.tryLock()) return ImportResult(0, 0, 0, listOf("导入正在处理，请等待结果"))
        return try {
            val review = try {
                blockedImportResult(generation)
            } catch (_: IOException) {
                return ImportResult(0, 0, 0, listOf("无法读取上次导入的核对状态。本次未写入，请先核对密码库。"))
            }
            coroutineContext.ensureActive()
            SessionManager.requireActiveSession(generation)
            review ?: block()
        } finally {
            importMutex.unlock()
        }
    }

    // ---- JSON export (encrypted) ------------------------------------------

    suspend fun buildEncryptedJsonBackup(
        backupPassword: String, generation: Long = SessionManager.requireActiveSession()
    ): String = SessionManager.withActiveSession(generation) { buildEncryptedJsonBackupInternal(backupPassword) }

    private suspend fun buildEncryptedJsonBackupInternal(backupPassword: String): String {
        require(backupPassword.length >= MIN_BACKUP_PASSWORD_LENGTH) {
            "备份密码至少需要 $MIN_BACKUP_PASSWORD_LENGTH 个字符"
        }
        // Capture credentials and their history in one Room snapshot. Their values remain
        // encrypted until serialized after the transaction closes.
        suspend fun readSnapshot(): BackupSnapshot {
            val vaults = vaultRepository.allForBackup().map { BackupVault(it.id, it.name, it.icon) }
            val credentials = passwordRepository.encryptedBackupRows()
            val ids = credentials.mapTo(hashSetOf()) { it.id }
            val history = passwordRepository.encryptedBackupHistoryRows().asSequence()
                .filter { it.passwordId in ids }
                .groupBy { it.passwordId }
            val folderRows = folders?.allForBackup().orEmpty().map { BackupFolder(it.id, it.vaultId, it.name) }
            return BackupSnapshot(vaults, credentials, history, folderRows)
        }
        val snapshot = if (database != null) {
            database.withTransaction { readSnapshot() }
        } else {
            readSnapshot()
        }
        val vaults = snapshot.vaults
        require(vaults.size <= MAX_IMPORT_VAULTS) { "密码库数量过多，无法导出" }
        val version = if (snapshot.folders.isEmpty()) BACKUP_VERSION_CURRENT else BACKUP_VERSION_FOLDERS
        val folderList = snapshot.folders.takeIf { version == BACKUP_VERSION_FOLDERS }
        validateBackup(BackupData(vaults, emptyList(), folderList), version)?.let { throw IllegalArgumentException(it) }
        val folderOwners = snapshot.folders.associate { it.id to it.vaultId }
        require(snapshot.credentials.all { row -> row.folderId == null || folderOwners[row.folderId] == row.vaultId }) {
            "备份中包含无效的文件夹归属"
        }
        val plainBytes = buildPlainBackupBytes(snapshot)
        val salt = CryptoManager.newSalt()
        val kdf = KdfVersions.current()
        val iterations = kdf.iterations
        var key: SecretKey? = null
        var blob: ByteArray? = null
        return try {
            val passwordChars = backupPassword.toCharArray()
            key = try {
                CryptoManager.deriveKey(passwordChars, salt, kdf)
            } finally {
                passwordChars.fill('\u0000')
            }
            val aad = backupAad(version)
            val encryptedBlob = CryptoManager.encrypt(requireNotNull(key), plainBytes, aad)
            blob = encryptedBlob
            val verified = CryptoManager.decrypt(requireNotNull(key), encryptedBlob, aad)
            try {
                check(java.security.MessageDigest.isEqual(plainBytes, verified)) { "备份加解密校验失败" }
            } finally { verified.fill(0) }
            CryptoManager.destroyKey(requireNotNull(key))
            key = null

            val encodedSalt = CryptoManager.encode(salt)
            val encodedBlob = CryptoManager.encode(encryptedBlob)
            val wrapper = EncryptedBackup(
                version = version,
                salt = encodedSalt,
                data = encodedBlob,
                iterations = iterations,
                kdfVersion = kdf.version
            )
            val result = gson.toJson(wrapper)
            require(com.offlinevault.utils.FileIo.isTextWithinImportLimit(result)) {
                "备份超过 10 MB，无法安全导入；请减少项目或分库存储"
            }
            // AES-GCM authenticates the payload. Never publish an unkeyed hash of plaintext:
            // it can become a fast guessing oracle when the remaining backup content is known.
            val parsed = gson.fromJson(result, EncryptedBackup::class.java)
            check(
                parsed.format == wrapper.format &&
                    parsed.version == wrapper.version &&
                    parsed.encrypted &&
                    parsed.salt == encodedSalt &&
                    parsed.data == encodedBlob &&
                    parsed.iterations == iterations &&
                    parsed.kdfVersion == kdf.version &&
                    parsed.integrityHash.isEmpty()
            ) { "备份封装校验失败" }
            result
        } finally {
            plainBytes.fill(0)
            salt.fill(0)
            blob?.fill(0)
            key?.let(CryptoManager::destroyKey)
        }
    }

    /**
     * Serializes directly to UTF-8 while decrypting one row at a time. This avoids a complete
     * DecryptedPassword list, BackupItem list and immutable UTF-16 JSON String existing together.
     */
    private suspend fun buildPlainBackupBytes(snapshot: BackupSnapshot): ByteArray {
        val output = WipeableByteStream(
            com.offlinevault.utils.FileIo.MAX_IMPORT_BYTES * 3 / 4 - 2048,
            "备份超过可恢复大小限制"
        )
        val writer = JsonWriter(OutputStreamWriter(output, Charsets.UTF_8))
        return try {
            writer.beginObject()
            writer.name("vaults").beginArray()
            snapshot.vaults.forEach { vault ->
                writer.beginObject()
                writer.name("id").value(vault.id)
                writer.name("name").value(vault.name)
                writer.name("icon").value(vault.icon)
                writer.endObject()
            }
            writer.endArray()
            if (snapshot.folders.isNotEmpty()) {
                writer.name("folders").beginArray()
                snapshot.folders.forEach { folder ->
                    coroutineContext.ensureActive()
                    writer.beginObject()
                    writer.name("id").value(folder.id)
                    writer.name("vaultId").value(folder.vaultId)
                    writer.name("name").value(folder.name)
                    writer.endObject()
                }
                writer.endArray()
            }
            writer.name("items").beginArray()
            var itemCount = 0
            passwordRepository.forEachDecrypted(snapshot.credentials) { item ->
                itemCount++
                require(itemCount <= MAX_IMPORT_ITEMS) { "密码项目过多，无法导出" }
                requireExportable(item)
                writer.beginObject()
                writer.name("vaultId").value(item.vaultId)
                item.folderId?.let { writer.name("folderId").value(it) }
                writer.name("title").value(item.title)
                writer.name("username").value(item.username)
                writer.name("password").value(item.password)
                writer.name("url").value(item.url)
                writer.name("tags").beginArray()
                item.tags.forEach(writer::value)
                writer.endArray()
                writer.name("note").value(item.note)
                writer.name("favorite").value(item.favorite)
                writer.name("customFields")
                gson.toJson(item.customFields.toTypedArray(), Array<CustomField>::class.java, writer)
                val previous = snapshot.history[item.id].orEmpty()
                if (previous.isNotEmpty()) {
                    require(previous.size <= PasswordRepository.MAX_HISTORY_KEEP) { "密码历史超过备份限制" }
                    writer.name("history").beginArray()
                    passwordRepository.decryptBackupHistory(previous, item).forEach { version ->
                        require(isValidVersion(version.password, version.changedAt)) { "密码历史超过备份字段限制" }
                        writer.beginObject()
                        writer.name("password").value(version.password)
                        writer.name("changedAt").value(version.changedAt)
                        writer.endObject()
                    }
                    writer.endArray()
                }
                writer.endObject()
            }
            writer.endArray()
            writer.endObject()
            writer.flush()
            output.toByteArray()
        } finally {
            runCatching { writer.close() }
            output.wipe()
        }
    }

    // ---- JSON import -------------------------------------------------------

    suspend fun previewJsonBackup(
        content: String, backupPassword: String, generation: Long = SessionManager.requireActiveSession()
    ): ImportPreview = SessionManager.withActiveSession(generation) {
        val prepared = prepareJsonImport(content, backupPassword)
        buildPreview(prepared)
    }

    suspend fun importJsonBackup(
        content: String,
        backupPassword: String,
        strategy: ImportConflictStrategy = ImportConflictStrategy.SKIP,
        generation: Long = SessionManager.requireActiveSession()
    ): ImportResult = runImport(generation) {
        val backupData: BackupData
        try {
            // Parse once. Repeating PBKDF2 + AES-GCM merely to retrieve the vault rows makes
            // encrypted imports needlessly slow on older phones.
            backupData = parseEncryptedBackupData(content, backupPassword).data
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultLockedException) {
            throw e
        } catch (e: IllegalArgumentException) {
            return@runImport ImportResult(0, 0, 0, listOf(e.message ?: "备份结构无效"))
        } catch (_: Exception) {
            return@runImport ImportResult(0, 0, 0, listOf("无法读取备份：密码错误或文件已损坏"))
        }

        importInTransaction(generation) {
            SessionManager.requireActiveSession(generation)
            val existingVaults = vaultRepository.allOnce()
            val folderPlan = planFolderRestore(backupData.folders.orEmpty())
            val prepared = prepareJsonImport(backupData, existingVaults, folderPlan.destinations)
            // Preview disallows an all-invalid import. Enforce the same condition in the
            // write path: an invalid source must not create unrelated empty vaults or folders.
            if (prepared.candidates.isEmpty() && prepared.invalidItems > 0) {
                return@importInTransaction ImportResult(0, 0, prepared.invalidItems, emptyList())
            }
            val existingIds = existingVaults.mapTo(hashSetOf()) { it.id }
            val newVaults = backupData.vaults.filterNot { it.id in existingIds }
            for (vault in newVaults) {
                vaultRepository.insertImported(VaultEntity(id = vault.id, name = vault.name, icon = vault.icon))
            }
            if (folderPlan.newFolders.isNotEmpty()) checkNotNull(folders).insertRestored(folderPlan.newFolders)
            importPrepared(prepared, strategy).copy(
                createdVaults = newVaults.size,
                createdFolders = folderPlan.newFolders.size
            )
        }
    }

    // ---- CSV export -------------------------------------------------------

    /**
     * Builds CSV for a vault. [slim] = true emits only the browser-compatible
     * name,url,username,password columns (easy to import into Chrome/Edge); otherwise the full
     * format including note and tags is produced.
     */
    suspend fun buildCsvForVault(
        vaultId: String, slim: Boolean = false, generation: Long = SessionManager.requireActiveSession()
    ): String = SessionManager.withActiveSession(generation) {
        val items = passwordRepository.decryptedForVault(vaultId)
        require(items.size <= MAX_IMPORT_ITEMS) { "CSV 中的项目数量过多" }
        require(!slim || items.none { it.customFields.isNotEmpty() }) {
            "浏览器 CSV 无法保存自定义字段或 TOTP，请选择完整 CSV 或加密 JSON"
        }
        require(!slim || items.none { it.username.isEmpty() && it.password.isEmpty() }) {
            "浏览器 CSV 无法恢复没有账号和密码的条目，请选择完整 CSV 或加密 JSON"
        }
        val sb = StringBuilder()
        val header = if (slim) listOf("name", "url", "username", "password")
        else listOf("name", "url", "username", "password", "note", "tags", "custom_fields", OWN_CSV_VERSION_COLUMN)
        sb.append(CsvUtils.buildRow(header)).append("\n")
        for (item in items) {
            coroutineContext.ensureActive()
            SessionManager.requireActiveSession(generation)
            requireExportable(item)
            val credentials = listOf(item.title, item.url, item.username, item.password)
            // A browser cannot undo spreadsheet guards. Refuse a lossy browser export rather than
            // generating a file which imports a different password (or skipping the safeguard).
            require(!slim || credentials.none(CsvUtils::startsLikeFormula)) {
                "浏览器 CSV 无法无损导出部分字段，请选择完整 CSV 或加密 JSON"
            }
            val row = if (slim) credentials else credentials + listOf(
                item.note, TagCodec.encode(item.tags), CustomFieldCodec.encode(item.customFields), OWN_CSV_VERSION
            )
            require(row.all { it.length < MAX_CSV_FIELD_CHARS }) { "CSV 字段超过导入限制" }
            sb.append(CsvUtils.buildRow(row, reversible = !slim)).append("\n")
            require(sb.length <= com.offlinevault.utils.FileIo.MAX_IMPORT_BYTES) { "CSV 超过 10 MB 导入上限" }
        }
        sb.toString().also {
            require(com.offlinevault.utils.FileIo.isTextWithinImportLimit(it)) { "CSV 超过 10 MB 导入上限" }
        }
    }

    // ---- CSV import (Chrome / generic) ------------------------------------

    suspend fun previewChromeCsv(
        content: String, targetVaultId: String, generation: Long = SessionManager.requireActiveSession()
    ): ImportPreview = SessionManager.withActiveSession(generation) {
        val prepared = prepareCsvImport(content, targetVaultId)
        buildPreview(prepared)
    }

    suspend fun importChromeCsv(
        content: String,
        targetVaultId: String,
        strategy: ImportConflictStrategy = ImportConflictStrategy.SKIP,
        generation: Long = SessionManager.requireActiveSession()
    ): ImportResult = runImport(generation) {
        val prepared = try {
            prepareCsvImport(content, targetVaultId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultLockedException) {
            throw e
        } catch (e: IllegalArgumentException) {
            return@runImport ImportResult(0, 0, 0, listOf(e.message ?: "CSV 文件无效"))
        } catch (_: Exception) {
            return@runImport ImportResult(0, 0, 0, listOf("导入失败，请检查文件后重试"))
        }
        if (prepared.candidates.isEmpty()) {
            return@runImport ImportResult(0, 0, prepared.invalidItems, listOf("没有可导入的有效项目"))
        }
        importInTransaction(generation) {
            SessionManager.requireActiveSession(generation)
            val effectiveTargetVaultId = resolveCsvImportVaultId(targetVaultId)
            val normalized = prepared.copy(
                candidates = prepared.candidates.map { it.copy(vaultId = effectiveTargetVaultId) }
            )
            importPrepared(normalized, strategy).copy(createdVaults = if (targetVaultId.isBlank()) 1 else 0)
        }
    }

    // ---- Import planning ---------------------------------------------------

    private suspend fun prepareJsonImport(content: String, backupPassword: String): PreparedImport {
        val parsed = parseEncryptedBackupData(content, backupPassword)
        val data = parsed.data
        val existingVaults = vaultRepository.allOnce()
        val existingIds = existingVaults.mapTo(hashSetOf()) { it.id }
        val folderPlan = planFolderRestore(data.folders.orEmpty())
        val prepared = prepareJsonImport(data, existingVaults, folderPlan.destinations)
        val count = BackupPreflight(
            version = parsed.version,
            vaultCount = data.vaults.size,
            historyCount = prepared.candidates.sumOf { it.history?.size ?: 0 },
            totpCount = prepared.candidates.sumOf { row -> row.customFields.orEmpty().count { it.type == CustomFieldType.TOTP } },
            customFieldCount = prepared.candidates.sumOf { it.customFields.orEmpty().size },
            newVaultCount = data.vaults.count { it.id !in existingIds },
            folderCount = data.folders.orEmpty().size,
            newFolderCount = folderPlan.newFolders.size
        )
        return prepared.copy(backup = count)
    }

    /** Builds the plan from a validated backup and the current vaults. */
    private suspend fun prepareJsonImport(
        data: BackupData,
        existingVaults: List<VaultEntity>,
        folderDestinations: Map<String, String>
    ): PreparedImport {
        val existingVaultIds = existingVaults.mapTo(linkedSetOf()) { it.id }
        val backupVaultById = data.vaults.associateBy { it.id }
        val effectiveVaultIds = linkedSetOf<String>().apply {
            addAll(existingVaultIds)
            addAll(data.vaults.map { it.id })
        }
        val fallbackVaultId = effectiveVaultIds.firstOrNull()
        val fallbackVaultName = fallbackVaultId?.let { id ->
            existingVaults.firstOrNull { it.id == id }?.name
                ?: backupVaultById[id]?.name
                ?: "默认密码库"
        }.orEmpty()

        var reroutedCount = 0
        var invalidItems = 0
        val candidates = mutableListOf<ImportCandidate>()
        for (item in data.items) {
            coroutineContext.ensureActive()
            val validItem = try {
                isValidImportItem(item)
            } catch (_: Exception) {
                false
            }
            if (!validItem) {
                invalidItems++
                continue
            }
            val targetVaultId = when {
                item.vaultId in effectiveVaultIds -> item.vaultId
                fallbackVaultId != null -> {
                    reroutedCount++
                    fallbackVaultId
                }
                else -> {
                    invalidItems++
                    null
                }
            } ?: continue
            candidates += ImportCandidate(
                vaultId = targetVaultId,
                title = item.title,
                username = item.username,
                password = item.password,
                url = item.url,
                tags = TagCodec.normalize(item.tags),
                note = item.note,
                favorite = item.favorite,
                customFields = item.customFields,
                // Match the versions bulk restore actually stores: newest per password value.
                history = item.history
                    ?.sortedByDescending { it.changedAt }
                    ?.distinctBy { it.password }
                    ?.map { PasswordHistoryItem("", it.password, it.changedAt) },
                folderId = item.folderId?.let(folderDestinations::getValue),
                // Only v3 has authoritative folder data. A null item folder means unfiled.
                folderAssignmentKnown = data.folders != null,
                canOverwrite = targetVaultId == item.vaultId
            )
        }

        val warnings = buildList {
            if (reroutedCount > 0) add("${reroutedCount} 项无法匹配原密码库，将导入到“$fallbackVaultName”，不会覆盖已有条目")
        }
        val targetLabel = when (effectiveVaultIds.size) {
            0 -> "无可用密码库"
            1 -> fallbackVaultName
            else -> "多个密码库"
        }
        return PreparedImport("加密备份 JSON", targetLabel, candidates, invalidItems, warnings, preserveLocalHistory = true)
    }

    /** Match by normalized name inside the same vault; never replace or reparent a local folder. */
    private suspend fun planFolderRestore(incoming: List<BackupFolder>): FolderRestorePlan {
        if (incoming.isEmpty()) return FolderRestorePlan()
        val repository = requireNotNull(folders) { "此版本无法恢复文件夹" }
        val existing = repository.forRestore(incoming.mapTo(HashSet()) { it.vaultId })
            .groupBy { it.vaultId to folderNameKey(it.name) }
        val newFolders = mutableListOf<VaultFolder>()
        val destinations = incoming.associate { folder ->
            coroutineContext.ensureActive()
            val local = existing[folder.vaultId to folderNameKey(folder.name)].orEmpty()
            require(local.size <= 1) { "同一密码库内的文件夹重名，无法安全恢复" }
            val destination = local.singleOrNull() ?: VaultFolder(
                id = UUID.randomUUID().toString(), vaultId = folder.vaultId, name = folder.name
            ).also(newFolders::add)
            folder.id to destination.id
        }
        return FolderRestorePlan(destinations, newFolders)
    }

    private suspend fun prepareCsvImport(content: String, targetVaultId: String): PreparedImport {
        val rows = CsvUtils.parse(
            text = content,
            maxRows = MAX_CSV_ROWS,
            maxColumns = MAX_CSV_COLUMNS,
            maxFieldChars = MAX_CSV_FIELD_CHARS
        )
        if (rows.isEmpty()) throw IllegalArgumentException("CSV 文件为空")
        if (rows.size > MAX_CSV_ROWS) throw IllegalArgumentException("CSV 中的项目数量过多")

        val existingVault = targetVaultId.takeIf { it.isNotBlank() }?.let { vaultRepository.getById(it) }
        require(targetVaultId.isBlank() || existingVault != null) { "所选密码库已不存在，请重新选择" }
        // Blank means a genuinely new CSV destination, not a reserved ID a JSON backup can reuse.
        val effectiveVaultId = existingVault?.id.orEmpty()
        val targetLabel = existingVault?.name ?: "已导入（将新建）"

        val header = rows.first().map { normalizeHeader(it) }
        val nameIdx = header.indexOfAny("name", "title", "网站名称", "名称", "标题")
        val urlIdx = header.indexOfAny("url", "origin_url", "action_url", "login_url", "website", "site", "网址", "网站")
        val userIdx = header.indexOfAny("username", "user", "login", "email", "login_username", "账号", "用户名", "邮箱")
        val passIdx = header.indexOfAny(*CsvUtils.passwordHeaders)
        val noteIdx = header.indexOfAny("note", "notes", "备注")
        val tagsIdx = header.indexOfAny("tags", "tag", "标签")
        val fieldsIdx = header.indexOfAny("custom_fields")
        val versionIdx = header.indexOf(OWN_CSV_VERSION_COLUMN)
        val ownCsv = versionIdx >= 0

        if (passIdx < 0) throw IllegalArgumentException("CSV 中缺少 “password” 列")

        var invalidItems = 0
        val candidates = mutableListOf<ImportCandidate>()
        for (row in rows.drop(1)) {
            coroutineContext.ensureActive()
            try {
                require(!ownCsv || row.getOrNull(versionIdx) == OWN_CSV_VERSION)
                require(passIdx in row.indices) { "CSV 记录缺少密码字段" }
                fun at(index: Int): String {
                    val value = row.getOrNull(index).orEmpty()
                    return if (ownCsv) CsvUtils.restoreOwnField(value) else value.trim()
                }
                val originalTitle = at(nameIdx)
                val username = at(userIdx)
                // Spaces are significant in credentials, even if other CSV metadata is trimmed.
                val password = if (ownCsv) at(passIdx) else row[passIdx]
                val url = at(urlIdx)
                // A missing column/cell means preserve on overwrite, not clear existing data.
                val note = noteIdx.takeIf { it in row.indices }?.let(::at)
                val tags = tagsIdx.takeIf { it in row.indices }?.let {
                    if (ownCsv) TagCodec.decode(at(it)) else TagCodec.normalize(at(it).split('|', ','))
                }
                val fields = fieldsIdx.takeIf { it in row.indices }?.let { CustomFieldCodec.decode(at(it)) }
                val hasContent = if (ownCsv) {
                    // A native export can contain notes or TOTP-only entries without login fields.
                    listOf(originalTitle, username, password, url, note.orEmpty()).any(String::isNotBlank) ||
                        tags.orEmpty().isNotEmpty() || fields.orEmpty().isNotEmpty()
                } else username.isNotEmpty() || password.isNotEmpty()
                val title = originalTitle.ifEmpty { url.ifEmpty { "已导入" } }
                if (!hasContent || !CredentialLimits.accepts(title, username, password, url, tags.orEmpty(), note.orEmpty())
                ) {
                    invalidItems++
                    continue
                }
                candidates += ImportCandidate(
                    vaultId = effectiveVaultId,
                    title = title,
                    username = username,
                    password = password,
                    url = url,
                    tags = tags,
                    note = note,
                    customFields = fields
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                invalidItems++
            }
        }

        val warnings = if (existingVault == null) listOf("当前将导入到新建密码库“已导入”") else emptyList()
        return PreparedImport("浏览器 CSV", targetLabel, candidates, invalidItems, warnings)
    }

    private suspend fun buildPreview(prepared: PreparedImport): ImportPreview {
        var newItems = 0
        val sampleTitles = mutableListOf<String>()

        for ((vaultId, vaultItems) in prepared.candidates.groupBy { it.vaultId }) {
            val additions = selectNewCredentials(vaultId, vaultItems)
            newItems += additions.size
            for (addition in additions.take(PREVIEW_SAMPLE_LIMIT - sampleTitles.size)) {
                val item = addition.item
                sampleTitles += item.title.ifBlank { item.url.ifBlank { "未命名项目" } }
            }
        }

        return ImportPreview(
            formatLabel = prepared.formatLabel,
            targetLabel = prepared.targetLabel,
            totalItems = prepared.candidates.size + prepared.invalidItems,
            newItems = newItems,
            duplicateItems = prepared.candidates.size - newItems,
            invalidItems = prepared.invalidItems,
            sampleTitles = sampleTitles,
            warnings = prepared.warnings,
            backup = prepared.backup
        )
    }

    private suspend fun importPrepared(
        prepared: PreparedImport,
        strategy: ImportConflictStrategy
    ): ImportResult {
        var imported = 0
        var skipped = 0
        var updated = 0

        val candidatesByVault = prepared.candidates.groupBy { it.vaultId }
        for ((vaultId, vaultCandidates) in candidatesByVault) {
            when (strategy) {
                ImportConflictStrategy.SKIP -> {
                    val toInsert = selectNewCredentials(vaultId, vaultCandidates)
                    skipped += vaultCandidates.size - toInsert.size
                    imported += insertCandidates(vaultId, toInsert)
                }

                ImportConflictStrategy.KEEP_BOTH -> {
                    val toInsert = vaultCandidates.map {
                        coroutineContext.ensureActive()
                        PendingCredential(it.toDecrypted(), it.history.orEmpty())
                    }
                    imported += insertCandidates(vaultId, toInsert)
                }

                ImportConflictStrategy.OVERWRITE -> {
                    val seen = buildOverwriteIndex(passwordRepository.decryptedForVaultSkippingCorrupt(vaultId))
                    val pendingCreates = linkedMapOf<String, PendingCredential>()
                    var tempCounter = 0

                    for (candidate in vaultCandidates) {
                        coroutineContext.ensureActive()
                        // A legacy fallback destination is not authorization to replace a row.
                        val matches = if (candidate.canOverwrite) matchingExisting(seen, candidate).iterator()
                            else emptyList<DecryptedPassword>().iterator()
                        val existing = if (matches.hasNext()) matches.next() else null
                        // The match key is not unique (e.g. KEEP_BOTH). Never choose a row by
                        // database iteration order when the import cannot disambiguate.
                        if (matches.hasNext()) {
                            skipped++
                            continue
                        }
                        if (existing != null) {
                            val replacement = candidate.toDecrypted(existing)
                            if (existing.id.startsWith(PENDING_IMPORT_ID_PREFIX)) {
                                // Count the superseded input so the result covers every source row.
                                skipped++
                                pendingCreates[existing.id] = PendingCredential(replacement, candidate.history.orEmpty())
                                removeIndexedExisting(seen, existing)
                                indexExisting(seen, replacement)
                            } else {
                                passwordRepository.save(
                                    id = existing.id,
                                    vaultId = vaultId,
                                    title = candidate.title,
                                    username = candidate.username,
                                    password = candidate.password,
                                    url = candidate.url,
                                    tags = replacement.tags,
                                    note = replacement.note,
                                    favorite = candidate.favorite,
                                    customFields = candidate.customFields,
                                    preserveHistoryForBackup = prepared.preserveLocalHistory,
                                    destinationFolderId = candidate.folderId,
                                    replaceFolderAssignment = candidate.folderAssignmentKnown
                                )
                                candidate.history?.let { versions ->
                                    passwordRepository.importHistory(vaultId, existing.id, versions)
                                }
                                updated++
                                removeIndexedExisting(seen, existing)
                                indexExisting(seen, replacement)
                            }
                        } else {
                            val pendingId = "$PENDING_IMPORT_ID_PREFIX:$vaultId:${tempCounter++}"
                            val pending = candidate.toDecrypted(id = pendingId)
                            pendingCreates[pendingId] = PendingCredential(pending, candidate.history.orEmpty())
                            if (candidate.canOverwrite) indexExisting(seen, pending)
                        }
                    }
                    val toInsert = pendingCreates.values.toList()
                    imported += insertCandidates(vaultId, toInsert)
                }
            }
        }

        return ImportResult(
            imported = imported,
            skippedDuplicates = skipped,
            failed = prepared.invalidItems,
            errors = emptyList(),
            updated = updated
        )
    }

    private suspend fun insertCandidates(vaultId: String, items: List<PendingCredential>): Int {
        var inserted = 0
        for (batch in items.chunked(IMPORT_WRITE_BATCH_SIZE)) {
            coroutineContext.ensureActive()
            inserted += passwordRepository.importDecrypted(
                vaultId,
                batch.map { it.item },
                historyByIndex = if (batch.any { it.history.isNotEmpty() }) batch.map { it.history } else emptyList()
            )
        }
        return inserted
    }

    /** The default preview and the transaction make the same content-based skip decisions. */
    private suspend fun selectNewCredentials(vaultId: String, candidates: List<ImportCandidate>): List<PendingCredential> {
        val generation = SessionManager.requireActiveSession()
        val stored = if (vaultId.isEmpty()) emptyList() else passwordRepository.decryptedForVaultSkippingCorrupt(vaultId)
        val byMetadata = stored.groupBy { Triple(it.title, it.username, it.url) }
        val queued = hashMapOf<Triple<String, String, String>, MutableList<PendingCredential>>()
        val additions = mutableListOf<PendingCredential>()
        for (candidate in candidates) {
            coroutineContext.ensureActive()
            SessionManager.requireActiveSession(generation)
            // Never put password, note or TOTP values into an index key.
            val bucket = Triple(candidate.title, candidate.username, candidate.url)
            if (byMetadata[bucket].orEmpty().any { existing ->
                    candidate.sameProvidedContent(existing) &&
                        (candidate.history == null ||
                            candidate.sameProvidedHistory(passwordRepository.history(existing.id)))
                }) continue
            val sameMetadata = queued.getOrPut(bucket) { mutableListOf() }
            if (sameMetadata.any {
                    candidate.sameProvidedContent(it.item) && candidate.sameProvidedHistory(it.history)
                }) continue
            val addition = PendingCredential(candidate.toDecrypted(), candidate.history.orEmpty())
            sameMetadata.add(addition)
            additions.add(addition)
        }
        return additions
    }

    private suspend fun resolveCsvImportVaultId(requestedVaultId: String): String {
        if (requestedVaultId.isNotBlank()) {
            return requireNotNull(vaultRepository.getById(requestedVaultId)) {
                "所选密码库已不存在，请重新选择"
            }.id
        }
        return vaultRepository.create("已导入", "lock").id
    }

    /**
     * The production app supplies Room so import cancellation or an uncaught write failure rolls
     * back both the newly-created vault and its credential writes. JVM tests use in-memory DAOs
     * and intentionally exercise the same import logic without a Room database.
     */
    private suspend fun importInTransaction(generation: Long, block: suspend () -> ImportResult): ImportResult {
        val receipt = UUID.randomUUID().toString()
        val result = try {
            // Arm before Room can commit. If the process dies or the result is discarded, the
            // next import stops for review instead of repeating a KEEP_BOTH or new-vault import.
            preferences?.markImportForReview(receipt, generation)
            DatabaseWriteGate.withTransaction(
                transaction = { action -> if (database != null) database.withTransaction { action() } else action() },
                block = block
            )
        } catch (e: DatabaseWriteOutcomeException) {
            if (preferences != null) {
                return ImportResult(0, 0, 0, listOf(requireNotNull(e.message)), commitReceipt = receipt)
            }
            requireImportResultReview(generation)
            throw e
        } catch (e: Exception) {
            // The write gate only reports ordinary failures when no commit occurred. Leave the
            // marker in place if we cannot safely clear it, including after abrupt process death.
            val prefs = preferences ?: throw e
            val markerCleared = withContext(NonCancellable) {
                try {
                    prefs.clearImportReview(receipt)
                    true
                } catch (cleanupFailure: IOException) {
                    e.addSuppressed(cleanupFailure)
                    false
                }
            }
            if (e is CancellationException || e is VaultLockedException) throw e
            val message = if (markerCleared) {
                "本次导入未提交，没有写入记录。请检查目标密码库和可用存储空间后再手动导入。"
            } else {
                "本次导入未提交，但无法确认核对标记已清除。请先完成核对，不要直接重试。"
            }
            return ImportResult(0, 0, 0, listOf(message), commitReceipt = if (markerCleared) null else receipt)
        }
        if (preferences == null) pendingImportResult.set(PendingImportResult(generation, receipt))
        return result.copy(commitReceipt = receipt)
    }

    /**
     * The JSON-backup UI is exclusively for encrypted Offline Vault wrappers. Keeping the wrapper
     * shape check ahead of Gson deserialization prevents ordinary transfer JSON from being treated
     * as a password-protected backup merely because model defaults happen to look valid.
     */
    private fun parseEncryptedBackupData(content: String, backupPassword: String): ParsedBackup {
        require(com.offlinevault.utils.FileIo.isTextWithinImportLimit(content)) {
            "加密备份超过 10 MB，无法安全导入"
        }
        val wrapperObject = try {
            JsonParser.parseString(content).takeIf { it.isJsonObject }?.asJsonObject
        } catch (_: Exception) {
            null
        } ?: throw IllegalArgumentException("这不是加密备份文件")
        require(
            wrapperObject.has("format") &&
                wrapperObject.has("encrypted") &&
                wrapperObject.has("salt") &&
                wrapperObject.has("data")
        ) { "这不是加密备份文件" }
        val wrapper = gson.fromJson(wrapperObject, EncryptedBackup::class.java)
            ?: throw IllegalArgumentException("加密备份格式无效")
        require(wrapper.format == "offline-vault-backup" && wrapper.encrypted) {
            "这不是加密备份文件"
        }
        if (wrapper.version !in BACKUP_VERSION_LEGACY..BACKUP_VERSION_FOLDERS) throw UnsupportedBackupVersionException()
        require(wrapper.salt.isNotBlank() && wrapper.data.isNotBlank()) {
            "加密备份缺少必要数据"
        }

        val salt = CryptoManager.decode(wrapper.salt)
        try {
            val encryptedBytes = CryptoManager.decode(wrapper.data)
            try {
                val iterations = CryptoManager.requireValidIterations(
                    if (wrapper.iterations > 0) wrapper.iterations
                    else CryptoManager.LEGACY_PBKDF2_ITERATIONS
                )
                val kdf = KdfVersions.stored(wrapper.kdfVersion, iterations)
                val passwordChars = backupPassword.toCharArray()
                val key = try {
                    CryptoManager.deriveKey(passwordChars, salt, kdf)
                } finally {
                    passwordChars.fill('\u0000')
                }
                val plainBytes = try {
                    CryptoManager.decrypt(key, encryptedBytes, backupAad(wrapper.version))
                } finally {
                    CryptoManager.destroyKey(key)
                }
                return try {
                    require(wrapper.integrityHash.isBlank() ||
                        wrapper.integrityHash.equals(CryptoManager.sha256Hex(plainBytes), ignoreCase = true)) {
                        "备份完整性校验失败"
                    }
                    InputStreamReader(
                        ByteArrayInputStream(plainBytes),
                        Charsets.UTF_8
                    ).use { reader ->
                        val data = gson.fromJson(reader, BackupData::class.java)
                            ?: throw IllegalArgumentException("备份为空或格式无效")
                        validateBackup(data, wrapper.version)?.let { throw IllegalArgumentException(it) }
                        ParsedBackup(data, wrapper.version)
                    }
                } finally {
                    plainBytes.fill(0)
                }
            } finally {
                encryptedBytes.fill(0)
            }
        } finally {
            salt.fill(0)
        }
    }

    private fun backupAad(version: Int): ByteArray? =
        if (version == BACKUP_VERSION_FOLDERS) FOLDER_BACKUP_AAD else null

    private fun validateBackup(data: BackupData, version: Int): String? = try {
        when {
            data.vaults.size > MAX_IMPORT_VAULTS -> "备份中的密码库数量过多"
            data.items.size > MAX_IMPORT_ITEMS -> "备份中的项目数量过多"
            data.vaults.map { it.id }.distinct().size != data.vaults.size -> "备份中存在重复的密码库标识"
            data.vaults.any {
                it.id.isBlank() ||
                    it.id.length > MAX_VAULT_ID_CHARS ||
                    it.name.isBlank() ||
                    it.name.length > MAX_VAULT_NAME_CHARS ||
                    it.icon.length > MAX_ICON_CHARS
            } -> "备份中包含无效的密码库"
            else -> validateBackupFolders(data, version)
        }
    } catch (_: Exception) {
        // Gson can assign null to Kotlin non-null properties in malformed external JSON.
        "备份结构无效"
    }

    private fun validateBackupFolders(data: BackupData, version: Int): String? {
        val hasMembership = data.items.any { item: BackupItem? -> item?.folderId != null }
        if (version < BACKUP_VERSION_FOLDERS) {
            return if (data.folders != null || hasMembership) "旧版备份不能包含文件夹数据" else null
        }
        val folderRows = data.folders ?: return "备份缺少文件夹数据"
        if (folderRows.isEmpty() || folderRows.size > MAX_IMPORT_FOLDERS) return "备份中的文件夹数量无效"
        val owners = data.vaults.mapTo(hashSetOf()) { it.id }
        val folders = hashMapOf<String, String>()
        val names = hashSetOf<Pair<String, String>>()
        for (folder in folderRows) {
            if (folder.id.isBlank() || folder.id.length > MAX_FOLDER_ID_CHARS ||
                folder.name.length !in 1..MAX_FOLDER_NAME_LENGTH || folder.name != folder.name.trim() ||
                folder.vaultId !in owners || folders.put(folder.id, folder.vaultId) != null ||
                !names.add(folder.vaultId to folderNameKey(folder.name))
            ) return "备份中包含无效或重复的文件夹"
        }
        // v3 records always belong to a vault in this authenticated backup. Unlike the legacy
        // formats, v3 can also clear an existing folder assignment during overwrite.
        if (data.items.any { item: BackupItem? -> item != null &&
                (item.vaultId !in owners || item.folderId?.let { folders[it] != item.vaultId } == true)
            }
        ) return "备份中包含无效的密码库或文件夹归属"
        return null
    }

    private fun DecryptedPassword.matchKey(): String? =
        buildMatchKey(username, password, url)

    private fun ImportCandidate.matchKey(): String? =
        buildMatchKey(username, password, url)

    private fun buildOverwriteIndex(items: List<DecryptedPassword>): MutableMap<String, MutableList<DecryptedPassword>> {
        val index = linkedMapOf<String, MutableList<DecryptedPassword>>()
        items.forEach { indexExisting(index, it) }
        return index
    }

    private fun indexExisting(
        index: MutableMap<String, MutableList<DecryptedPassword>>,
        item: DecryptedPassword
    ) {
        val key = item.matchKey() ?: return
        index.getOrPut(key) { mutableListOf() }.apply {
            if (none { it.id == item.id }) add(item)
        }
    }

    private fun removeIndexedExisting(
        index: MutableMap<String, MutableList<DecryptedPassword>>,
        item: DecryptedPassword
    ) {
        val key = item.matchKey() ?: return
        val bucket = index[key] ?: return
        bucket.removeAll { it.id == item.id }
        if (bucket.isEmpty()) index.remove(key)
    }

    private fun matchingExisting(
        index: Map<String, List<DecryptedPassword>>,
        candidate: ImportCandidate
    ): Sequence<DecryptedPassword> {
        val key = candidate.matchKey() ?: return emptySequence()
        return index[key].orEmpty().asSequence().filter { isSameCredential(it, candidate) }
    }

    private fun isSameCredential(existing: DecryptedPassword, candidate: ImportCandidate): Boolean {
        val existingUser = existing.username.trim()
        val candidateUser = candidate.username.trim()
        if (existingUser != candidateUser) return false

        val existingHost = OriginMatcher.canonicalTarget(existing.url)
        val candidateHost = OriginMatcher.canonicalTarget(candidate.url)
        if (existingHost == null || candidateHost == null || existingHost != candidateHost) return false
        if (existingUser.isNotEmpty()) return true
        return existing.password.isNotEmpty() && existing.password == candidate.password
    }

    private fun buildMatchKey(username: String, password: String, url: String): String? {
        val user = username.trim()
        val host = OriginMatcher.canonicalTarget(url) ?: return null
        return when {
            user.isNotEmpty() -> "host:$host|user:$user"
            password.isNotEmpty() -> "host:$host|empty-user"
            else -> null
        }
    }

    private fun normalizeHeader(value: String): String =
        value.trim().trim('\uFEFF').lowercase(Locale.ROOT).replace(" ", "_").replace("-", "_")

    private fun List<String>.indexOfAny(vararg candidates: String): Int {
        val wanted = candidates.map(::normalizeHeader).toSet()
        return indexOfFirst { it in wanted }
    }

    private fun isValidImportItem(item: BackupItem): Boolean = try {
        item.vaultId.isNotBlank() &&
            item.vaultId.length <= MAX_VAULT_ID_CHARS &&
            (item.customFields == null || runCatching { CustomFieldCodec.validate(item.customFields) }.isSuccess) &&
            (item.history == null || item.history.size <= PasswordRepository.MAX_HISTORY_KEEP &&
                item.history.all { isValidVersion(it.password, it.changedAt) }) &&
            CredentialLimits.accepts(
                item.title,
                item.username,
                item.password,
                item.url,
                item.tags,
                item.note
            )
    } catch (_: Exception) {
        // Gson can materialise null into Kotlin non-null properties from hostile JSON.
        false
    }

    private fun isValidVersion(password: String, changedAt: Long): Boolean =
        password.isNotEmpty() && password.length <= CredentialLimits.MAX_PASSWORD_CHARS && changedAt >= 0L

    private fun requireExportable(item: DecryptedPassword) {
        require(CredentialLimits.accepts(item.title, item.username, item.password, item.url, item.tags, item.note)) {
            "记录超过导入字段限制，无法生成可恢复的备份"
        }
        CustomFieldCodec.validate(item.customFields)
    }

}

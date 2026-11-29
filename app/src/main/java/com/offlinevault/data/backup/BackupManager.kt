package com.offlinevault.data.backup

import com.google.gson.Gson
import com.google.gson.JsonParser
import com.offlinevault.autofill.OriginMatcher
import com.offlinevault.data.db.AppDatabase
import com.offlinevault.data.model.VaultEntity
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.model.CustomField
import com.offlinevault.data.model.CustomFieldCodec
import com.offlinevault.data.model.TagCodec
import com.offlinevault.data.repository.DecryptedPassword
import com.offlinevault.data.repository.DatabaseWriteGate
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.VaultRepository
import com.offlinevault.security.CryptoManager
import com.offlinevault.security.KdfVersions
import com.offlinevault.security.VaultLockedException
import com.offlinevault.security.SessionManager
import com.google.gson.stream.JsonWriter
import androidx.room.withTransaction
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.SecretKey
import kotlin.coroutines.coroutineContext

/**
 * Handles JSON (encrypted) and CSV import/export. Everything runs locally; nothing is uploaded.
 */
class BackupManager(
    private val vaultRepository: VaultRepository,
    private val passwordRepository: PasswordRepository,
    /** Present in production so creation of an import vault and its credentials commits atomically. */
    private val database: AppDatabase? = null
) {
    companion object {
        const val MIN_BACKUP_PASSWORD_LENGTH = 8
        private const val MAX_IMPORT_VAULTS = 1_000
        private const val MAX_IMPORT_ITEMS = 50_000
        private const val MAX_CSV_ROWS = MAX_IMPORT_ITEMS + 1
        private const val OWN_CSV_VERSION_COLUMN = "offline_vault_csv_version"
        private const val OWN_CSV_VERSION = "1"
        private const val MAX_CSV_COLUMNS = 128
        private const val MAX_VAULT_ID_CHARS = 200
        private const val MAX_VAULT_NAME_CHARS = 40
        private const val MAX_ICON_CHARS = 64
        private const val MAX_TITLE_CHARS = 512
        private const val MAX_USERNAME_CHARS = 1_024
        private const val MAX_PASSWORD_CHARS = 32 * 1_024
        private const val MAX_URL_CHARS = 4 * 1_024
        private const val MAX_NOTE_CHARS = 128 * 1_024
        private const val MAX_TAGS = 100
        private const val MAX_TAG_CHARS = 256
        private const val MAX_CSV_FIELD_CHARS = 1024 * 1024
        private const val PREVIEW_SAMPLE_LIMIT = 5
        // Bound each encryption batch. Invalid input rows are counted during preparation;
        // an unexpected write failure must abort the transaction instead of replaying writes.
        private const val IMPORT_WRITE_BATCH_SIZE = 200
        private const val NEW_IMPORT_VAULT_PLACEHOLDER = "__new_vault__"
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
        val customFields: List<CustomField>? = null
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
            customFields = customFields ?: existing?.customFields.orEmpty()
        )
    }

    private data class PreparedImport(
        val formatLabel: String,
        val targetLabel: String,
        val candidates: List<ImportCandidate>,
        val invalidItems: Int,
        val warnings: List<String>
    )

    private val gson = Gson()
    // JSON import may be launched from both the list and settings flows. Serialise the full
    // read/index/write operation so simultaneous taps cannot calculate duplicates from stale data.
    private val importMutex = Mutex()
    private val importReviewGeneration = AtomicLong(-1)
    private data class PendingImportResult(val generation: Long, val receipt: Long)
    private val nextImportReceipt = AtomicLong(0)
    private val pendingImportResult = AtomicReference<PendingImportResult?>(null)

    /** Shared by both import screens; never replay an unacknowledged operation in this session. */
    internal fun requireImportResultReview(generation: Long) {
        importReviewGeneration.updateAndGet { maxOf(it, generation) }
    }

    internal fun acknowledgeImportResult(result: ImportResult) {
        val pending = pendingImportResult.get() ?: return
        if (result.commitReceipt != 0L && pending.receipt == result.commitReceipt) {
            pendingImportResult.compareAndSet(pending, null)
        }
    }

    private fun importNeedsReview(generation: Long): Boolean =
        importReviewGeneration.get() == generation || pendingImportResult.get()?.generation == generation

    // ---- JSON export (encrypted) ------------------------------------------

    suspend fun buildEncryptedJsonBackup(backupPassword: String): String =
        SessionManager.withActiveSession { buildEncryptedJsonBackupInternal(backupPassword) }

    private suspend fun buildEncryptedJsonBackupInternal(backupPassword: String): String {
        require(backupPassword.length >= MIN_BACKUP_PASSWORD_LENGTH) {
            "备份密码至少需要 $MIN_BACKUP_PASSWORD_LENGTH 个字符"
        }
        // Capture both tables in one Room snapshot, then encrypt and serialize after it closes.
        // The credential rows in this pair are still encrypted and include every active item.
        suspend fun readSnapshot() =
            vaultRepository.allOnce().map { BackupVault(it.id, it.name, it.icon) } to
                passwordRepository.encryptedBackupRows()
        val (vaults, credentials) = if (database != null) {
            database.withTransaction { readSnapshot() }
        } else {
            readSnapshot()
        }
        require(vaults.size <= MAX_IMPORT_VAULTS) { "密码库数量过多，无法导出" }
        validateBackup(BackupData(vaults, emptyList()))?.let { throw IllegalArgumentException(it) }
        val plainBytes = buildPlainBackupBytes(vaults, credentials)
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
            val encryptedBlob = CryptoManager.encrypt(requireNotNull(key), plainBytes)
            blob = encryptedBlob
            val verified = CryptoManager.decrypt(requireNotNull(key), encryptedBlob)
            try {
                check(java.security.MessageDigest.isEqual(plainBytes, verified)) { "备份加解密校验失败" }
            } finally { verified.fill(0) }
            CryptoManager.destroyKey(requireNotNull(key))
            key = null

            val encodedSalt = CryptoManager.encode(salt)
            val encodedBlob = CryptoManager.encode(encryptedBlob)
            val wrapper = EncryptedBackup(
                version = 2,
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
    private suspend fun buildPlainBackupBytes(vaults: List<BackupVault>, credentials: List<PasswordEntity>): ByteArray {
        val output = WipeableByteArrayOutputStream()
        val writer = JsonWriter(OutputStreamWriter(output, Charsets.UTF_8))
        return try {
            writer.beginObject()
            writer.name("vaults").beginArray()
            vaults.forEach { vault ->
                writer.beginObject()
                writer.name("id").value(vault.id)
                writer.name("name").value(vault.name)
                writer.name("icon").value(vault.icon)
                writer.endObject()
            }
            writer.endArray()
            writer.name("items").beginArray()
            var itemCount = 0
            passwordRepository.forEachDecrypted(credentials) { item ->
                itemCount++
                require(itemCount <= MAX_IMPORT_ITEMS) { "密码项目过多，无法导出" }
                requireExportable(item)
                writer.beginObject()
                writer.name("vaultId").value(item.vaultId)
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

    private class WipeableByteArrayOutputStream : ByteArrayOutputStream() {
        private val limit = com.offlinevault.utils.FileIo.MAX_IMPORT_BYTES * 3 / 4 - 2048
        override fun write(value: Int) {
            require(count < limit) { "备份超过可恢复大小限制" }
            super.write(value)
        }
        override fun write(bytes: ByteArray, offset: Int, length: Int) {
            require(length <= limit - count) { "备份超过可恢复大小限制" }
            super.write(bytes, offset, length)
        }
        fun wipe() {
            buf.fill(0)
            reset()
        }
    }

    // ---- JSON import -------------------------------------------------------

    suspend fun previewJsonBackup(content: String, backupPassword: String): ImportPreview = SessionManager.withActiveSession {
        val prepared = prepareJsonImport(content, backupPassword)
        buildPreview(prepared)
    }

    suspend fun importJsonBackup(
        content: String,
        backupPassword: String,
        strategy: ImportConflictStrategy = ImportConflictStrategy.SKIP,
        generation: Long = SessionManager.requireActiveSession()
    ): ImportResult = importMutex.withLock {
        SessionManager.requireActiveSession(generation)
        if (importNeedsReview(generation)) return ImportResult(0, 0, 0,
            listOf("上次导入结果需核对，请先查看密码库，再锁定并重新解锁后继续导入"))
        val backupData: BackupData
        try {
            // Parse once. Repeating PBKDF2 + AES-GCM merely to retrieve the vault rows makes
            // encrypted imports needlessly slow on older phones.
            backupData = parseEncryptedBackupData(content, backupPassword)
            validateBackup(backupData)?.let { throw IllegalArgumentException(it) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultLockedException) {
            throw e
        } catch (e: IllegalArgumentException) {
            return ImportResult(0, 0, 0, listOf(e.message ?: "备份结构无效"))
        } catch (_: Exception) {
            return ImportResult(0, 0, 0, listOf("无法读取备份：密码错误或文件已损坏"))
        }

        return importInTransaction(generation) {
            SessionManager.requireActiveSession(generation)
            val existingVaults = vaultRepository.allOnce()
            val prepared = prepareJsonImport(backupData, existingVaults)
            val existingIds = existingVaults.mapTo(hashSetOf()) { it.id }
            for (vault in backupData.vaults) {
                if (vault.id !in existingIds) {
                    vaultRepository.insertImported(VaultEntity(id = vault.id, name = vault.name, icon = vault.icon))
                }
            }
            importPrepared(prepared, strategy)
        }
    }

    // ---- CSV export -------------------------------------------------------

    /**
     * Builds CSV for a vault. [slim] = true emits only the browser-compatible
     * name,url,username,password columns (easy to import into Chrome/Edge); otherwise the full
     * format including note and tags is produced.
     */
    suspend fun buildCsvForVault(vaultId: String, slim: Boolean = false): String = SessionManager.withActiveSession {
        val items = passwordRepository.decryptedForVault(vaultId)
        require(items.size <= MAX_IMPORT_ITEMS) { "CSV 中的项目数量过多" }
        require(!slim || items.none { it.customFields.isNotEmpty() }) {
            "浏览器 CSV 无法保存自定义字段或 TOTP，请选择完整 CSV 或加密 JSON"
        }
        val sb = StringBuilder()
        val header = if (slim) listOf("name", "url", "username", "password")
        else listOf("name", "url", "username", "password", "note", "tags", "custom_fields", OWN_CSV_VERSION_COLUMN)
        sb.append(CsvUtils.buildRow(header)).append("\n")
        for (item in items) {
            coroutineContext.ensureActive()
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

    suspend fun previewChromeCsv(content: String, targetVaultId: String): ImportPreview = SessionManager.withActiveSession {
        val prepared = prepareCsvImport(content, targetVaultId)
        buildPreview(prepared)
    }

    suspend fun importChromeCsv(
        content: String,
        targetVaultId: String,
        strategy: ImportConflictStrategy = ImportConflictStrategy.SKIP,
        generation: Long = SessionManager.requireActiveSession()
    ): ImportResult = importMutex.withLock {
        SessionManager.requireActiveSession(generation)
        if (importNeedsReview(generation)) return ImportResult(0, 0, 0,
            listOf("上次导入结果需核对，请先查看密码库，再锁定并重新解锁后继续导入"))
        val prepared = try {
            prepareCsvImport(content, targetVaultId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultLockedException) {
            throw e
        } catch (e: IllegalArgumentException) {
            return ImportResult(0, 0, 0, listOf(e.message ?: "CSV 文件无效"))
        } catch (_: Exception) {
            return ImportResult(0, 0, 0, listOf("导入失败，请检查文件后重试"))
        }
        if (prepared.candidates.isEmpty()) {
            return ImportResult(0, 0, prepared.invalidItems, listOf("没有可导入的有效项目"))
        }
        return importInTransaction(generation) {
            SessionManager.requireActiveSession(generation)
            val effectiveTargetVaultId = resolveCsvImportVaultId(targetVaultId)
            val normalized = prepared.copy(
                candidates = prepared.candidates.map { it.copy(vaultId = effectiveTargetVaultId) }
            )
            importPrepared(normalized, strategy)
        }
    }

    // ---- Import planning ---------------------------------------------------

    private suspend fun prepareJsonImport(content: String, backupPassword: String): PreparedImport {
        val data = parseEncryptedBackupData(content, backupPassword)
        validateBackup(data)?.let { throw IllegalArgumentException(it) }
        return prepareJsonImport(data, vaultRepository.allOnce())
    }

    /** Builds the plan from a validated backup and the current vaults. */
    private suspend fun prepareJsonImport(data: BackupData, existingVaults: List<VaultEntity>): PreparedImport {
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
                tags = item.tags,
                note = item.note,
                favorite = item.favorite,
                customFields = item.customFields
            )
        }

        val warnings = buildList {
            if (reroutedCount > 0) add("${reroutedCount} 项无法匹配原密码库，已改为导入到“$fallbackVaultName”")
        }
        val targetLabel = when (effectiveVaultIds.size) {
            0 -> "无可用密码库"
            1 -> fallbackVaultName
            else -> "多个密码库"
        }
        return PreparedImport("加密备份 JSON", targetLabel, candidates, invalidItems, warnings)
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
        val effectiveVaultId = existingVault?.id ?: targetVaultId.ifBlank { NEW_IMPORT_VAULT_PLACEHOLDER }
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
                val title = at(nameIdx).ifEmpty { at(urlIdx).ifEmpty { "已导入" } }
                val username = at(userIdx)
                // Spaces are significant in credentials, even if other CSV metadata is trimmed.
                val password = if (ownCsv) at(passIdx) else row[passIdx]
                val url = at(urlIdx)
                // A missing column/cell means preserve on overwrite, not clear existing data.
                val note = noteIdx.takeIf { it in row.indices }?.let(::at)
                val tags = tagsIdx.takeIf { it in row.indices }?.let {
                    if (ownCsv) TagCodec.decode(at(it)) else TagCodec.normalize(at(it).split('|', ','))
                }
                if (password.isEmpty() && username.isEmpty() ||
                    !isValidCandidateFields(title, username, password, url, tags.orEmpty(), note.orEmpty())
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
                    customFields = fieldsIdx.takeIf { it in row.indices }?.let { CustomFieldCodec.decode(at(it)) }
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
        val existingByVault = existingIndexByVault(prepared.candidates.map { it.vaultId }.distinct())
        var newItems = 0
        var duplicateItems = 0
        val sampleTitles = mutableListOf<String>()

        for ((vaultId, vaultItems) in prepared.candidates.groupBy { it.vaultId }) {
            val seen = existingByVault[vaultId] ?: mutableMapOf()
            for (candidate in vaultItems) {
                coroutineContext.ensureActive()
                if (matchingExisting(seen, candidate).any()) {
                    duplicateItems++
                } else {
                    indexCandidate(seen, candidate)
                    newItems++
                    if (sampleTitles.size < PREVIEW_SAMPLE_LIMIT) {
                        sampleTitles += candidate.title.ifBlank { candidate.url.ifBlank { "未命名项目" } }
                    }
                }
            }
        }

        return ImportPreview(
            formatLabel = prepared.formatLabel,
            targetLabel = prepared.targetLabel,
            totalItems = prepared.candidates.size + prepared.invalidItems,
            newItems = newItems,
            duplicateItems = duplicateItems,
            invalidItems = prepared.invalidItems,
            sampleTitles = sampleTitles,
            warnings = prepared.warnings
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
                    val seen = buildCandidateIndex(passwordRepository.decryptedForVaultSkippingCorrupt(vaultId))
                    val toInsert = mutableListOf<DecryptedPassword>()
                    for (candidate in vaultCandidates) {
                        coroutineContext.ensureActive()
                        if (matchingExisting(seen, candidate).any()) {
                            skipped++
                        } else {
                            toInsert += candidate.toDecrypted()
                            indexCandidate(seen, candidate)
                        }
                    }
                    imported += insertCandidates(vaultId, toInsert)
                }

                ImportConflictStrategy.KEEP_BOTH -> {
                    val toInsert = vaultCandidates.map {
                        coroutineContext.ensureActive()
                        it.toDecrypted()
                    }
                    imported += insertCandidates(vaultId, toInsert)
                }

                ImportConflictStrategy.OVERWRITE -> {
                    val seen = buildCandidateIndex(passwordRepository.decryptedForVaultSkippingCorrupt(vaultId))
                    val pendingCreates = linkedMapOf<String, DecryptedPassword>()
                    var tempCounter = 0

                    for (candidate in vaultCandidates) {
                        coroutineContext.ensureActive()
                        val matches = matchingExisting(seen, candidate).iterator()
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
                                // The later duplicate replaces the pending row; account for the
                                // superseded input so result totals still match the preview.
                                skipped++
                                pendingCreates[existing.id] = replacement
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
                                    customFields = candidate.customFields
                                )
                                updated++
                                removeIndexedExisting(seen, existing)
                                indexExisting(seen, replacement)
                            }
                        } else {
                            val pendingId = "$PENDING_IMPORT_ID_PREFIX:$vaultId:${tempCounter++}"
                            val pending = candidate.toDecrypted(id = pendingId)
                            pendingCreates[pendingId] = pending
                            indexExisting(seen, pending)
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

    private suspend fun insertCandidates(vaultId: String, items: List<DecryptedPassword>): Int {
        var inserted = 0
        for (batch in items.chunked(IMPORT_WRITE_BATCH_SIZE)) {
            coroutineContext.ensureActive()
            inserted += passwordRepository.importDecrypted(vaultId, batch)
        }
        return inserted
    }

    private suspend fun existingIndexByVault(
        vaultIds: List<String>
    ): Map<String, MutableMap<String, MutableList<DecryptedPassword>>> {
        val result = mutableMapOf<String, MutableMap<String, MutableList<DecryptedPassword>>>()
        for (vaultId in vaultIds.distinct().filterNot { it == NEW_IMPORT_VAULT_PLACEHOLDER }) {
            result[vaultId] = buildCandidateIndex(passwordRepository.decryptedForVaultSkippingCorrupt(vaultId))
        }
        return result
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
        try {
            val result = DatabaseWriteGate.withTransaction(
                transaction = { action -> if (database != null) database.withTransaction { action() } else action() },
                block = block
            )
            val receipt = nextImportReceipt.incrementAndGet()
            // Still inside importMutex: another entry point cannot pass before UI delivery.
            pendingImportResult.set(PendingImportResult(generation, receipt))
            return result.copy(commitReceipt = receipt)
        } catch (e: DatabaseWriteOutcomeException) {
            requireImportResultReview(generation)
            throw e
        } catch (e: CancellationException) {
            requireImportResultReview(generation)
            throw e
        }
    }

    /**
     * The JSON-backup UI is exclusively for encrypted Offline Vault wrappers. Keeping the wrapper
     * shape check ahead of Gson deserialization prevents ordinary transfer JSON from being treated
     * as a password-protected backup merely because model defaults happen to look valid.
     */
    private fun parseEncryptedBackupData(content: String, backupPassword: String): BackupData {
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
        require(wrapper.version in 1..2) { "不支持此备份版本，请使用兼容版本导入" }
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
                    CryptoManager.decrypt(key, encryptedBytes)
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
                        gson.fromJson(reader, BackupData::class.java)
                            ?: throw IllegalArgumentException("备份为空或格式无效")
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

    private fun validateBackup(data: BackupData): String? = try {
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
            else -> null
        }
    } catch (_: Exception) {
        // Gson can assign null to Kotlin non-null properties in malformed external JSON.
        "备份结构无效"
    }

    private fun DecryptedPassword.matchKey(): String? =
        buildMatchKey(username, password, url)

    private fun ImportCandidate.matchKey(): String? =
        buildMatchKey(username, password, url)

    private fun buildCandidateIndex(items: List<DecryptedPassword>): MutableMap<String, MutableList<DecryptedPassword>> {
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

    private fun indexCandidate(
        index: MutableMap<String, MutableList<DecryptedPassword>>,
        candidate: ImportCandidate
    ) {
        val key = candidate.matchKey() ?: return
        index.getOrPut(key) { mutableListOf() }.add(candidate.toDecrypted())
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
            isValidCandidateFields(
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

    private fun requireExportable(item: DecryptedPassword) {
        require(isValidCandidateFields(item.title, item.username, item.password, item.url, item.tags, item.note)) {
            "记录超过导入字段限制，无法生成可恢复的备份"
        }
        CustomFieldCodec.validate(item.customFields)
    }

    private fun isValidCandidateFields(
        title: String,
        username: String,
        password: String,
        url: String,
        tags: List<String>,
        note: String
    ): Boolean =
        title.length <= MAX_TITLE_CHARS &&
            username.length <= MAX_USERNAME_CHARS &&
            password.length <= MAX_PASSWORD_CHARS &&
            url.length <= MAX_URL_CHARS &&
            note.length <= MAX_NOTE_CHARS &&
            tags.size <= MAX_TAGS &&
            tags.all { it.length <= MAX_TAG_CHARS }
}

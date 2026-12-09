package com.offlinevault.data.repository

import com.offlinevault.autofill.OriginMatcher
import com.offlinevault.data.dao.FolderDao
import com.offlinevault.data.dao.PasswordDao
import com.offlinevault.data.db.AppDatabase
import androidx.room.withTransaction
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.model.PasswordHistoryEntity
import com.offlinevault.data.model.TagCodec
import com.offlinevault.data.preferences.SecurityPreferences
import com.offlinevault.data.model.CustomField
import com.offlinevault.data.model.CredentialLimitException
import com.offlinevault.data.model.CredentialLimits
import com.offlinevault.data.model.CustomFieldCodec
import com.offlinevault.data.model.CustomFieldType
import com.offlinevault.security.CryptoManager
import com.offlinevault.security.EncryptedField
import com.offlinevault.security.PasswordStrengthChecker
import com.offlinevault.security.PasswordSecurityCandidate
import com.offlinevault.security.SessionManager
import com.offlinevault.security.Totp
import com.offlinevault.security.TotpCode
import com.offlinevault.security.VaultDataCorruptionException
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext
import java.util.UUID

/** A fully decrypted credential, used only in-memory by the UI while unlocked. */
data class DecryptedPassword(
    val id: String,
    val vaultId: String,
    val title: String,
    val username: String,
    val password: String,
    val url: String,
    val tags: List<String>,
    val note: String,
    val strengthScore: Int,
    val createdAt: Long,
    val updatedAt: Long,
    val favorite: Boolean = false,
    val customFields: List<CustomField> = emptyList(),
    val folderId: String? = null
)

/** Only the stored ciphertext snapshot is retained for optimistic edit validation. */
internal class CredentialEditRevision(private val original: PasswordEntity) {
    fun matches(current: PasswordEntity?): Boolean =
        current != null && original == current.copy(favorite = original.favorite, folderId = original.folderId)
}

internal class CredentialEditSnapshot(val item: DecryptedPassword, val revision: CredentialEditRevision)
internal class CredentialEditConflictException : IllegalStateException("Credential changed since it was opened")

/** A decrypted previous password, shown in the credential's history view. */
data class PasswordHistoryItem(
    val id: String,
    val password: String,
    val changedAt: Long
)

internal data class AutofillAccount(
    val id: String,
    val vaultId: String,
    val title: String,
    val username: String,
    val url: String
)

internal data class TotpAccount(
    val passwordId: String,
    val fieldId: String,
    val title: String,
    val username: String,
    val label: String,
    val revision: Long
)

internal data class TotpDirectory(
    val generation: Long,
    val accounts: List<TotpAccount>,
    val unreadableRecords: Int
)

/** Minimum decrypted shape required by the on-demand password-health report. */
data class PasswordHealthCandidate(
    val id: String,
    val title: String,
    val username: String,
    val strengthScore: Int,
    val passwordFingerprint: String?,
    val passwordLength: Int,
    val characterClasses: Int,
    val isCommonWeakPassword: Boolean,
    val updatedAt: Long
) {
    fun toSecurityCandidate() = PasswordSecurityCandidate(
        id = id,
        strengthScore = strengthScore,
        passwordFingerprint = passwordFingerprint,
        passwordLength = passwordLength,
        characterClasses = characterClasses,
        isCommonWeakPassword = isCommonWeakPassword,
        updatedAt = updatedAt
    )
}

internal data class PasswordHealthSnapshot(
    val candidates: List<PasswordHealthCandidate>,
    val unreadableCredentials: Int,
    val totpConfiguredCredentials: Int,
    val unreadableCustomFields: Int
)

internal class AmbiguousAutofillCredentialException : IllegalStateException("Ambiguous Autofill save destination")
internal class AutofillUpdateNotConfirmedException : IllegalStateException("Autofill update not confirmed")
internal class CredentialMoveConflictException : IllegalStateException("Destination contains a matching credential")

class PasswordRepository(
    private val passwordDao: PasswordDao,
    private val database: AppDatabase? = null,
    private val preferences: SecurityPreferences? = null,
    private val folderDao: FolderDao? = database?.folderDao()
) {

    companion object {
        /** Trashed credentials are kept this many days before automatic permanent deletion. */
        const val TRASH_RETENTION_DAYS = 30

        const val MAX_HISTORY_KEEP = SecurityPreferences.MAX_PASSWORD_HISTORY_KEEP
    }

    fun passwordsByVault(vaultId: String): Flow<List<PasswordEntity>> =
        // List views skip any individually corrupted row so one bad entry can't blank the whole
        // screen; the detail view still surfaces a per-item corruption error.
        passwordDao.getPasswordsByVaultId(vaultId)
            .combine(SessionManager.activeGeneration) { rows, generation ->
                if (generation == null) return@combine emptyList()
                try {
                    SessionManager.withActiveSession {
                        SessionManager.requireActiveSession(generation)
                        rows.mapNotNull { row ->
                            coroutineContext.ensureActive()
                            decryptMetadataOrNull(row)
                        }
                    }
                } catch (_: VaultLockedException) {
                    emptyList()
                }
            }

    fun observe(id: String): Flow<PasswordEntity?> =
        passwordDao.observeById(id)
            .combine(SessionManager.activeGeneration) { row, generation ->
                if (generation == null) return@combine null
                try {
                    // Keep the entity encrypted: detail decryption must happen exactly once.
                    SessionManager.withActiveSession {
                        SessionManager.requireActiveSession(generation)
                        row
                    }
                } catch (_: VaultLockedException) {
                    null
                }
            }

    /** Decrypts only list metadata; password, note, history and custom fields stay sealed. */
    internal suspend fun searchSnapshot(vaultId: String?, generation: Long): PasswordSearchSnapshot =
        SessionManager.withActiveSession {
            SessionManager.requireActiveSession(generation)
            val rows = if (vaultId == null) passwordDao.getAllOnce() else passwordDao.getPasswordsByVaultIdOnce(vaultId)
            var unreadableCount = 0
            val searchable = buildList {
                for (row in rows) {
                    coroutineContext.ensureActive()
                    SessionManager.requireActiveSession(generation)
                    if (row.deletedAt != 0L || (vaultId != null && row.vaultId != vaultId)) continue
                    val item = skipCorrupt {
                        val metadata = decryptMetadata(row)
                        PasswordSearchRow(
                            row.id, row.vaultId, metadata.title, metadata.username, metadata.url,
                            TagCodec.decode(metadata.tags), row.favorite, row.createdAt, row.updatedAt
                        )
                    }
                    if (item == null) unreadableCount++ else add(item)
                }
            }.sortedWith(compareByDescending(PasswordSearchRow::updatedAt).thenBy(PasswordSearchRow::id))
            SessionManager.requireActiveSession(generation)
            PasswordSearchSnapshot(searchable, unreadableCount)
        }

    /** Lists authenticator accounts without publishing any seeds or decrypting saved passwords. */
    internal fun observeTotpDirectory(): Flow<TotpDirectory?> = passwordDao.observeTotpSources()
        .distinctUntilChanged()
        .combine(SessionManager.activeGeneration) { rows, generation ->
            if (generation == null) return@combine null
            try {
                SessionManager.withActiveSession {
                    var unreadable = 0
                    val accounts = buildList {
                        for (row in rows) {
                            coroutineContext.ensureActive()
                            SessionManager.requireActiveSession(generation)
                            val items = skipCorrupt {
                                val fields = decodeCustomFields(row.encryptedCustomFields, row.id, row.vaultId)
                                    .filter { it.type == CustomFieldType.TOTP }
                                if (fields.isEmpty()) emptyList() else {
                                    val title = EncryptedField.decrypt(row.title, fieldContext(row.id, "title"))
                                    val username = EncryptedField.decrypt(row.username, fieldContext(row.id, "username"))
                                    fields.map { TotpAccount(row.id, it.id, title, username, it.label, row.updatedAt) }
                                }
                            }
                            if (items == null) unreadable++ else addAll(items)
                        }
                    }.sortedWith(compareBy(TotpAccount::title, TotpAccount::label, TotpAccount::passwordId, TotpAccount::fieldId))
                    SessionManager.requireActiveSession(generation)
                    TotpDirectory(generation, accounts, unreadable)
                }
            } catch (_: VaultLockedException) {
                null
            }
        }
        .distinctUntilChanged()
        .flowOn(Dispatchers.Default)

    /** Load the current field on demand; editing, trashing or removing the entry invalidates it. */
    internal suspend fun generateTotpCode(
        account: TotpAccount,
        generation: Long,
        nowMillis: Long
    ): TotpCode? = SessionManager.withActiveSession {
        SessionManager.requireActiveSession(generation)
        val row = passwordDao.getById(account.passwordId) ?: return@withActiveSession null
        if (row.deletedAt != 0L || row.updatedAt != account.revision) return@withActiveSession null
        val field = decodeCustomFields(row.encryptedCustomFields, row.id, row.vaultId)
            .firstOrNull { it.id == account.fieldId && it.type == CustomFieldType.TOTP } ?: return@withActiveSession null
        Totp.generate(Totp.parse(field.value), nowMillis)
    }

    /** Decrypts one entity under the session gate for callers outside this repository. */
    suspend fun decryptForActiveSession(entity: PasswordEntity): DecryptedPassword =
        SessionManager.withActiveSession { decryptInternal(entity) }

    /** Decrypts the password + note while an enclosing session gate is active. */
    private fun decryptInternal(entity: PasswordEntity, includeExtras: Boolean = true): DecryptedPassword {
        SessionManager.requireKey()
        val metadata = decryptMetadata(entity)
        val password = decryptRequired(entity.encryptedPassword, "password", entity.id)
        val note = if (!includeExtras || entity.encryptedNote.isBlank()) "" else
            decryptRequired(entity.encryptedNote, "note", entity.id)
        return DecryptedPassword(
            id = entity.id,
            vaultId = entity.vaultId,
            title = metadata.title,
            username = metadata.username,
            password = password,
            url = metadata.url,
            tags = TagCodec.decode(metadata.tags),
            note = note,
            strengthScore = entity.strengthScore,
            createdAt = entity.createdAt,
            updatedAt = entity.updatedAt,
            favorite = entity.favorite,
            folderId = entity.folderId,
            customFields = if (!includeExtras) emptyList() else
                decodeCustomFields(entity.encryptedCustomFields, entity.id, entity.vaultId)
        )
    }

    suspend fun getDecrypted(id: String): DecryptedPassword? =
        SessionManager.withActiveSession {
            passwordDao.getById(id)?.let(::decryptInternal)
        }

    internal suspend fun loadForEdit(id: String, generation: Long): CredentialEditSnapshot? =
        SessionManager.withActiveSession {
            SessionManager.requireActiveSession(generation)
            val stored = passwordDao.getById(id)?.takeIf { it.deletedAt == 0L } ?: return@withActiveSession null
            CredentialEditSnapshot(decryptInternal(stored), CredentialEditRevision(stored))
        }

    /** Encrypts and stores a new or edited credential. */
    internal suspend fun save(
        id: String?,
        vaultId: String,
        title: String,
        username: String,
        password: String,
        url: String,
        tags: List<String>,
        note: String,
        favorite: Boolean? = null,
        customFields: List<CustomField>? = null,
        preserveHistoryForBackup: Boolean = false,
        destinationFolderId: String? = null,
        replaceFolderAssignment: Boolean = false,
        editRevision: CredentialEditRevision? = null,
        generation: Long = SessionManager.requireActiveSession()
    ): String = write {
        SessionManager.requireActiveSession(generation)
        saveInternal(id, vaultId, title, username, password, url, tags, note, favorite, customFields,
            preserveHistoryForBackup, destinationFolderId, replaceFolderAssignment, editRevision)
    }

    private suspend fun saveInternal(
        id: String?,
        vaultId: String,
        title: String,
        username: String,
        password: String,
        url: String,
        tags: List<String>,
        note: String,
        favorite: Boolean?,
        customFields: List<CustomField>? = null,
        preserveHistoryForBackup: Boolean = false,
        destinationFolderId: String? = null,
        replaceFolderAssignment: Boolean = false,
        editRevision: CredentialEditRevision? = null
    ): String {
        return SessionManager.withActiveSession {
            val cleanTitle = title.trim()
            val cleanUsername = username.trim()
            val cleanUrl = url.trim()
            val cleanTags = TagCodec.normalize(tags)
            if (!CredentialLimits.accepts(cleanTitle, cleanUsername, password, cleanUrl, cleanTags, note)) {
                throw CredentialLimitException()
            }
            val now = System.currentTimeMillis()
            val existing = id?.let { passwordDao.getById(it) }
            if (editRevision != null && !editRevision.matches(existing)) throw CredentialEditConflictException()
            require(id == null || existing != null) { "Credential no longer exists" }
            require(existing == null || existing.deletedAt == 0L) { "Credential is in trash" }
            require(existing == null || existing.vaultId == vaultId) {
                "Credential belongs to a different vault"
            }
            if (destinationFolderId != null) requireFolder(vaultId, destinationFolderId)
            val entityId = existing?.id ?: UUID.randomUUID().toString()

            val entity = PasswordEntity(
                id = entityId,
                vaultId = vaultId,
                title = EncryptedField.encrypt(cleanTitle, fieldContext(entityId, "title")),
                username = EncryptedField.encrypt(cleanUsername, fieldContext(entityId, "username")),
                encryptedPassword = EncryptedField.encryptSecret(password, fieldContext(entityId, "password")),
                url = EncryptedField.encrypt(cleanUrl, fieldContext(entityId, "url")),
                tags = EncryptedField.encrypt(
                    TagCodec.encodeNormalized(cleanTags),
                    fieldContext(entityId, "tags")
                ),
                encryptedNote = if (note.isBlank()) "" else
                    EncryptedField.encryptSecret(note, fieldContext(entityId, "note")),
                strengthScore = PasswordStrengthChecker.evaluate(password).score,
                createdAt = existing?.createdAt ?: now,
                updatedAt = now,
                deletedAt = existing?.deletedAt ?: 0L,
                favorite = favorite ?: existing?.favorite ?: false,
                encryptedCustomFields = customFields?.let { encryptCustomFields(it, entityId, vaultId) }
                    ?: existing?.encryptedCustomFields.orEmpty(),
                folderId = if (replaceFolderAssignment) destinationFolderId else destinationFolderId ?: existing?.folderId
            )
            if (existing != null) {
                updateWithPasswordHistory(existing, entity, password, preserveHistoryForBackup = preserveHistoryForBackup)
            } else {
                passwordDao.insert(entity)
            }
            database?.vaultDao()?.touch(vaultId, now)
            entity.id
        }
    }

    /** Moves a credential to the recycle bin (soft delete) instead of erasing it immediately. */
    suspend fun deleteById(id: String) {
        write {
            SessionManager.withActiveSession {
                passwordDao.softDelete(id, System.currentTimeMillis())
            }
        }
    }

    /** Moves several credentials to the recycle bin at once (batch delete). */
    suspend fun deleteMany(ids: List<String>, vaultId: String? = null): Int = batchWrite {
        val uniqueIds = ids.distinct()
        if (vaultId != null) require(uniqueIds.all { passwordDao.getById(it)?.vaultId == vaultId }) {
            "所选记录不属于当前密码库"
        }
        passwordDao.softDeleteBatch(uniqueIds, System.currentTimeMillis())
    }

    /** All-or-nothing within the selected vault. A missing/deleted row fails before any update. */
    suspend fun updateMany(vaultId: String, ids: Set<String>, favorite: Boolean? = null, tags: List<String>? = null): Int =
        batchWrite {
            require(favorite != null || tags != null)
            val rows = ids.map { requireNotNull(passwordDao.getById(it)) { "所选记录已不存在" } }
            require(rows.all { it.vaultId == vaultId && it.deletedAt == 0L }) { "所选记录不属于当前密码库" }
            val encodedTags = tags?.let {
                val normalized = TagCodec.normalize(it)
                if (!CredentialLimits.acceptsTags(normalized)) throw CredentialLimitException()
                TagCodec.encodeNormalized(normalized)
            }
            passwordDao.updateBatch(rows.map { row ->
                row.copy(
                    favorite = favorite ?: row.favorite,
                    tags = encodedTags?.let { EncryptedField.encrypt(it, fieldContext(row.id, "tags")) } ?: row.tags
                )
            })
            rows.size
        }

    /** Validates the complete cross-vault selection, then writes only favorite flags. */
    internal suspend fun setSearchFavorites(
        selected: Set<PasswordSearchRef>,
        favorite: Boolean,
        generation: Long
    ): Int = write {
        SessionManager.requireActiveSession(generation)
        require(selected.size in 1..PASSWORD_SEARCH_MAX_RESULTS)
        require(selected.mapTo(HashSet()) { it.id }.size == selected.size)
        val rows = selected.map { target ->
            coroutineContext.ensureActive()
            SessionManager.requireActiveSession(generation)
            val row = passwordDao.getById(target.id)
            require(row != null && row.vaultId == target.vaultId && row.deletedAt == 0L) {
                "所选记录已变更"
            }
            row
        }
        var updated = 0
        for (row in rows) {
            coroutineContext.ensureActive()
            SessionManager.requireActiveSession(generation)
            if (row.favorite != favorite) {
                passwordDao.setFavorite(row.id, favorite)
                updated++
            }
        }
        updated
    }

    private suspend fun <T> write(block: suspend () -> T): T = DatabaseWriteGate.withTransaction(
        transaction = { action -> if (database != null) database.withTransaction { action() } else action() },
        block = block
    )

    private suspend fun <T> batchWrite(block: suspend () -> T): T = write(block)

    /**
     * One Room transaction. Cross-vault rows and every history version are written with fresh IDs
     * before sources are deleted. In-vault moves only change the folder, never password age.
     */
    internal suspend fun moveCredentials(
        selected: Set<PasswordSearchRef>,
        targetVaultId: String,
        targetFolderId: String?,
        generation: Long
    ): Int {
        val db = checkNotNull(database) { "Moves require a Room transaction" }
        require(selected.size in 1..PASSWORD_MOVE_LIMIT && selected.mapTo(hashSetOf()) { it.id }.size == selected.size)
        return write {
            val context = coroutineContext
            fun checkActive() {
                context.ensureActive()
                SessionManager.requireActiveSession(generation)
            }
            checkActive()
            require(db.vaultDao().getById(targetVaultId) != null)
            if (targetFolderId != null) requireFolder(targetVaultId, targetFolderId)
            val sources = selected.map { ref ->
                checkActive()
                val row = passwordDao.getById(ref.id)
                require(row != null && row.vaultId == ref.vaultId && row.deletedAt == 0L)
                row
            }
            val incoming = sources.filter { it.vaultId != targetVaultId }
            if (incoming.isNotEmpty()) {
                val occupied = hashSetOf<MoveAccount>()
                for (row in passwordDao.getPasswordsByVaultIdOnce(targetVaultId)) {
                    checkActive()
                    moveAccount(row)?.let { occupied.add(it) }
                }
                for (row in incoming) {
                    checkActive()
                    if (moveAccount(row)?.let { !occupied.add(it) } == true) throw CredentialMoveConflictException()
                }
            }
            val changedVaults = linkedSetOf<String>()
            var changed = 0
            for (source in sources) {
                checkActive()
                if (source.vaultId == targetVaultId) {
                    if (source.folderId == targetFolderId) continue
                    check(passwordDao.assignFolder(source.id, source.vaultId, targetFolderId) == 1)
                } else {
                    val target = relocateEncryptedCredential(source, targetVaultId, targetFolderId)
                    val history = passwordDao.historyForOnce(source.id)
                    checkActive()
                    passwordDao.insertForMove(target)
                    // historyForOnce uses rowid as a tie breaker. Insert oldest-first to retain it.
                    for (version in history.asReversed()) {
                        checkActive()
                        passwordDao.insertHistory(relocateHistory(version, source, target))
                    }
                    checkActive()
                    check(passwordDao.deleteMovedSource(source.id, source.vaultId) == 1)
                }
                changedVaults += source.vaultId
                changedVaults += targetVaultId
                changed++
            }
            val now = System.currentTimeMillis()
            for (vault in changedVaults) {
                checkActive()
                db.vaultDao().touch(vault, now)
            }
            changed
        }
    }

    private data class MoveAccount(val target: String, val user: String)

    // Keep exact website/app matching and account case. A blank user on a known origin is
    // ambiguous; refuse to duplicate instead of inspecting or comparing another entry's password.
    private fun moveAccount(row: PasswordEntity): MoveAccount? {
        val url = EncryptedField.decrypt(row.url, fieldContext(row.id, "url"))
        val target = OriginMatcher.canonicalTarget(url) ?: return null
        return MoveAccount(target, EncryptedField.decrypt(row.username, fieldContext(row.id, "username")).trim())
    }

    private suspend fun requireFolder(vaultId: String, folderId: String) {
        val row = requireNotNull(folderDao?.find(vaultId, folderId)) { "Destination folder no longer exists" }
        FolderRepository.decrypt(row)
    }

    /** Pins/unpins a credential. Favorites sort to the top of the list. */
    suspend fun setFavorite(id: String, favorite: Boolean) {
        write {
            SessionManager.withActiveSession { passwordDao.setFavorite(id, favorite) }
        }
    }

    // ---- Recycle bin -------------------------------------------------------

    /** Trashed credentials, newest deletion first. Corrupted rows are skipped, never crash the list. */
    fun trashed(): Flow<List<PasswordEntity>> =
        passwordDao.observeTrashed()
            .combine(SessionManager.activeGeneration) { rows, generation ->
                if (generation == null) return@combine emptyList()
                try {
                    SessionManager.withActiveSession {
                        SessionManager.requireActiveSession(generation)
                        rows.mapNotNull { row ->
                            coroutineContext.ensureActive()
                            decryptMetadataOrNull(row)
                        }
                    }
                } catch (_: VaultLockedException) {
                    emptyList()
                }
            }

    suspend fun restore(id: String) {
        write {
            SessionManager.withActiveSession { passwordDao.restore(id) }
        }
    }

    suspend fun restoreMany(ids: Set<String>, generation: Long): Int = write {
        SessionManager.requireActiveSession(generation)
        ids.chunked(900).sumOf { passwordDao.restoreTrashedBatch(it) }
    }

    /** A stale trash confirmation must not erase a restored credential. */
    suspend fun permanentlyDelete(id: String) {
        write {
            require(passwordDao.permanentlyDeleteTrashed(id) == 1) { "该记录已不在回收站，未删除" }
        }
    }

    suspend fun emptyTrash() {
        write {
            SessionManager.withActiveSession { passwordDao.emptyTrash() }
        }
    }

    /** Auto-purge: erase trashed rows older than [retentionDays]. Called once per unlock. */
    suspend fun purgeExpiredTrash(retentionDays: Int = TRASH_RETENTION_DAYS) {
        val cutoff = System.currentTimeMillis() - retentionDays * 24L * 60 * 60 * 1000
        write {
            SessionManager.withActiveSession { passwordDao.purgeTrashedOlderThan(cutoff) }
        }
    }

    // ---- Password history --------------------------------------------------

    /** Live count of stored previous passwords for a credential (for the detail-screen badge). */
    fun historyCount(passwordId: String): Flow<Int> = passwordDao.historyCount(passwordId)

    internal val historyKeepFlow: Flow<Int?> = preferences?.passwordHistoryKeepFlow
        ?: flowOf(SecurityPreferences.DEFAULT_PASSWORD_HISTORY_KEEP)

    internal suspend fun setHistoryKeep(value: Int, generation: Long) =
        checkNotNull(preferences).setPasswordHistoryKeep(value, generation)

    /** Decrypts the stored previous passwords for a credential, newest first. Corrupted rows skipped. */
    suspend fun history(passwordId: String): List<PasswordHistoryItem> =
        SessionManager.withActiveSession {
            val owner = passwordDao.getById(passwordId)
                ?.takeIf { it.deletedAt == 0L } ?: return@withActiveSession emptyList()
            passwordDao.historyForOnce(passwordId).mapNotNull { row ->
                coroutineContext.ensureActive()
                skipCorrupt { decryptHistory(row, owner.id, owner.vaultId) }
            }
        }

    /** A historical password is applied only to its current non-trashed parent. */
    suspend fun restoreHistory(
        passwordId: String,
        historyId: String,
        generation: Long = SessionManager.requireActiveSession()
    ): Boolean = write {
        SessionManager.requireActiveSession(generation)
        val owner = passwordDao.getById(passwordId)
            ?.takeIf { it.deletedAt == 0L } ?: error("Credential no longer exists")
        val versions = passwordDao.historyForOnce(passwordId)
        val selected = versions.firstOrNull { it.id == historyId } ?: error("History version no longer exists")
        val restored = decryptHistory(selected, owner.id, owner.vaultId).password
        if (restored.length > CredentialLimits.MAX_PASSWORD_CHARS) throw CredentialLimitException()
        val current = decryptRequired(owner.encryptedPassword, "password", owner.id)
        if (restored == current) return@write false
        val now = System.currentTimeMillis()
        val updated = owner.copy(
            encryptedPassword = EncryptedField.encryptSecret(restored, fieldContext(owner.id, "password")),
            strengthScore = PasswordStrengthChecker.evaluate(restored).score,
            updatedAt = now
        )
        updateWithPasswordHistory(owner, updated, restored, current, versions)
        database?.vaultDao()?.touch(owner.vaultId, now)
        true
    }

    internal suspend fun encryptedBackupHistoryRows(): List<PasswordHistoryEntity> =
        SessionManager.withActiveSession { passwordDao.allHistoryOnce() }

    /** Used during streaming backup export under its active session gate. Never drop a bad row. */
    internal fun decryptBackupHistory(rows: List<PasswordHistoryEntity>, item: DecryptedPassword): List<PasswordHistoryItem> =
        rows.map { decryptHistory(it, item.id, item.vaultId) }

    private fun decryptHistory(row: PasswordHistoryEntity, passwordId: String, vaultId: String): PasswordHistoryItem =
        try {
            check(row.passwordId == passwordId)
            val value = EncryptedField.decryptHistorySecret(row.encryptedPassword, vaultId, passwordId, row.id)
            PasswordHistoryItem(row.id, value, row.changedAt)
        } catch (e: VaultLockedException) {
            throw e
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw VaultDataCorruptionException("Password history could not be authenticated", e)
        }

    /**
     * Replace older occurrences of the previous password in the same transaction as the update.
     * A repeated edit with the same password neither adds a history row nor prunes retained rows.
     */
    private suspend fun updateWithPasswordHistory(
        existing: PasswordEntity,
        updated: PasswordEntity,
        newPassword: String,
        oldPassword: String? = null,
        existingVersions: List<PasswordHistoryEntity>? = null,
        preserveHistoryForBackup: Boolean = false
    ) {
        val old = oldPassword ?: skipCorrupt {
            EncryptedField.decryptSecret(existing.encryptedPassword, fieldContext(existing.id, "password"))
        }
        if (old.isNullOrEmpty() || old == newPassword) {
            passwordDao.updateWithHistory(updated, null, SecurityPreferences.DEFAULT_PASSWORD_HISTORY_KEEP)
            return
        }
        val keep = if (preserveHistoryForBackup) MAX_HISTORY_KEEP else
            checkNotNull(historyKeepFlow.first()) { "Password history settings are unavailable" }
        val versions = existingVersions ?: passwordDao.historyForOnce(existing.id)
        val duplicates = versions.mapNotNull { row ->
            coroutineContext.ensureActive()
            val password = skipCorrupt { decryptHistory(row, existing.id, existing.vaultId).password }
            row.id.takeIf { password == old }
        }
        passwordDao.updateWithHistory(
            updated,
            newHistoryRow(existing, old, updated.updatedAt),
            keep,
            duplicates
        )
    }

    private fun newHistoryRow(owner: PasswordEntity, value: String, changedAt: Long): PasswordHistoryEntity {
        val historyId = UUID.randomUUID().toString()
        return PasswordHistoryEntity(
            id = historyId,
            passwordId = owner.id,
            encryptedPassword = EncryptedField.encryptHistorySecret(value, owner.vaultId, owner.id, historyId),
            changedAt = changedAt
        )
    }

    internal suspend fun importHistory(vaultId: String, passwordId: String, versions: List<PasswordHistoryItem>) {
        if (versions.isEmpty()) return
        write {
            val owner = passwordDao.getById(passwordId)
            require(owner != null && owner.vaultId == vaultId && owner.deletedAt == 0L)
            importHistoryRows(owner, versions, passwordDao.historyForOnce(passwordId))
        }
    }

    private suspend fun importHistoryRows(
        owner: PasswordEntity,
        versions: List<PasswordHistoryItem>,
        existing: List<PasswordHistoryEntity>
    ) {
        require(versions.size <= MAX_HISTORY_KEEP)
        val seen = existing.mapNotNullTo(hashSetOf()) { row ->
            coroutineContext.ensureActive()
            skipCorrupt { decryptHistory(row, owner.id, owner.vaultId).password }
        }
        val accepted = versions.sortedByDescending { it.changedAt }
            .filter { it.password.isNotEmpty() && seen.add(it.password) }
        for (version in accepted.asReversed()) {
            coroutineContext.ensureActive()
            passwordDao.insertHistory(newHistoryRow(owner, version.password, version.changedAt))
        }
        // Restores retain up to the backup-format ceiling, independent of the device's preference.
        if (accepted.isNotEmpty() && existing.size + accepted.size > MAX_HISTORY_KEEP) {
            passwordDao.pruneHistory(owner.id, MAX_HISTORY_KEEP)
        }
    }

    /** The system save prompt does not select a vault. Never guess when another vault matches. */
    internal suspend fun saveCapturedAutofill(
        fallbackVaultId: String,
        identifier: String,
        username: String,
        password: String
    ) = writeAutofill(fallbackVaultId, identifier, username, password, rejectCrossVaultMatch = true)

    /** Inserts or updates only inside the specified vault, and refuses an ambiguous match. */
    suspend fun upsertFromAutofill(
        vaultId: String,
        identifier: String,
        username: String,
        password: String,
        allowUpdate: Boolean = true
    ) = writeAutofill(vaultId, identifier, username, password, rejectCrossVaultMatch = false, allowUpdate = allowUpdate)

    private suspend fun writeAutofill(
        vaultId: String,
        identifier: String,
        username: String,
        password: String,
        rejectCrossVaultMatch: Boolean,
        allowUpdate: Boolean = true
    ) {
        write {
            SessionManager.withActiveSession {
                if (password.length > CredentialLimits.MAX_PASSWORD_CHARS) throw CredentialLimitException()
                val now = System.currentTimeMillis()
                val normalizedUsername = username.trim()
                val operationContext = coroutineContext
                if (rejectCrossVaultMatch && passwordDao.getAllOnce().any { entity ->
                        operationContext.ensureActive()
                        entity.vaultId != vaultId && matchesAutofill(entity, identifier, normalizedUsername)
                    }
                ) throw AmbiguousAutofillCredentialException()
                val matches = passwordDao.getPasswordsByVaultIdOnce(vaultId).asSequence().filter { entity ->
                    operationContext.ensureActive()
                    matchesAutofill(entity, identifier, normalizedUsername)
                }.iterator()
                val existing = if (matches.hasNext()) matches.next() else null
                if (matches.hasNext()) throw AmbiguousAutofillCredentialException()
                if (existing != null) {
                    // Decide inside the write transaction, so a newly created matching record
                    // cannot turn an insert-only confirmation into an unexpected overwrite.
                    if (!allowUpdate) throw AutofillUpdateNotConfirmedException()
                    val updated = existing.copy(
                        encryptedPassword = EncryptedField.encryptSecret(
                            password,
                            fieldContext(existing.id, "password")
                        ),
                        strengthScore = PasswordStrengthChecker.evaluate(password).score,
                        updatedAt = now
                    )
                    updateWithPasswordHistory(existing, updated, password)
                    database?.vaultDao()?.touch(vaultId, now)
                } else {
                    saveInternal(
                        id = null,
                        vaultId = vaultId,
                        title = titleFor(identifier),
                        username = normalizedUsername,
                        password = password,
                        url = identifier,
                        tags = emptyList(),
                        note = "",
                        favorite = null
                    )
                }
            }
        }
    }

    private fun matchesAutofill(entity: PasswordEntity, identifier: String, username: String): Boolean =
        skipCorrupt {
            val url = EncryptedField.decrypt(entity.url, fieldContext(entity.id, "url"))
            OriginMatcher.sameTarget(url, identifier) &&
                EncryptedField.decrypt(entity.username, fieldContext(entity.id, "username")) == username
        } ?: false

    private fun titleFor(identifier: String): String = when {
        identifier.startsWith(OriginMatcher.APP_SCHEME) ->
            identifier.removePrefix(OriginMatcher.APP_SCHEME).substringAfterLast('.').ifBlank { "应用" }
        else -> OriginMatcher.hostFromUrl(identifier) ?: identifier.ifBlank { "已保存" }
    }

    suspend fun allDecryptedSkippingCorrupt(includeExtras: Boolean = true): List<DecryptedPassword> =
        SessionManager.withActiveSession {
            passwordDao.getAllOnce().mapNotNull {
                coroutineContext.ensureActive()
                skipCorrupt { decryptInternal(it, includeExtras) }
            }
        }

    internal suspend fun encryptedBackupRows(): List<PasswordEntity> =
        SessionManager.withActiveSession { passwordDao.getAllOnce() }

    /**
     * Visits credentials one at a time so exports do not retain the whole decrypted vault in a
     * second list. The supplied snapshot contains ciphertext; each plaintext item becomes unreachable
     * immediately after [block] returns.
     */
    internal suspend fun forEachDecrypted(rows: List<PasswordEntity>, block: (DecryptedPassword) -> Unit): Int =
        SessionManager.withActiveSession {
            var count = 0
            for (entity in rows) {
                coroutineContext.ensureActive()
                block(decryptInternal(entity))
                count++
            }
            count
        }

    /**
     * Health checks need neither notes, tags nor URLs. Only transient password metrics and
     * aggregate TOTP configuration counts leave this read; no secrets enter UI state.
     */
    internal suspend fun healthSnapshot(expectedGeneration: Long): PasswordHealthSnapshot =
        SessionManager.withActiveSession {
            SessionManager.requireActiveSession(expectedGeneration)
            val runPepper = CryptoManager.randomBytes(32)
            try {
                val rows = passwordDao.getAllOnce()
                var totpConfigured = 0
                var unreadableCustomFields = 0
                val candidates = rows.mapNotNull { entity ->
                    coroutineContext.ensureActive()
                    if (entity.encryptedCustomFields.isNotEmpty()) {
                        val configured = skipCorrupt {
                            val encoded = EncryptedField.decryptSecret(
                                entity.encryptedCustomFields,
                                EncryptedField.customFieldsContext(entity.id, entity.vaultId)
                            )
                            CustomFieldCodec.decode(encoded).any { it.type == CustomFieldType.TOTP }
                        }
                        when (configured) {
                            true -> totpConfigured++
                            false -> Unit
                            null -> unreadableCustomFields++
                        }
                    }
                    skipCorrupt {
                        val title = EncryptedField.decrypt(entity.title, fieldContext(entity.id, "title"))
                        val username = EncryptedField.decrypt(entity.username, fieldContext(entity.id, "username"))
                        val password = decryptRequired(entity.encryptedPassword, "password", entity.id)
                        val characteristics = PasswordStrengthChecker.characteristics(password)
                        PasswordHealthCandidate(
                            id = entity.id,
                            title = title,
                            username = username,
                            strengthScore = PasswordStrengthChecker.evaluate(password).score,
                            passwordFingerprint = password
                                .takeIf { it.isNotBlank() }
                                ?.let { fingerprintForRun(it, runPepper) },
                            passwordLength = characteristics.length,
                            characterClasses = characteristics.characterClasses,
                            isCommonWeakPassword = characteristics.isCommonWeakPassword,
                            updatedAt = entity.updatedAt
                        )
                    }
                }
                PasswordHealthSnapshot(candidates, rows.size - candidates.size, totpConfigured, unreadableCustomFields)
            } finally {
                runPepper.fill(0)
            }
        }

    suspend fun decryptedForVault(vaultId: String): List<DecryptedPassword> =
        SessionManager.withActiveSession {
            passwordDao.getPasswordsByVaultIdOnce(vaultId).map {
                coroutineContext.ensureActive()
                decryptInternal(it)
            }
        }

    suspend fun decryptedForVaultSkippingCorrupt(vaultId: String): List<DecryptedPassword> =
        SessionManager.withActiveSession {
            passwordDao.getPasswordsByVaultIdOnce(vaultId).mapNotNull {
                coroutineContext.ensureActive()
                skipCorrupt { decryptInternal(it) }
            }
        }

    /** A picker only needs account metadata. Decrypt the password after explicit selection. */
    internal suspend fun autofillAccounts(urlMatches: (String) -> Boolean): List<AutofillAccount> =
        SessionManager.withActiveSession {
            passwordDao.getAllOnce().mapNotNull { entity ->
                coroutineContext.ensureActive()
                skipCorrupt { autofillAccount(entity, urlMatches) }
            }
        }

    private fun autofillAccount(entity: PasswordEntity, urlMatches: (String) -> Boolean): AutofillAccount? {
        val url = EncryptedField.decrypt(entity.url, fieldContext(entity.id, "url"))
        if (!urlMatches(url)) return null
        return AutofillAccount(
            id = entity.id,
            vaultId = entity.vaultId,
            title = EncryptedField.decrypt(entity.title, fieldContext(entity.id, "title")),
            username = EncryptedField.decrypt(entity.username, fieldContext(entity.id, "username")),
            url = url
        )
    }

    internal suspend fun getAutofillPassword(account: AutofillAccount, generation: Long): String? =
        SessionManager.withActiveSession {
            SessionManager.requireActiveSession(generation)
            val entity = passwordDao.getById(account.id) ?: return@withActiveSession null
            if (entity.deletedAt != 0L || autofillAccount(entity) { it == account.url } != account) {
                return@withActiveSession null
            }
            decryptRequired(entity.encryptedPassword, "password", entity.id)
        }

    /** Bulk insert used by import. Each [DecryptedPassword] is encrypted before storage. */
    suspend fun importDecrypted(
        vaultId: String,
        items: List<DecryptedPassword>,
        historyByIndex: List<List<PasswordHistoryItem>> = emptyList()
    ): Int {
        require(historyByIndex.isEmpty() || historyByIndex.size == items.size)
        return write {
            SessionManager.withActiveSession {
                val now = System.currentTimeMillis()
                val entities = items.map { item ->
                    coroutineContext.ensureActive()
                    val entityId = UUID.randomUUID().toString()
                    PasswordEntity(
                        id = entityId,
                        vaultId = vaultId,
                        title = EncryptedField.encrypt(item.title, fieldContext(entityId, "title")),
                        username = EncryptedField.encrypt(item.username, fieldContext(entityId, "username")),
                        encryptedPassword = EncryptedField.encryptSecret(
                            item.password,
                            fieldContext(entityId, "password")
                        ),
                        url = EncryptedField.encrypt(item.url, fieldContext(entityId, "url")),
                        tags = EncryptedField.encrypt(
                            TagCodec.encode(item.tags),
                            fieldContext(entityId, "tags")
                        ),
                        encryptedNote = if (item.note.isBlank()) "" else
                            EncryptedField.encryptSecret(item.note, fieldContext(entityId, "note")),
                        strengthScore = PasswordStrengthChecker.evaluate(item.password).score,
                        createdAt = now,
                        updatedAt = now,
                        favorite = item.favorite,
                        encryptedCustomFields = encryptCustomFields(item.customFields, entityId, vaultId),
                        folderId = item.folderId
                    )
                }
                entities.mapNotNull { it.folderId }.toSet().forEach { requireFolder(vaultId, it) }
                passwordDao.insertAll(entities)
                if (historyByIndex.isNotEmpty()) {
                    entities.forEachIndexed { index, owner ->
                        importHistoryRows(owner, historyByIndex[index], emptyList())
                    }
                }
                entities.size
            }
        }
    }

    suspend fun migrateLegacyEncryption() {
        write {
            SessionManager.withActiveSession {
                passwordDao.getAllIncludingTrashedOnce().forEach { row ->
                    try {
                        val migrated = row.copy(
                            title = EncryptedField.migrate(row.title, fieldContext(row.id, "title")),
                            username = EncryptedField.migrate(row.username, fieldContext(row.id, "username")),
                            encryptedPassword = EncryptedField.migrateSecret(
                                row.encryptedPassword,
                                fieldContext(row.id, "password")
                            ),
                            url = EncryptedField.migrate(row.url, fieldContext(row.id, "url")),
                            tags = EncryptedField.migrate(row.tags, fieldContext(row.id, "tags")),
                            encryptedNote = if (row.encryptedNote.isBlank()) "" else
                                EncryptedField.migrateSecret(row.encryptedNote, fieldContext(row.id, "note"))
                        )
                        if (migrated != row) {
                            passwordDao.migrateEncryptionIfUnchanged(
                                id = row.id,
                                oldTitle = row.title,
                                oldUsername = row.username,
                                oldPassword = row.encryptedPassword,
                                oldUrl = row.url,
                                oldTags = row.tags,
                                oldNote = row.encryptedNote,
                                newTitle = migrated.title,
                                newUsername = migrated.username,
                                newPassword = migrated.encryptedPassword,
                                newUrl = migrated.url,
                                newTags = migrated.tags,
                                newNote = migrated.encryptedNote
                            )
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: VaultLockedException) {
                        throw e
                    } catch (_: Exception) {
                        // Keep a damaged row isolated. The integrity sweep reports it after migration.
                    }
                }
                passwordDao.allHistoryOnce().forEach { row ->
                    coroutineContext.ensureActive()
                    try {
                        val migrated = row.copy(
                            encryptedPassword = EncryptedField.migrateLegacyHistorySecret(
                                row.encryptedPassword,
                                row.passwordId,
                                row.id
                            )
                        )
                        if (migrated != row) {
                            passwordDao.migrateHistoryEncryptionIfUnchanged(
                                id = row.id,
                                oldEncryptedPassword = row.encryptedPassword,
                                newEncryptedPassword = migrated.encryptedPassword
                            )
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: VaultLockedException) {
                        throw e
                    } catch (_: Exception) {
                        // The integrity sweep reports and the UI skips a damaged history entry.
                    }
                }
            }
        }
    }

    /** Resilient variant used by list flows: returns null instead of throwing on a corrupted row. */
    private fun decryptMetadataOrNull(entity: PasswordEntity): PasswordEntity? =
        skipCorrupt { decryptMetadata(entity) }

    /**
     * Isolate corrupt rows without swallowing coroutine cancellation. `runCatching` catches
     * CancellationException too, which can make a dismissed import/list scan keep doing crypto
     * work in the background on a large vault.
     */
    private inline fun <T> skipCorrupt(block: () -> T): T? = try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: VaultLockedException) {
        // A lock (or session replacement) mid-read is not row corruption. Abort the whole read so
        // callers never publish a partial result or drop rows that were merely unreadable because
        // the key had just been destroyed.
        throw e
    } catch (_: Exception) {
        null
    }

    private fun decryptMetadata(entity: PasswordEntity): PasswordEntity = try {
        entity.copy(
            title = EncryptedField.decrypt(entity.title, fieldContext(entity.id, "title")),
            username = EncryptedField.decrypt(entity.username, fieldContext(entity.id, "username")),
            url = EncryptedField.decrypt(entity.url, fieldContext(entity.id, "url")),
            tags = EncryptedField.decrypt(entity.tags, fieldContext(entity.id, "tags"))
        )
    } catch (e: VaultLockedException) {
        throw e
    } catch (e: Exception) {
        throw VaultDataCorruptionException("Credential metadata is corrupted: ${entity.id}", e)
    }

    private fun decryptRequired(
        value: String,
        field: String,
        id: String
    ): String = try {
        EncryptedField.decryptSecret(value, fieldContext(id, field))
    } catch (e: VaultLockedException) {
        throw e
    } catch (e: Exception) {
        throw VaultDataCorruptionException("Credential $field is corrupted: $id", e)
    }

    private fun fieldContext(id: String, field: String): String = EncryptedField.credentialContext(id, field)

    private fun encryptCustomFields(fields: List<CustomField>, id: String, vaultId: String): String {
        val encoded = CustomFieldCodec.encode(fields)
        return if (encoded.isEmpty()) "" else EncryptedField.encryptSecret(encoded, EncryptedField.customFieldsContext(id, vaultId))
    }

    private fun decodeCustomFields(ciphertext: String, id: String, vaultId: String): List<CustomField> =
        if (ciphertext.isEmpty()) emptyList() else CustomFieldCodec.decode(
            EncryptedField.decryptSecret(ciphertext, EncryptedField.customFieldsContext(id, vaultId))
        )

    /**
     * Per-run salted fingerprint supports reuse grouping without retaining plaintext passwords or
     * a stable offline-verification hash in ViewModel state.
     */
    private fun fingerprintForRun(password: String, runPepper: ByteArray): String {
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        val material = ByteArray(runPepper.size + passwordBytes.size)
        return try {
            runPepper.copyInto(material)
            passwordBytes.copyInto(material, destinationOffset = runPepper.size)
            CryptoManager.sha256Hex(material)
        } finally {
            passwordBytes.fill(0)
            material.fill(0)
        }
    }
}

package com.offlinevault.data.repository

import com.offlinevault.autofill.OriginMatcher
import com.offlinevault.data.dao.PasswordDao
import com.offlinevault.data.db.AppDatabase
import androidx.room.withTransaction
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.model.PasswordHistoryEntity
import com.offlinevault.data.model.TagCodec
import com.offlinevault.data.model.CustomField
import com.offlinevault.data.model.CustomFieldCodec
import com.offlinevault.security.CryptoManager
import com.offlinevault.security.EncryptedField
import com.offlinevault.security.PasswordStrengthChecker
import com.offlinevault.security.PasswordSecurityCandidate
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultDataCorruptionException
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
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
    val customFields: List<CustomField> = emptyList()
)

/** A decrypted previous password, shown in the credential's history view. */
data class PasswordHistoryItem(
    val id: String,
    val password: String,
    val changedAt: Long
)

internal data class AutofillAccount(
    val id: String,
    val title: String,
    val username: String,
    val url: String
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

internal class AmbiguousAutofillCredentialException : IllegalStateException("Ambiguous Autofill save destination")

class PasswordRepository(private val passwordDao: PasswordDao, private val database: AppDatabase? = null) {

    companion object {
        /** Trashed credentials are kept this many days before automatic permanent deletion. */
        const val TRASH_RETENTION_DAYS = 30

        /** How many previous passwords are retained per credential. */
        const val HISTORY_KEEP = 10
    }

    fun passwordsByVault(vaultId: String): Flow<List<PasswordEntity>> =
        // List views skip any individually corrupted row so one bad entry can't blank the whole
        // screen; the detail view still surfaces a per-item corruption error.
        passwordDao.getPasswordsByVaultId(vaultId)
            .combine(SessionManager.unlocked) { rows, unlocked ->
                if (!unlocked) return@combine emptyList()
                try {
                    SessionManager.withActiveSession { rows.mapNotNull(::decryptMetadataOrNull) }
                } catch (_: VaultLockedException) {
                    emptyList()
                }
            }

    fun observe(id: String): Flow<PasswordEntity?> =
        passwordDao.observeById(id)
            .combine(SessionManager.unlocked) { row, unlocked ->
                if (!unlocked) return@combine null
                try {
                    // Keep the entity encrypted: detail decryption must happen exactly once.
                    SessionManager.withActiveSession { row }
                } catch (_: VaultLockedException) {
                    null
                }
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
            customFields = if (!includeExtras || entity.encryptedCustomFields.isEmpty()) emptyList() else
                CustomFieldCodec.decode(EncryptedField.decryptSecret(entity.encryptedCustomFields,
                    EncryptedField.customFieldsContext(entity.id, entity.vaultId)))
        )
    }

    suspend fun getDecrypted(id: String): DecryptedPassword? =
        SessionManager.withActiveSession {
            passwordDao.getById(id)?.let(::decryptInternal)
        }

    /** Encrypts and stores a new or edited credential. */
    suspend fun save(
        id: String?,
        vaultId: String,
        title: String,
        username: String,
        password: String,
        url: String,
        tags: List<String>,
        note: String,
        favorite: Boolean? = null,
        customFields: List<CustomField>? = null
    ): String = write {
        saveInternal(id, vaultId, title, username, password, url, tags, note, favorite, customFields)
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
        customFields: List<CustomField>? = null
    ): String {
        return SessionManager.withActiveSession {
            val now = System.currentTimeMillis()
            val existing = id?.let { passwordDao.getById(it) }
            require(id == null || existing != null) { "Credential no longer exists" }
            require(existing == null || existing.deletedAt == 0L) { "Credential is in trash" }
            require(existing == null || existing.vaultId == vaultId) {
                "Credential belongs to a different vault"
            }
            val entityId = existing?.id ?: UUID.randomUUID().toString()

            val entity = PasswordEntity(
                id = entityId,
                vaultId = vaultId,
                title = EncryptedField.encrypt(title.trim(), fieldContext(entityId, "title")),
                username = EncryptedField.encrypt(username.trim(), fieldContext(entityId, "username")),
                encryptedPassword = EncryptedField.encryptSecret(password, fieldContext(entityId, "password")),
                url = EncryptedField.encrypt(url.trim(), fieldContext(entityId, "url")),
                tags = EncryptedField.encrypt(
                    TagCodec.encode(tags),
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
                    ?: existing?.encryptedCustomFields.orEmpty()
            )
            if (existing != null) {
                passwordDao.updateWithHistory(
                    entity,
                    historyEntryIfChanged(existing, password),
                    HISTORY_KEEP
                )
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
            val encodedTags = tags?.let(TagCodec::encode)
            passwordDao.updateBatch(rows.map { row ->
                row.copy(
                    favorite = favorite ?: row.favorite,
                    tags = encodedTags?.let { EncryptedField.encrypt(it, fieldContext(row.id, "tags")) } ?: row.tags
                )
            })
            rows.size
        }

    private suspend fun <T> write(block: suspend () -> T): T = DatabaseWriteGate.withTransaction(
        transaction = { action -> if (database != null) database.withTransaction { action() } else action() },
        block = block
    )

    private suspend fun <T> batchWrite(block: suspend () -> T): T = write(block)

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
            .combine(SessionManager.unlocked) { rows, unlocked ->
                if (!unlocked) return@combine emptyList()
                try {
                    SessionManager.withActiveSession { rows.mapNotNull(::decryptMetadataOrNull) }
                } catch (_: VaultLockedException) {
                    emptyList()
                }
            }

    suspend fun restore(id: String) {
        write {
            SessionManager.withActiveSession { passwordDao.restore(id) }
        }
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

    /** Decrypts the stored previous passwords for a credential, newest first. Corrupted rows skipped. */
    suspend fun history(passwordId: String): List<PasswordHistoryItem> =
        SessionManager.withActiveSession {
            passwordDao.historyForOnce(passwordId).mapNotNull { row ->
                val pw = skipCorrupt {
                    EncryptedField.decryptHistorySecret(
                        row.encryptedPassword,
                        row.passwordId,
                        row.id
                    )
                } ?: return@mapNotNull null
                PasswordHistoryItem(row.id, pw, row.changedAt)
            }
        }

    /**
     * Records the soon-to-be-overwritten password into history, but only when it actually changed.
     * History is a separate authenticated record, so it receives a fresh IV and row-specific AAD
     * rather than reusing the live credential envelope.
     */
    private fun historyEntryIfChanged(
        existing: PasswordEntity,
        newPassword: String
    ): PasswordHistoryEntity? {
        val old = skipCorrupt {
            EncryptedField.decryptSecret(
                existing.encryptedPassword,
                fieldContext(existing.id, "password")
            )
        }
        if (old.isNullOrEmpty() || old == newPassword) return null
        val historyId = UUID.randomUUID().toString()
        return PasswordHistoryEntity(
            id = historyId,
            passwordId = existing.id,
            encryptedPassword = EncryptedField.encryptHistorySecret(old, existing.id, historyId)
        )
    }

    /** The system save prompt does not select a vault. Never guess when another vault matches. */
    internal suspend fun saveCapturedAutofill(
        fallbackVaultId: String,
        identifier: String,
        username: String,
        password: String
    ) = writeAutofill(fallbackVaultId, identifier, username, password, rejectCrossVaultMatch = true)

    /** Inserts or updates only inside the specified vault, and refuses an ambiguous match. */
    suspend fun upsertFromAutofill(vaultId: String, identifier: String, username: String, password: String) =
        writeAutofill(vaultId, identifier, username, password, rejectCrossVaultMatch = false)

    private suspend fun writeAutofill(
        vaultId: String,
        identifier: String,
        username: String,
        password: String,
        rejectCrossVaultMatch: Boolean
    ) {
        write {
            SessionManager.withActiveSession {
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
                    val updated = existing.copy(
                        encryptedPassword = EncryptedField.encryptSecret(
                            password,
                            fieldContext(existing.id, "password")
                        ),
                        strengthScore = PasswordStrengthChecker.evaluate(password).score,
                        updatedAt = now
                    )
                    passwordDao.updateWithHistory(
                        updated,
                        historyEntryIfChanged(existing, password),
                        HISTORY_KEEP
                    )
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
     * Health checks never need notes, tags or URLs. Passwords are reduced immediately to a strength
     * score and a per-run randomised fingerprint, so plaintext passwords never enter ViewModel state.
     */
    suspend fun healthCandidatesSkippingCorrupt(): List<PasswordHealthCandidate> =
        SessionManager.withActiveSession {
            val runPepper = CryptoManager.randomBytes(32)
            try {
                passwordDao.getAllOnce().mapNotNull { entity ->
                    coroutineContext.ensureActive()
                    skipCorrupt {
                        val metadata = decryptMetadata(entity)
                        val password = decryptRequired(entity.encryptedPassword, "password", entity.id)
                        val characteristics = PasswordStrengthChecker.characteristics(password)
                        PasswordHealthCandidate(
                            id = entity.id,
                            title = metadata.title,
                            username = metadata.username,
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
    suspend fun importDecrypted(vaultId: String, items: List<DecryptedPassword>): Int {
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
                        encryptedCustomFields = encryptCustomFields(item.customFields, entityId, vaultId)
                    )
                }
                passwordDao.insertAll(entities)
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
                    try {
                        val migrated = row.copy(
                            encryptedPassword = EncryptedField.migrateHistorySecret(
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

    private fun fieldContext(id: String, field: String): String = "credential:$id:$field"

    private fun encryptCustomFields(fields: List<CustomField>, id: String, vaultId: String): String {
        val encoded = CustomFieldCodec.encode(fields)
        return if (encoded.isEmpty()) "" else EncryptedField.encryptSecret(encoded, EncryptedField.customFieldsContext(id, vaultId))
    }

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

package com.offlinevault.data.db

import androidx.room.withTransaction
import com.offlinevault.data.repository.FolderRepository
import com.offlinevault.security.EncryptedField
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Result of a non-destructive vault integrity sweep performed after unlock. */
data class VaultIntegrityReport(
    val databaseHealthy: Boolean,
    val invalidVaultMetadata: Int,
    val invalidCredentials: Int,
    val invalidHistoryEntries: Int,
    /** Legacy v1 or plaintext metadata that the unlock-time migration did not finish rewriting. */
    val legacyMetadataEntries: Int = 0,
    val invalidFolders: Int = 0
) {
    val hasEncryptedDataIssues: Boolean
        get() = invalidVaultMetadata + invalidCredentials + invalidHistoryEntries + legacyMetadataEntries + invalidFolders > 0
}

/**
 * Checks both SQLite's physical structure and every AES-GCM protected record. AES-GCM already
 * authenticates each encrypted field, so a modified ciphertext fails here without turning one bad
 * row into a whole-vault lockout. This does not claim rollback protection against a rooted device.
 */
class VaultIntegrityChecker(private val database: AppDatabase) {

    suspend fun inspect(): VaultIntegrityReport {
        val databaseHealthy = try {
            database.openHelper.readableDatabase.query("PRAGMA quick_check(1)").use { cursor ->
                cursor.moveToFirst() && cursor.getString(0).equals("ok", ignoreCase = true)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
        if (!databaseHealthy) return VaultIntegrityReport(false, 0, 0, 0)

        return SessionManager.withActiveSession {
            val context = currentCoroutineContext()
            val generation = SessionManager.requireActiveSession()
            fun checkActive() {
                context.ensureActive()
                SessionManager.requireActiveSession(generation)
            }

            // With moves and restores, owners and histories can both change at once. Compare
            // rows from one ciphertext snapshot so a completed move cannot look like tampering.
            val (vaults, folders, credentials, history) = database.withTransaction {
                Snapshot(
                    database.vaultDao().getAllVaultsOnce(),
                    database.folderDao().allOnce(),
                    database.passwordDao().getAllIncludingTrashedOnce(),
                    database.passwordDao().allHistoryOnce()
                )
            }
            val folderOwners = folders.associate { it.id to it.vaultId }
            val invalidFolders = folders.count { folder ->
                checkActive()
                isInvalid { FolderRepository.decrypt(folder) }
            }
            val legacyMetadata = vaults.count { EncryptedField.requiresMetadataMigration(it.name) } +
                credentials.count(::hasLegacyMetadata)
            val invalidVaults = vaults.count { vault ->
                checkActive()
                isInvalid {
                    EncryptedField.decrypt(vault.name, "vault:${vault.id}:name")
                }
            }
            val invalidCredentials = credentials.count { row ->
                checkActive()
                isInvalid {
                    require(row.folderId == null || folderOwners[row.folderId] == row.vaultId)
                    EncryptedField.decrypt(row.title, credentialContext(row.id, "title"))
                    EncryptedField.decrypt(row.username, credentialContext(row.id, "username"))
                    EncryptedField.decrypt(row.url, credentialContext(row.id, "url"))
                    EncryptedField.decrypt(row.tags, credentialContext(row.id, "tags"))
                    EncryptedField.decryptSecret(
                        row.encryptedPassword,
                        credentialContext(row.id, "password")
                    )
                    if (row.encryptedNote.isNotBlank()) {
                        EncryptedField.decryptSecret(row.encryptedNote, credentialContext(row.id, "note"))
                    }
                    if (row.encryptedCustomFields.isNotEmpty()) {
                        com.offlinevault.data.model.CustomFieldCodec.decode(EncryptedField.decryptSecret(
                            row.encryptedCustomFields, EncryptedField.customFieldsContext(row.id, row.vaultId)
                        ))
                    }
                }
            }
            val credentialVaultIds = credentials.associate { it.id to it.vaultId }
            val invalidHistory = history.count { row ->
                checkActive()
                val vaultId = credentialVaultIds[row.passwordId] ?: return@count true
                isInvalid {
                    EncryptedField.decryptHistorySecret(
                        row.encryptedPassword,
                        vaultId,
                        row.passwordId,
                        row.id
                    )
                }
            }
            VaultIntegrityReport(
                databaseHealthy = true,
                invalidVaultMetadata = invalidVaults,
                invalidCredentials = invalidCredentials,
                invalidHistoryEntries = invalidHistory,
                legacyMetadataEntries = legacyMetadata,
                invalidFolders = invalidFolders
            )
        }
    }

    private data class Snapshot(
        val vaults: List<com.offlinevault.data.model.VaultEntity>,
        val folders: List<com.offlinevault.data.model.FolderEntity>,
        val credentials: List<com.offlinevault.data.model.PasswordEntity>,
        val history: List<com.offlinevault.data.model.PasswordHistoryEntity>
    )

    private inline fun isInvalid(check: () -> Unit): Boolean = try {
        check()
        false
    } catch (e: CancellationException) {
        throw e
    } catch (e: VaultLockedException) {
        throw e
    } catch (_: Exception) {
        true
    }

    private fun credentialContext(id: String, field: String): String = EncryptedField.credentialContext(id, field)

    private fun hasLegacyMetadata(row: com.offlinevault.data.model.PasswordEntity): Boolean =
        EncryptedField.requiresMetadataMigration(row.title) ||
            EncryptedField.requiresMetadataMigration(row.username) ||
            EncryptedField.requiresMetadataMigration(row.url) ||
            EncryptedField.requiresMetadataMigration(row.tags)
}

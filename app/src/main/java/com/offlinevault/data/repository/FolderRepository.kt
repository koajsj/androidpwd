package com.offlinevault.data.repository

import androidx.room.withTransaction
import com.offlinevault.data.dao.FolderDao
import com.offlinevault.data.dao.VaultDao
import com.offlinevault.data.db.AppDatabase
import com.offlinevault.data.model.FolderEntity
import com.offlinevault.security.EncryptedField
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultDataCorruptionException
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOn
import java.util.Locale
import java.util.UUID
import kotlin.coroutines.coroutineContext

internal data class VaultFolder(val id: String, val vaultId: String, val name: String) {
    override fun toString() = "VaultFolder"
}

internal const val MAX_FOLDER_NAME_LENGTH = 64
internal fun folderNameKey(name: String): String = name.trim().lowercase(Locale.ROOT)

internal class DuplicateFolderNameException : IllegalArgumentException("Folder name is already in use")

internal class FolderRepository(
    private val dao: FolderDao,
    private val vaults: VaultDao,
    private val database: AppDatabase? = null
) {
    fun observe(vaultId: String): Flow<List<VaultFolder>> =
        dao.observeByVault(vaultId).combine(SessionManager.activeGeneration) { rows, generation ->
            if (generation == null) return@combine emptyList()
            try {
                SessionManager.withActiveSession {
                    SessionManager.requireActiveSession(generation)
                    readableRows(rows)
                }
            } catch (_: VaultLockedException) {
                emptyList()
            }
        }.flowOn(Dispatchers.Default)

    suspend fun create(vaultId: String, name: String, generation: Long): String = write {
        SessionManager.requireActiveSession(generation)
        require(vaults.getById(vaultId) != null)
        val canonical = validateName(name)
        checkUniqueName(vaultId, canonical)
        UUID.randomUUID().toString().also { id -> dao.insert(encrypt(VaultFolder(id, vaultId, canonical))) }
    }

    suspend fun rename(vaultId: String, id: String, name: String, generation: Long) = write {
        SessionManager.requireActiveSession(generation)
        val canonical = validateName(name)
        checkUniqueName(vaultId, canonical, except = id)
        require(dao.rename(vaultId, id, encrypt(VaultFolder(id, vaultId, canonical)).encryptedName) == 1)
    }

    /** SQLite nulls the folder reference (including trash); it does not delete credentials. */
    suspend fun delete(vaultId: String, id: String, generation: Long) = write {
        SessionManager.requireActiveSession(generation)
        require(dao.delete(vaultId, id) == 1)
    }

    /** Do not silently omit damaged names in a backup. */
    suspend fun allForBackup(): List<VaultFolder> = SessionManager.withActiveSession {
        dao.allOnce().map { row ->
            coroutineContext.ensureActive()
            decrypt(row)
        }
    }

    suspend fun forRestore(vaultIds: Set<String>): List<VaultFolder> = SessionManager.withActiveSession {
        vaultIds.flatMap { vaultId ->
            dao.byVault(vaultId).map { row ->
                coroutineContext.ensureActive()
                decrypt(row)
            }
        }
    }

    /** Part of the outer authenticated restore transaction. IDs are fresh and never overwrite. */
    suspend fun insertRestored(rows: List<VaultFolder>) = write {
        for (row in rows) {
            coroutineContext.ensureActive()
            dao.insert(encrypt(row))
        }
    }

    private suspend fun checkUniqueName(vaultId: String, name: String, except: String? = null) {
        val key = folderNameKey(name)
        if (readableRows(dao.byVault(vaultId)).any { it.id != except && folderNameKey(it.name) == key }) {
            throw DuplicateFolderNameException()
        }
    }

    private suspend fun readableRows(rows: List<FolderEntity>): List<VaultFolder> =
        rows.mapNotNull { row ->
            coroutineContext.ensureActive()
            try {
                decrypt(row)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VaultLockedException) {
                throw e
            } catch (_: VaultDataCorruptionException) {
                null // Only display readable folders; the integrity report and backup do not skip.
            }
        }.sortedWith(compareBy({ folderNameKey(it.name) }, { it.id }))

    private fun encrypt(folder: VaultFolder): FolderEntity = FolderEntity(
        id = folder.id,
        vaultId = folder.vaultId,
        encryptedName = EncryptedField.encrypt(folder.name, EncryptedField.folderNameContext(folder.vaultId, folder.id))
    )

    private fun validateName(name: String): String =
        name.trim().also { require(it.length in 1..MAX_FOLDER_NAME_LENGTH) }

    private suspend fun <T> write(block: suspend () -> T): T = DatabaseWriteGate.withTransaction(
        transaction = { action -> if (database != null) database.withTransaction { action() } else action() },
        block = block
    )

    companion object {
        internal fun decrypt(row: FolderEntity): VaultFolder = try {
            require(EncryptedField.isContextBound(row.encryptedName))
            val name = EncryptedField.decrypt(row.encryptedName, EncryptedField.folderNameContext(row.vaultId, row.id))
            require(name.length in 1..MAX_FOLDER_NAME_LENGTH && name == name.trim())
            VaultFolder(row.id, row.vaultId, name)
        } catch (e: VaultLockedException) {
            throw e
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw VaultDataCorruptionException("Folder name could not be authenticated", e)
        }
    }
}

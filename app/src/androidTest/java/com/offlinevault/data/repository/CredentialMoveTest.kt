package com.offlinevault.data.repository

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.offlinevault.data.backup.BackupManager
import com.offlinevault.data.dao.PasswordDao
import com.offlinevault.data.db.AppDatabase
import com.offlinevault.data.model.CustomField
import com.offlinevault.data.model.CustomFieldType
import com.offlinevault.data.model.PasswordHistoryEntity
import com.offlinevault.security.CryptoManager
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CredentialMoveTest {
    @Test fun moveRetainsHistoryAndFolderDeletionOnlyUnfilesCredentials() = runBlocking {
        withDatabase { db, repository, folders, source, target, id, generation ->
            val folder = folders.create(target, "Synthetic folder", generation)
            assertEquals(1, repository.moveCredentials(setOf(PasswordSearchRef(id, source)), target, folder, generation))
            assertNull(db.passwordDao().getById(id))
            assertEquals(0, db.passwordDao().historyForOnce(id).size)
            val moved = db.passwordDao().getPasswordsByVaultIdOnce(target).single()
            assertNotEquals(id, moved.id)
            assertEquals(folder, moved.folderId)
            assertEquals("latest synthetic", repository.getDecrypted(moved.id)?.password)
            assertEquals("previous synthetic", repository.history(moved.id).single().password)
            assertThrows(IllegalArgumentException::class.java) {
                runBlocking { repository.moveCredentials(setOf(PasswordSearchRef(id, source)), target, folder, generation) }
            }
            repository.save(moved.id, target, "Updated synthetic", "user", "latest synthetic",
                "https://synthetic.test", listOf("tag"), "note")
            assertEquals(folder, db.passwordDao().getById(moved.id)?.folderId)
            repository.deleteById(moved.id)
            folders.delete(target, folder, generation)
            repository.restore(moved.id)
            assertNull(db.passwordDao().getById(moved.id)?.folderId)
            assertEquals("previous synthetic", repository.history(moved.id).single().password)
        }
    }

    @Test fun duplicateTargetAndForeignFolderRejectWithoutChanges() = runBlocking {
        withDatabase { db, repository, folders, source, target, id, generation ->
            val sourceFolder = folders.create(source, "Source folder", generation)
            val ref = setOf(PasswordSearchRef(id, source))
            assertThrows(IllegalArgumentException::class.java) {
                runBlocking { repository.moveCredentials(ref, target, sourceFolder, generation) }
            }
            repository.save(null, target, "Different title", "user", "other synthetic",
                "https://synthetic.test/login", emptyList(), "")
            val before = db.passwordDao().getAllOnce().toSet()
            assertThrows(CredentialMoveConflictException::class.java) {
                runBlocking { repository.moveCredentials(ref, target, null, generation) }
            }
            assertEquals(before, db.passwordDao().getAllOnce().toSet())
        }
    }

    @Test fun storageFailureAfterTargetHistoryWriteRollsBackTheFullBatch() = runBlocking {
        withDatabase { db, repository, _, source, target, id, generation ->
            val dao = db.passwordDao()
            val other = repository.save(null, source, "Another synthetic entry", "other user", "synthetic",
                "https://other.test", emptyList(), "")
            val before = dao.getAllOnce().toSet()
            val history = dao.allHistoryOnce()
            val failAfterWrite = object : PasswordDao by dao {
                override suspend fun insertHistory(entry: PasswordHistoryEntity) {
                    dao.insertHistory(entry)
                    error("Synthetic I/O failure")
                }
            }
            val failed = assertThrows(IllegalStateException::class.java) {
                runBlocking {
                    PasswordRepository(failAfterWrite, db)
                        .moveCredentials(linkedSetOf(PasswordSearchRef(other, source), PasswordSearchRef(id, source)),
                            target, null, generation)
                }
            }
            assertEquals("Synthetic I/O failure", failed.message)
            assertEquals(before, dao.getAllOnce().toSet())
            assertEquals(0, dao.getPasswordsByVaultIdOnce(target).size)
            assertEquals(history, dao.allHistoryOnce())
        }
    }

    @Test fun lockingAfterSourceDeletionStillRollsBackTargetAndSource() = runBlocking {
        withDatabase { db, _, _, source, target, id, generation ->
            val dao = db.passwordDao()
            val original = dao.getById(id)
            val originalHistory = dao.historyForOnce(id)
            val lockingDao = object : PasswordDao by dao {
                override suspend fun deleteMovedSource(id: String, vaultId: String): Int {
                    val deleted = dao.deleteMovedSource(id, vaultId)
                    SessionManager.lock()
                    return deleted
                }
            }
            assertThrows(VaultLockedException::class.java) {
                runBlocking {
                    PasswordRepository(lockingDao, db)
                        .moveCredentials(setOf(PasswordSearchRef(id, source)), target, null, generation)
                }
            }
            assertEquals(original, dao.getById(id))
            assertEquals(originalHistory, dao.allHistoryOnce())
            assertEquals(0, dao.getPasswordsByVaultIdOnce(target).size)
        }
    }

    @Test fun movingWithinVaultKeepsCiphertextAndCredentialIdentity() = runBlocking {
        withDatabase { db, repository, folders, source, _, id, generation ->
            val folder = folders.create(source, "Original name", generation)
            folders.rename(source, folder, "New name", generation)
            assertEquals("New name", folders.allForBackup().single().name)
            val before = requireNotNull(db.passwordDao().getById(id))
            val history = db.passwordDao().historyForOnce(id)
            val ref = setOf(PasswordSearchRef(id, source))
            assertEquals(1, repository.moveCredentials(ref, source, folder, generation))
            assertEquals(before.copy(folderId = folder), db.passwordDao().getById(id))
            assertEquals(history, db.passwordDao().historyForOnce(id))
            assertEquals(0, repository.moveCredentials(ref, source, folder, generation))
        }
    }

    @Test fun encryptedBackupOfMovedItemRestoresInCleanDatabaseWithDifferentDek() = runBlocking {
        withDatabase { db, repository, folders, source, target, id, generation ->
            val fields = listOf(CustomField(label = "Synthetic TOTP",
                value = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", type = CustomFieldType.TOTP))
            repository.save(id, source, "Synthetic", "user", "latest synthetic", "https://synthetic.test",
                listOf("tag"), "note", customFields = fields)
            val folder = folders.create(target, "Target folder", generation)
            val empty = folders.create(source, "Empty source folder", generation)
            repository.moveCredentials(setOf(PasswordSearchRef(id, source)), target, folder, generation)
            val secret = "Synthetic-only-backup-password"
            val backup = BackupManager(VaultRepository(db.vaultDao(), db), repository, db)
                .buildEncryptedJsonBackup(secret)
            SessionManager.lock()
            SessionManager.unlock(CryptoManager.newDataEncryptionKey())
            val context = InstrumentationRegistry.getInstrumentation().targetContext
            val clean = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
            try {
                val passwords = PasswordRepository(clean.passwordDao(), clean)
                val result = BackupManager(VaultRepository(clean.vaultDao(), clean), passwords, clean)
                    .importJsonBackup(backup, secret)
                assertEquals(1, result.imported)
                assertEquals(2, result.createdFolders)
                assertEquals(0, clean.passwordDao().getPasswordsByVaultIdOnce(source).size)
                val row = clean.passwordDao().getPasswordsByVaultIdOnce(target).single()
                val restored = requireNotNull(passwords.getDecrypted(row.id))
                assertEquals("latest synthetic", restored.password)
                assertEquals("note", restored.note)
                assertEquals(listOf("tag"), restored.tags)
                assertEquals(fields, restored.customFields)
                assertEquals(true, restored.favorite)
                assertEquals("previous synthetic", passwords.history(row.id).single().password)
                val restoredFolders = FolderRepository(clean.folderDao(), clean.vaultDao(), clean).allForBackup()
                assertEquals("Target folder", restoredFolders.single { it.id == row.folderId }.name)
                assertNotEquals(empty, restoredFolders.single { it.vaultId == source }.id)
            } finally {
                clean.close()
            }
        }
    }

    private suspend fun withDatabase(
        test: suspend (AppDatabase, PasswordRepository, FolderRepository, String, String, String, Long) -> Unit
    ) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        try {
            SessionManager.unlock(CryptoManager.newDataEncryptionKey())
            val vaults = VaultRepository(db.vaultDao(), db)
            val passwords = PasswordRepository(db.passwordDao(), db)
            val source = vaults.create("Source", "lock").id
            val target = vaults.create("Target", "lock").id
            val id = passwords.save(null, source, "Synthetic", "user", "previous synthetic",
                "https://synthetic.test", listOf("tag"), "note", favorite = true)
            passwords.save(id, source, "Synthetic", "user", "latest synthetic",
                "https://synthetic.test", listOf("tag"), "note")
            test(db, passwords, FolderRepository(db.folderDao(), db.vaultDao(), db),
                source, target, id, SessionManager.requireActiveSession())
        } finally {
            SessionManager.lock()
            db.close()
        }
    }
}

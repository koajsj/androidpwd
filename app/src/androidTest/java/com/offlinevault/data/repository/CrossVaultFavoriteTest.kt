package com.offlinevault.data.repository

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.offlinevault.data.dao.PasswordDao
import com.offlinevault.data.db.AppDatabase
import com.offlinevault.security.CryptoManager
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CrossVaultFavoriteTest {
    @Test
    fun mismatchedVaultRejectsWholeSelectionAndAuthorizedBatchOnlyChangesFlags() = runBlocking {
        withTestDatabase { db, repository, selected, generation ->
            val dao = db.passwordDao()
            val before = dao.getAllOnce().associateBy { it.id }
            val mismatch = selected.first().let { first ->
                setOf(first, selected.last().copy(vaultId = first.vaultId))
            }
            assertThrows(IllegalArgumentException::class.java) {
                runBlocking { repository.setSearchFavorites(mismatch, true, generation) }
            }
            assertEquals(before, dao.getAllOnce().associateBy { it.id })

            assertEquals(2, repository.setSearchFavorites(selected, true, generation))
            for (item in selected) {
                assertEquals(before.getValue(item.id).copy(favorite = true), dao.getById(item.id))
            }
            assertEquals(2, repository.setSearchFavorites(selected, false, generation))
            assertEquals(before, dao.getAllOnce().associateBy { it.id })
        }
    }

    @Test
    fun staleGenerationIsRejectedAndLockAfterFirstUpdateRollsBack() = runBlocking {
        withTestDatabase { db, repository, selected, generation ->
            val dao = db.passwordDao()
            SessionManager.lock()
            SessionManager.unlock(CryptoManager.newDataEncryptionKey())
            assertThrows(VaultLockedException::class.java) {
                runBlocking { repository.setSearchFavorites(selected, true, generation) }
            }
            val freshGeneration = SessionManager.requireActiveSession()
            val lockingDao = object : PasswordDao by dao {
                override suspend fun setFavorite(id: String, favorite: Boolean) {
                    dao.setFavorite(id, favorite)
                    SessionManager.lock()
                }
            }
            assertThrows(VaultLockedException::class.java) {
                runBlocking {
                    PasswordRepository(lockingDao, db).setSearchFavorites(selected, true, freshGeneration)
                }
            }
            for (item in selected) assertFalse(requireNotNull(dao.getById(item.id)).favorite)
        }
    }

    private suspend fun withTestDatabase(
        test: suspend (AppDatabase, PasswordRepository, Set<PasswordSearchRef>, Long) -> Unit
    ) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        try {
            SessionManager.unlock(CryptoManager.newDataEncryptionKey())
            val generation = SessionManager.requireActiveSession()
            val vaults = VaultRepository(db.vaultDao(), db)
            val repository = PasswordRepository(db.passwordDao(), db)
            val selected = listOf("Synthetic 1", "Synthetic 2").map { title ->
                val vault = vaults.create(title, "lock")
                val id = repository.save(null, vault.id, title, "synthetic", "synthetic-only", "", emptyList(), "")
                PasswordSearchRef(id, vault.id)
            }.toSet()
            test(db, repository, selected, generation)
        } finally {
            SessionManager.lock()
            db.close()
        }
    }
}

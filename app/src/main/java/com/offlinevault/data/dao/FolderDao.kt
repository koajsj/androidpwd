package com.offlinevault.data.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import com.offlinevault.data.model.FolderEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface FolderDao {
    @Query("SELECT * FROM folders WHERE vaultId = :vaultId")
    fun observeByVault(vaultId: String): Flow<List<FolderEntity>>

    @Query("SELECT * FROM folders WHERE vaultId = :vaultId")
    suspend fun byVault(vaultId: String): List<FolderEntity>

    @Query("SELECT * FROM folders")
    suspend fun allOnce(): List<FolderEntity>

    @Query("SELECT * FROM folders WHERE id = :id AND vaultId = :vaultId")
    suspend fun find(vaultId: String, id: String): FolderEntity?

    @Insert
    suspend fun insert(row: FolderEntity)

    @Query("UPDATE folders SET encryptedName = :name WHERE id = :id AND vaultId = :vaultId")
    suspend fun rename(vaultId: String, id: String, name: String): Int

    @Query("DELETE FROM folders WHERE id = :id AND vaultId = :vaultId")
    suspend fun delete(vaultId: String, id: String): Int
}

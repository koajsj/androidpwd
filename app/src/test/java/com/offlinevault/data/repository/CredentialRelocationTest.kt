package com.offlinevault.data.repository

import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.model.PasswordHistoryEntity
import com.offlinevault.security.CryptoManager
import com.offlinevault.security.EncryptedField
import com.offlinevault.security.SessionManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.GeneralSecurityException

class CredentialRelocationTest {
    @Test fun crossVaultMoveAuthenticatesEveryFieldUnderNewIdentity() {
        SessionManager.unlock(CryptoManager.newDataEncryptionKey())
        try {
            fun seal(field: String, value: String) = EncryptedField.encrypt(value, "credential:old:$field")
            val old = PasswordEntity(
                id = "old", vaultId = "source", title = seal("title", "Synthetic"),
                username = seal("username", "user"), encryptedPassword = seal("password", "synthetic-password"),
                url = seal("url", "https://sample.test"), tags = seal("tags", "tags-v1:[\"test\"]"),
                encryptedNote = seal("note", "synthetic note"), createdAt = 5, updatedAt = 9, favorite = true,
                encryptedCustomFields = EncryptedField.encryptSecret(
                    """[{"id":"totp","label":"Synthetic","value":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","type":"TOTP"}]""",
                    EncryptedField.customFieldsContext("old", "source")
                )
            )
            val moved = relocateEncryptedCredential(old, "destination", "folder", "new")
            assertEquals("destination", moved.vaultId)
            assertEquals("folder", moved.folderId)
            assertEquals(5L, moved.createdAt)
            assertEquals(9L, moved.updatedAt)
            assertEquals(true, moved.favorite)
            val pairs = listOf(
                Triple("title", old.title, moved.title), Triple("username", old.username, moved.username),
                Triple("url", old.url, moved.url), Triple("tags", old.tags, moved.tags),
                Triple("password", old.encryptedPassword, moved.encryptedPassword),
                Triple("note", old.encryptedNote, moved.encryptedNote)
            )
            for ((field, source, target) in pairs) {
                assertNotEquals(source, target)
                assertEquals(EncryptedField.decrypt(source, "credential:old:$field"),
                    EncryptedField.decrypt(target, "credential:new:$field"))
                assertThrows(GeneralSecurityException::class.java) {
                    EncryptedField.decrypt(source, "credential:new:$field")
                }
            }
            assertThrows(GeneralSecurityException::class.java) {
                EncryptedField.decryptSecret(moved.encryptedCustomFields, EncryptedField.customFieldsContext("new", "source"))
            }
            val history = PasswordHistoryEntity(
                id = "history", passwordId = old.id, changedAt = 42,
                encryptedPassword = EncryptedField.encryptHistorySecret("prior synthetic", "source", "old", "history")
            )
            val rebound = relocateHistory(history, old, moved, "new-version")
            assertEquals(42L, rebound.changedAt)
            assertEquals("new", rebound.passwordId)
            assertEquals("prior synthetic",
                EncryptedField.decryptHistorySecret(rebound.encryptedPassword, "destination", "new", "new-version"))
            assertThrows(GeneralSecurityException::class.java) {
                EncryptedField.decryptHistorySecret(history.encryptedPassword, "destination", "new", "new-version")
            }
        } finally {
            SessionManager.lock()
        }
    }
}

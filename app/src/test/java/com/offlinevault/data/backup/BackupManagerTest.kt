package com.offlinevault.data.backup

import com.offlinevault.data.dao.FolderDao
import com.offlinevault.data.dao.PasswordDao
import com.offlinevault.data.dao.VaultDao
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.model.FolderEntity
import com.offlinevault.data.model.PasswordHistoryEntity
import com.offlinevault.data.model.VaultEntity
import com.offlinevault.data.repository.AmbiguousAutofillCredentialException
import com.offlinevault.data.repository.FolderRepository
import com.offlinevault.data.repository.PasswordHistoryItem
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.VaultRepository
import com.offlinevault.security.CryptoManager
import com.offlinevault.security.EncryptedField
import com.offlinevault.security.SessionManager
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class BackupManagerTest {
    private suspend fun importJsonAndAcknowledge(content: String, backupPassword: String,
        strategy: ImportConflictStrategy = ImportConflictStrategy.SKIP): ImportResult =
        manager.importJsonBackup(content, backupPassword, strategy).also(manager::acknowledgeImportResult)

    private suspend fun importCsvAndAcknowledge(content: String, targetVaultId: String,
        strategy: ImportConflictStrategy = ImportConflictStrategy.SKIP): ImportResult =
        manager.importChromeCsv(content, targetVaultId, strategy).also(manager::acknowledgeImportResult)

    @Test fun completedImportBlocksOtherEntryPointsUntilItsOwnReceiptIsDelivered() = runBlocking {
        val csv = "name,url,username,password\nSynthetic,https://synthetic.example,user,synthetic-secret\n"
        val first = manager.importChromeCsv(csv, "", ImportConflictStrategy.KEEP_BOTH)
        assertEquals(1, first.imported)
        assertTrue(manager.importJsonBackup("{}", "synthetic-backup").errors.single().contains("核对"))
        assertEquals(0, manager.importChromeCsv(csv, "", ImportConflictStrategy.KEEP_BOTH).imported)
        manager.acknowledgeImportResult(first)
        val second = manager.importChromeCsv(csv, "", ImportConflictStrategy.KEEP_BOTH)
        assertEquals(1, second.imported)
        manager.acknowledgeImportResult(first) // a late acknowledgement cannot clear the second receipt
        assertEquals(0, manager.importChromeCsv(csv, "", ImportConflictStrategy.KEEP_BOTH).imported)
        assertEquals(2, passwordDao.getAllOnce().size)
        manager.acknowledgeImportResult(second)
    }

    @Test fun staleImportRequestCannotWriteAfterRelockAndUnlock() = runBlocking {
        val oldGeneration = SessionManager.requireActiveSession()
        SessionManager.lock()
        SessionManager.unlock(CryptoManager.newDataEncryptionKey())
        assertThrows(com.offlinevault.security.VaultLockedException::class.java) {
            runBlocking {
                manager.importChromeCsv("password\nsynthetic-secret", "", generation = oldGeneration)
            }
        }
        assertTrue(vaultRepository.allOnce().isEmpty())
        assertTrue(passwordDao.getAllOnce().isEmpty())
    }
    @Test fun unacknowledgedImportCannotBeReplayedAcrossEntryPointsOrClearedByAnOldSession() = runBlocking {
        val generation = SessionManager.requireActiveSession()
        manager.requireImportResultReview(generation)
        val csv = "name,url,username,password\nSynthetic,https://synthetic.example,user,synthetic-secret\n"
        assertTrue(manager.importJsonBackup("{}", "synthetic-backup").errors.single().contains("核对"))
        assertEquals(0, manager.importChromeCsv(csv, "", ImportConflictStrategy.KEEP_BOTH).imported)
        assertEquals(0, passwordDao.getAllOnce().size)
        val raw = SessionManager.requireKey().encoded
        val sameKey = try { CryptoManager.keyFromBytes(raw) } finally { raw.fill(0) }
        SessionManager.lock()
        SessionManager.unlock(sameKey)
        assertEquals(1, manager.importChromeCsv(csv, "", ImportConflictStrategy.KEEP_BOTH).imported)
        manager.requireImportResultReview(SessionManager.requireActiveSession())
        manager.requireImportResultReview(generation) // a late callback cannot clear a newer guard
        assertEquals(0, manager.importChromeCsv(csv, "", ImportConflictStrategy.KEEP_BOTH).imported)
        assertEquals(1, passwordDao.getAllOnce().size)
    }
    @Test fun customFieldsRoundTripAndWrongRecordBindingAreEnforced() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val fields = listOf(com.offlinevault.data.model.CustomField(label = "Recovery", value = "synthetic-recovery-code"),
            com.offlinevault.data.model.CustomField(label = "OTP", value = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", type = com.offlinevault.data.model.CustomFieldType.TOTP))
        val id = passwordRepository.save(null, vault.id, "Synthetic", "user", "secret", "", emptyList(), "", customFields = fields)
        val stored = requireNotNull(passwordDao.getById(id))
        assertTrue(!stored.encryptedCustomFields.contains("synthetic-recovery-code"))
        assertEquals(fields, passwordRepository.getDecrypted(id)?.customFields)
        assertThrows(Exception::class.java) {
            EncryptedField.decryptSecret(stored.encryptedCustomFields, EncryptedField.customFieldsContext("other", vault.id))
        }
        assertThrows(Exception::class.java) {
            EncryptedField.decryptSecret(stored.encryptedCustomFields, EncryptedField.customFieldsContext(id, "other-vault"))
        }
        assertTrue(passwordRepository.allDecryptedSkippingCorrupt(includeExtras = false).all { it.customFields.isEmpty() && it.note.isEmpty() })
        val encrypted = manager.buildEncryptedJsonBackup("SyntheticBackupPassword")
        val wrapper = com.google.gson.JsonParser.parseString(encrypted).asJsonObject
        assertEquals(2, wrapper["version"].asInt)
        assertEquals("", wrapper["integrityHash"].asString)
        val preview = manager.previewJsonBackup(encrypted, "SyntheticBackupPassword")
        assertEquals(0, preview.invalidItems)
        assertEquals(BackupPreflight(2, 1, 0, 1, 2), preview.backup)
        val csv = manager.buildCsvForVault(vault.id)
        val csvResult = importCsvAndAcknowledge(csv, "", ImportConflictStrategy.KEEP_BOTH)
        assertEquals(1, csvResult.imported)
        assertTrue(passwordRepository.allDecryptedSkippingCorrupt().all { it.customFields == fields })
        assertThrows(IllegalArgumentException::class.java) { runBlocking { manager.buildCsvForVault(vault.id, true) } }
        SessionManager.lock()
        SessionManager.unlock(CryptoManager.newDataEncryptionKey())
        val restoredRepository = PasswordRepository(InMemoryPasswordDao())
        val otherManager = BackupManager(VaultRepository(InMemoryVaultDao()), restoredRepository)
        assertEquals(1, otherManager.importJsonBackup(encrypted, "SyntheticBackupPassword").imported)
        assertEquals(fields, restoredRepository.allDecryptedSkippingCorrupt().single().customFields)
    }

    @Test fun unsupportedBackupVersionsFailBeforeAuthenticationWork() = runBlocking {
        assertThrows(UnsupportedBackupVersionException::class.java) { runBlocking {
            manager.previewJsonBackup("""{"format":"offline-vault-backup","version":99,"encrypted":true,"salt":"x","data":"x"}""", "Synthetic")
        } }
        Unit
    }

    @Test fun oversizedBackupFailsAtTheParserBoundary() = runBlocking {
        val oversized = " ".repeat(com.offlinevault.utils.FileIo.MAX_IMPORT_BYTES + 1)
        val error = assertThrows(IllegalArgumentException::class.java) {
            runBlocking { manager.previewJsonBackup(oversized, "synthetic-backup") }
        }
        assertTrue(error.message.orEmpty().contains("10 MB"))
    }

    @Test fun backupWithOnlyInvalidCredentialsDoesNotCreateVaults() = runBlocking {
        val synthetic = BackupData(
            listOf(BackupVault("synthetic-vault", "Synthetic vault", "lock")),
            listOf(BackupItem("synthetic-vault", "x".repeat(513), "user", "synthetic", "", emptyList(), ""))
        )
        val secret = "SyntheticBackupPassword"
        val wrapper = syntheticBackup(synthetic, secret, version = 2)
        assertEquals(false, manager.previewJsonBackup(wrapper, secret).canConfirm)
        val result = importJsonAndAcknowledge(wrapper, secret)
        assertEquals(1, result.failed)
        assertEquals(0, result.createdVaults)
        assertTrue(vaultRepository.allOnce().isEmpty())
    }

    @Test fun folderBackupRestoresMembershipAndEmptyFoldersUnderAnotherDek() = runBlocking {
        val localVaults = InMemoryVaultDao()
        val localFolders = InMemoryFolderDao()
        val localPasswords = InMemoryPasswordDao()
        val vaults = VaultRepository(localVaults)
        val passwords = PasswordRepository(localPasswords, folderDao = localFolders)
        val folders = FolderRepository(localFolders, localVaults)
        val versionedBackup = BackupManager(vaults, passwords, folders = folders)
        val vault = vaults.create("Synthetic vault", "lock")
        val generation = SessionManager.requireActiveSession()
        val folder = folders.create(vault.id, "Synthetic folder", generation)
        folders.create(vault.id, "Unused synthetic folder", generation)
        assertThrows(com.offlinevault.data.repository.DuplicateFolderNameException::class.java) {
            runBlocking { folders.create(vault.id, " synthetic FOLDER ", generation) }
        }
        val item = passwords.save(null, vault.id, "Synthetic", "user", "synthetic old",
            "https://example.test", listOf("tag"), "note", destinationFolderId = folder)
        passwords.save(item, vault.id, "Synthetic", "user", "synthetic current",
            "https://example.test", listOf("tag"), "note")
        assertEquals(folder, localPasswords.getById(item)?.folderId)
        assertTrue(!localFolders.find(vault.id, folder)!!.encryptedName.contains("Synthetic folder"))
        val secret = "SyntheticBackupPassword"
        val encrypted = versionedBackup.buildEncryptedJsonBackup(secret)
        assertTrue(!encrypted.contains("Synthetic folder"))
        assertEquals(3, versionedBackup.previewJsonBackup(encrypted, secret).backup?.version)
        assertThrows(java.security.GeneralSecurityException::class.java) {
            runBlocking { versionedBackup.previewJsonBackup(encrypted, "Incorrect synthetic password") }
        }
        val downgraded = com.google.gson.JsonParser.parseString(encrypted).asJsonObject.apply { addProperty("version", 2) }
        assertThrows(java.security.GeneralSecurityException::class.java) {
            runBlocking { versionedBackup.previewJsonBackup(downgraded.toString(), secret) }
        }

        SessionManager.lock()
        SessionManager.unlock(CryptoManager.newDataEncryptionKey())
        val targetVaults = InMemoryVaultDao()
        val targetFolders = InMemoryFolderDao()
        val targetPasswords = InMemoryPasswordDao()
        val restoredFolders = FolderRepository(targetFolders, targetVaults)
        val restoredPasswords = PasswordRepository(targetPasswords, folderDao = targetFolders)
        val restore = BackupManager(VaultRepository(targetVaults), restoredPasswords, folders = restoredFolders)
        val preview = restore.previewJsonBackup(encrypted, secret)
        assertEquals(2, preview.backup?.newFolderCount)
        val imported = restore.importJsonBackup(encrypted, secret).also(restore::acknowledgeImportResult)
        assertEquals(2, imported.createdFolders)
        assertEquals(1, imported.imported)
        val containing = restoredFolders.allForBackup().single { it.name == "Synthetic folder" }
        val importedRow = targetPasswords.getAllOnce().single()
        assertNotEquals(folder, containing.id)
        assertEquals(containing.id, importedRow.folderId)
        assertEquals("synthetic current", restoredPasswords.getDecrypted(importedRow.id)?.password)
        assertEquals("synthetic old", restoredPasswords.history(importedRow.id).single().password)
        val repeated = restore.importJsonBackup(encrypted, secret).also(restore::acknowledgeImportResult)
        assertEquals(0, repeated.createdFolders)
        assertEquals(2, targetFolders.allOnce().size)

        val legacy = syntheticBackup(BackupData(listOf(BackupVault(vault.id, "Synthetic vault", "lock")),
            listOf(BackupItem(vault.id, "Synthetic", "user", "updated from v2", "https://example.test", emptyList(), ""))),
            secret, version = 2)
        val updated = restore.importJsonBackup(legacy, secret, ImportConflictStrategy.OVERWRITE)
            .also(restore::acknowledgeImportResult)
        assertEquals(1, updated.updated)
        assertEquals(containing.id, targetPasswords.getById(importedRow.id)?.folderId)
        assertEquals("updated from v2", restoredPasswords.getDecrypted(importedRow.id)?.password)

        // In v3, an omitted folderId explicitly means unfiled. In v2 it meant unknown.
        val unfiled = syntheticBackup(BackupData(listOf(BackupVault(vault.id, "Synthetic vault", "lock")),
            listOf(BackupItem(vault.id, "Synthetic", "user", "updated from v3", "https://example.test", emptyList(), "")),
            listOf(BackupFolder("backup-folder", vault.id, "Synthetic folder"))),
            secret, version = 3)
        val replaced = restore.importJsonBackup(unfiled, secret, ImportConflictStrategy.OVERWRITE)
        assertEquals(1, replaced.updated)
        assertEquals(null, targetPasswords.getById(importedRow.id)?.folderId)
        assertEquals(2, targetFolders.allOnce().size)
    }

    @Test fun folderOnlyBackupCanRestoreIntoAnExistingVault() = runBlocking {
        val dao = InMemoryVaultDao()
        val sourceFolders = FolderRepository(InMemoryFolderDao(), dao)
        val vaults = VaultRepository(dao)
        val vault = vaults.create("Synthetic", "lock")
        sourceFolders.create(vault.id, "An empty folder", SessionManager.requireActiveSession())
        val secret = "SyntheticBackupPassword"
        val encrypted = BackupManager(vaults, passwordRepository, folders = sourceFolders).buildEncryptedJsonBackup(secret)
        val destinationFolders = FolderRepository(InMemoryFolderDao(), dao)
        val restore = BackupManager(vaults, passwordRepository, folders = destinationFolders)
        assertTrue(restore.previewJsonBackup(encrypted, secret).canConfirm)
        val result = restore.importJsonBackup(encrypted, secret)
        assertEquals(0, result.createdVaults)
        assertEquals(0, result.imported)
        assertEquals(1, result.createdFolders)
        assertEquals("An empty folder", destinationFolders.allForBackup().single().name)
    }

    @Test fun backupRejectsFolderMembershipOutsideItsVaultBeforeWriting() = runBlocking {
        val vaults = InMemoryVaultDao()
        val folderDao = InMemoryFolderDao()
        val restore = BackupManager(VaultRepository(vaults), passwordRepository, folders = FolderRepository(folderDao, vaults))
        val secret = "SyntheticBackupPassword"
        val payload = BackupData(
            listOf(BackupVault("source", "Synthetic source", "lock"), BackupVault("other", "Other synthetic", "lock")),
            listOf(BackupItem("other", "Synthetic", "user", "synthetic", "", emptyList(), "", folderId = "folder")),
            listOf(BackupFolder("folder", "source", "Synthetic folder"))
        )
        val backup = syntheticBackup(payload, secret, version = 3)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { restore.previewJsonBackup(backup, secret) } }
        assertTrue(restore.importJsonBackup(backup, secret).errors.isNotEmpty())
        assertEquals(0, vaults.getAllVaultsOnce().size)
        assertEquals(0, folderDao.allOnce().size)
        assertEquals(0, passwordDao.getAllOnce().size)
    }

    private fun syntheticBackup(data: BackupData, password: String, version: Int): String {
        val gson = com.google.gson.Gson()
        val plain = gson.toJson(data).toByteArray()
        val salt = CryptoManager.newSalt()
        val chars = password.toCharArray()
        val key = try { CryptoManager.deriveKey(chars, salt, 100_000) } finally { chars.fill('\u0000') }
        try {
            val aad = if (version == 3) "offline-vault-backup:v3".toByteArray() else null
            val blob = CryptoManager.encrypt(key, plain, aad)
            try {
                return gson.toJson(EncryptedBackup(version = version, salt = CryptoManager.encode(salt),
                    data = CryptoManager.encode(blob), iterations = 100_000))
            } finally { blob.fill(0) }
        } finally {
            plain.fill(0)
            salt.fill(0)
            CryptoManager.destroyKey(key)
        }
    }

    @Test fun encryptedExportDoesNotReplaceUnreadableVaultMetadata() = runBlocking {
        val dao = InMemoryVaultDao()
        val vaults = VaultRepository(dao)
        val vault = vaults.create("Synthetic", "lock")
        val stored = requireNotNull(dao.getById(vault.id))
        // This is valid encrypted metadata, but not for the row it was stored on.
        dao.update(stored.copy(name = EncryptedField.encrypt("Different vault", "vault:other:name")))

        assertEquals("密码库", vaults.allOnce().single().name)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { BackupManager(vaults, passwordRepository).buildEncryptedJsonBackup("SyntheticBackupPassword") }
        }
        assertEquals(stored.id, dao.getAllVaultsOnce().single().id)
    }

    @Test fun jsonRestoresHistoryUnderFreshRecordAndHistoryIdsWithAnotherDek() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val originalId = passwordRepository.save(null, vault.id, "Synthetic", "user", "previous secret", "https://example.test", emptyList(), "")
        passwordRepository.save(originalId, vault.id, "Synthetic", "user", "current secret", "https://example.test", emptyList(), "")
        val original = passwordRepository.history(originalId).single()
        val exported = manager.buildEncryptedJsonBackup("SyntheticBackupPassword")
        assertEquals(BackupPreflight(2, 1, 1, 0, 0),
            manager.previewJsonBackup(exported, "SyntheticBackupPassword").backup)
        assertTrue(!exported.contains(original.password))
        assertTrue(!manager.buildCsvForVault(vault.id).contains(original.password))

        SessionManager.lock()
        SessionManager.unlock(CryptoManager.newDataEncryptionKey())
        val restoredDao = InMemoryPasswordDao()
        val restoredRepository = PasswordRepository(restoredDao)
        val restored = BackupManager(VaultRepository(InMemoryVaultDao()), restoredRepository)
        assertEquals(1, restored.importJsonBackup(exported, "SyntheticBackupPassword").imported)
        val stored = restoredDao.getAllOnce().single()
        assertNotEquals(originalId, stored.id)
        assertEquals("current secret", restoredRepository.getDecrypted(stored.id)?.password)
        val restoredHistory = restoredRepository.history(stored.id).single()
        assertNotEquals(original.id, restoredHistory.id)
        assertEquals(original.password, restoredHistory.password)
        assertEquals(original.changedAt, restoredHistory.changedAt)
        assertTrue(!restoredDao.historyForOnce(stored.id).single().encryptedPassword.contains(original.password))
    }

    @Test fun encryptedJsonOverwriteKeepsLocalHistoryAndMergesVersions() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val sourceId = passwordRepository.save(null, vault.id, "Synthetic", "user", "source previous", "https://example.test", emptyList(), "")
        passwordRepository.save(sourceId, vault.id, "Synthetic", "user", "source current", "https://example.test", emptyList(), "")
        val exported = manager.buildEncryptedJsonBackup("SyntheticBackupPassword")

        val targetDao = InMemoryPasswordDao()
        val targetPasswords = PasswordRepository(targetDao)
        val targetVaults = VaultRepository(InMemoryVaultDao())
        targetVaults.insertImported(vault)
        val targetId = targetPasswords.save(null, vault.id, "Synthetic", "user", "target previous", "https://example.test", emptyList(), "")
        targetPasswords.save(targetId, vault.id, "Synthetic", "user", "target current", "https://example.test", emptyList(), "")
        // A previous import may have restored more history than the device's default limit.
        val olderVersions = List(12) { index -> PasswordHistoryItem("", "target archive $index", index + 1L) }
        targetPasswords.importHistory(vault.id, targetId, olderVersions)
        val target = BackupManager(targetVaults, targetPasswords)

        val result = target.importJsonBackup(exported, "SyntheticBackupPassword", ImportConflictStrategy.OVERWRITE)
        assertEquals(1, result.updated)
        assertEquals("source current", targetPasswords.getDecrypted(targetId)?.password)
        val expected = olderVersions.map { it.password }.toSet() + setOf("source previous", "target previous", "target current")
        assertEquals(expected, targetPasswords.history(targetId).map { it.password }.toSet())
        assertEquals(1, targetDao.getAllOnce().size)
    }

    @Test fun oversizedJsonExportCannotProduceAnUnrestorableBackup() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val note = "x".repeat(128 * 1024)
        val row = com.offlinevault.data.repository.DecryptedPassword("", vault.id, "Synthetic", "u", "synthetic", "", emptyList(), note, 50, 0, 0)
        passwordRepository.importDecrypted(vault.id, List(64) { row })
        assertThrows(IllegalArgumentException::class.java) { runBlocking { manager.buildEncryptedJsonBackup("SyntheticBackupPassword") } }
        Unit
    }

    @Test fun fullCsvRestoresExactCredentialsNotesAndPunctuatedTags() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val tags = listOf("work,important", "A|B")
        val password = "+synthetic\r\nsecret"
        val note = "  synthetic\rnote  "
        passwordRepository.save(null, vault.id, "Synthetic", "'literal", password, "", tags, note)
        val csv = manager.buildCsvForVault(vault.id)
        assertTrue(CsvUtils.parse(csv)[1][3].startsWith("'+"))
        assertEquals(1, importCsvAndAcknowledge(csv, "", ImportConflictStrategy.KEEP_BOTH).imported)
        val restored = passwordRepository.allDecryptedSkippingCorrupt().single { it.vaultId != vault.id }
        assertEquals("'literal", restored.username)
        assertEquals(password, restored.password)
        assertEquals(note, restored.note)
        assertEquals(tags, restored.tags)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { manager.buildCsvForVault(vault.id, slim = true) }
        }
        Unit
    }

    @Test fun unversionedCsvDoesNotUnescapeThirdPartyPasswords() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val csv = "name,url,username,password,tags\nSynthetic,https://example.test,user,'+literal,A|B"
        assertEquals(1, importCsvAndAcknowledge(csv, vault.id).imported)
        val restored = passwordRepository.decryptedForVault(vault.id).single()
        assertEquals("'+literal", restored.password)
        assertEquals(listOf("A", "B"), restored.tags)
    }

    @Test fun exportsRejectFieldsThatCannotBeRestoredInsteadOfSilentlyLosingRecords() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        passwordRepository.save(null, vault.id, "x".repeat(513), "u", "synthetic", "", emptyList(), "")
        assertThrows(IllegalArgumentException::class.java) { runBlocking { manager.buildEncryptedJsonBackup("SyntheticBackupPassword") } }
        assertThrows(IllegalArgumentException::class.java) { runBlocking { manager.buildCsvForVault(vault.id) } }
        assertEquals(1, passwordRepository.decryptedForVault(vault.id).size)
    }

    @Test fun usernameCaseAndWwwAliasesNeverOverwriteOtherCredentials() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        passwordRepository.save(null, vault.id, "Original", "User", "first", "https://example.com", emptyList(), "")
        val csv = "name,url,username,password\nSecond,https://example.com,user,second\nThird,https://www.example.com,User,third"
        assertEquals(2, importCsvAndAcknowledge(csv, vault.id, ImportConflictStrategy.OVERWRITE).imported)
        assertEquals(3, passwordRepository.decryptedForVault(vault.id).size)
    }

    @Test fun nativeAppImportDeduplicatesOnlyTheExactPackage() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        passwordRepository.upsertFromAutofill(vault.id, "androidapp://com.Example.App", "user", "old")
        val csv = "name,url,username,password\nExact,androidapp://com.Example.App,user,new\nOther,androidapp://com.example.app,user,other"
        val result = importCsvAndAcknowledge(csv, vault.id, ImportConflictStrategy.OVERWRITE)
        assertEquals(1, result.updated)
        assertEquals(1, result.imported)
    }

    @Test fun legacyV1BackupWithChecksumRemainsReadable() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val plain = com.google.gson.Gson().toJson(BackupData(listOf(BackupVault(vault.id, vault.name, vault.icon)),
            listOf(BackupItem(vault.id, "Synthetic", "u", "synthetic", "https://example.test", emptyList(), ""))))
        val salt = CryptoManager.newSalt()
        val legacyPassword = "1234" // Backup creation predating the eight-character minimum.
        val key = CryptoManager.deriveKey(legacyPassword.toCharArray(), salt, 100_000)
        val bytes = plain.toByteArray()
        try {
            val legacy = EncryptedBackup(version = 1, salt = CryptoManager.encode(salt),
                data = CryptoManager.encryptString(key, plain), iterations = 100_000,
                integrityHash = CryptoManager.sha256Hex(bytes))
            val encoded = com.google.gson.Gson().toJson(legacy)
            val preview = manager.previewJsonBackup(encoded, legacyPassword)
            assertEquals(1, preview.totalItems)
            assertEquals(BackupPreflight(1, 1, 0, 0, 0), preview.backup)
            assertEquals(1, importJsonAndAcknowledge(encoded, legacyPassword).imported)
            val restored = passwordDao.getAllOnce().single()
            assertEquals("synthetic", passwordRepository.getDecrypted(restored.id)?.password)
            assertEquals(emptyList<PasswordHistoryEntity>(), passwordDao.historyForOnce(restored.id))
        } finally { bytes.fill(0); salt.fill(0); CryptoManager.destroyKey(key) }
    }

    @Test fun batchMetadataChangesRejectOtherVaultsAndLockedSessions() = runBlocking {
        val first = vaultRepository.create("First", "lock")
        val second = vaultRepository.create("Second", "lock")
        val a = passwordRepository.save(null, first.id, "A", "u", "p", "", emptyList(), "")
        val b = passwordRepository.save(null, second.id, "B", "u", "p", "", emptyList(), "")
        assertThrows(IllegalArgumentException::class.java) { runBlocking { passwordRepository.updateMany(first.id, setOf(a, b), true) } }
        assertTrue(!requireNotNull(passwordRepository.getDecrypted(a)).favorite)
        assertEquals(1, passwordRepository.updateMany(first.id, setOf(a), true, listOf("Synthetic")))
        assertEquals(listOf("Synthetic"), passwordRepository.getDecrypted(a)?.tags)
        SessionManager.lock()
        assertThrows(com.offlinevault.security.VaultLockedException::class.java) { runBlocking { passwordRepository.updateMany(first.id, setOf(a), false) } }
        Unit
    }
    private lateinit var passwordDao: InMemoryPasswordDao
    private lateinit var vaultRepository: VaultRepository
    private lateinit var passwordRepository: PasswordRepository
    private lateinit var manager: BackupManager

    @Before fun setUp() {
        SessionManager.unlock(CryptoManager.newDataEncryptionKey())
        passwordDao = InMemoryPasswordDao()
        vaultRepository = VaultRepository(InMemoryVaultDao())
        passwordRepository = PasswordRepository(passwordDao)
        manager = BackupManager(vaultRepository, passwordRepository)
    }

    @After fun tearDown() {
        SessionManager.lock()
    }

    @Test fun authenticatorDirectoryOmitsTrashedRowsAndRejectsExpiredSessions() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        val field = com.offlinevault.data.model.CustomField(
            label = "OTP", value = seed, type = com.offlinevault.data.model.CustomFieldType.TOTP
        )
        val id = passwordRepository.save(
            null, vault.id, "Active", "user", "synthetic-password", "", emptyList(), "",
            customFields = listOf(field)
        )
        val deleted = passwordRepository.save(
            null, vault.id, "Trashed", "user", "synthetic-password", "", emptyList(), "",
            customFields = listOf(field)
        )
        passwordRepository.deleteById(deleted)
        val directory = requireNotNull(passwordRepository.observeTotpDirectory().first())
        val account = directory.accounts.single()
        assertEquals(id, account.passwordId)
        assertEquals(0, directory.unreadableRecords)
        assertTrue(seed !in directory.toString())
        assertEquals("287082", passwordRepository.generateTotpCode(account, directory.generation, 59_000L)?.value)
        passwordRepository.deleteById(id)
        assertEquals(null, passwordRepository.generateTotpCode(account, directory.generation, 59_000L))
        assertTrue(requireNotNull(passwordRepository.observeTotpDirectory().first()).accounts.isEmpty())
        SessionManager.lock()
        assertEquals(null, passwordRepository.observeTotpDirectory().first())
        assertThrows(com.offlinevault.security.VaultLockedException::class.java) {
            runBlocking { passwordRepository.generateTotpCode(account, directory.generation, 59_000L) }
        }
        Unit
    }

    @Test fun editingADeletedCredentialMustNotCreateOrModifyAnotherRecord() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val id = passwordRepository.save(null, vault.id, "Example", "user", "original",
            "", emptyList(), "")
        passwordRepository.deleteById(id)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking {
                passwordRepository.save(id, vault.id, "Example", "user", "changed", "", emptyList(), "")
            }
        }
        assertEquals("original", passwordRepository.getDecrypted(id)?.password)
        passwordRepository.permanentlyDelete(id)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking {
                passwordRepository.save(id, vault.id, "Example", "user", "changed", "", emptyList(), "")
            }
        }
        assertTrue(passwordDao.getAllIncludingTrashedOnce().isEmpty())
    }

    @Test fun permanentDeleteCannotRemoveAnItemRestoredFromTrash() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val id = passwordRepository.save(null, vault.id, "Example", "user", "original", "", emptyList(), "")
        passwordRepository.deleteById(id)
        passwordRepository.restore(id)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { passwordRepository.permanentlyDelete(id) }
        }
        assertEquals("original", passwordRepository.getDecrypted(id)?.password)
    }

    @Test fun detailObservationCanBeDecryptedWithoutDoubleDecryptingMetadata() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val id = passwordRepository.save(null, vault.id, "标题", "user", "secret",
            "https://example.com", listOf("工作"), "note")
        val observed = requireNotNull(passwordRepository.observe(id).first())
        val detail = passwordRepository.decryptForActiveSession(observed)
        assertEquals("标题", detail.title)
        assertEquals("user", detail.username)
        assertEquals("secret", detail.password)
        assertEquals("note", detail.note)
        SessionManager.lock()
        assertEquals(null, passwordRepository.observe(id).first())
    }

    @Test fun csvImportPreservesSignificantPasswordWhitespace() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val csv = "name,url,username,password\nExample,https://example.com,user,\"  secret  \""
        val result = importCsvAndAcknowledge(csv, vault.id)
        assertEquals(1, result.imported)
        assertEquals("  secret  ", passwordRepository.decryptedForVault(vault.id).single().password)
    }

    @Test fun duplicateDetectionDoesNotTrimPasswordsForAccountsWithoutUsernames() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        passwordRepository.save(null, vault.id, "Example", "", "secret", "https://example.com", emptyList(), "")
        val csv = "name,url,username,password\nExample,https://example.com,,\" secret \""
        assertEquals(1, manager.previewChromeCsv(csv, vault.id).newItems)
        assertEquals(1, importCsvAndAcknowledge(csv, vault.id).imported)
        assertEquals(2, passwordRepository.decryptedForVault(vault.id).size)
    }

    @Test fun encryptedStreamingBackupRoundTripsEmptyAndPopulatedVaults() = runBlocking {
        val emptyVault = vaultRepository.create("空密码库", "lock")
        val emptyBackup = manager.buildEncryptedJsonBackup("backup-pass")
        val existingPreview = manager.previewJsonBackup(emptyBackup, "backup-pass")
        assertEquals(0, existingPreview.totalItems)
        assertTrue(!existingPreview.canConfirm)
        val targetVaults = VaultRepository(InMemoryVaultDao())
        val target = BackupManager(targetVaults, PasswordRepository(InMemoryPasswordDao()))
        val newPreview = target.previewJsonBackup(emptyBackup, "backup-pass")
        assertEquals(1, newPreview.backup?.newVaultCount)
        assertTrue(newPreview.canConfirm)
        assertTrue(!newPreview.copy(totalItems = 1, invalidItems = 1).canConfirm)
        val restored = target.importJsonBackup(emptyBackup, "backup-pass")
        assertEquals(1, restored.createdVaults)
        assertEquals(0, restored.imported)
        assertEquals(emptyVault.name, targetVaults.getById(emptyVault.id)?.name)

        passwordRepository.save(
            id = null,
            vaultId = emptyVault.id,
            title = "示例",
            username = "user@example.com",
            password = "复杂密码!123",
            url = "https://example.com",
            tags = listOf("工作,重要", "邮箱"),
            note = "多行\n敏感备注"
        )
        val populatedBackup = manager.buildEncryptedJsonBackup("backup-pass")

        val preview = manager.previewJsonBackup(populatedBackup, "backup-pass")
        assertEquals(1, preview.totalItems)
        assertEquals(1, preview.duplicateItems)
        assertEquals(0, preview.invalidItems)
    }

    @Test fun keepBothImportDoesNotReadExistingCredentials() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val noReads = object : PasswordDao by passwordDao {
            override suspend fun getPasswordsByVaultIdOnce(vaultId: String): List<PasswordEntity> =
                error("KEEP_BOTH must not query or decrypt existing credentials")
        }
        val importer = BackupManager(vaultRepository, PasswordRepository(noReads))
        val result = importer.importChromeCsv(
            "name,url,username,password\nExample,https://example.com,user,synthetic",
            vault.id, ImportConflictStrategy.KEEP_BOTH
        )
        assertEquals(1, result.imported)
        assertEquals(0, result.failed)
        assertEquals("synthetic", passwordRepository.getDecrypted(passwordDao.getAllOnce().single().id)?.password)
    }

    @Test fun overwriteImportAccountsForDuplicateRowsWithinCsv() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val csv = """
            name,url,username,password
            Example,https://example.com,user,secret
            Example,https://example.com,user,secret
        """.trimIndent()

        val preview = manager.previewChromeCsv(csv, vault.id)
        assertEquals(2, preview.totalItems)
        assertEquals(1, preview.newItems)
        assertEquals(1, preview.duplicateItems)

        val result = importCsvAndAcknowledge(csv, vault.id, ImportConflictStrategy.OVERWRITE)
        assertEquals(1, result.imported)
        assertEquals(1, result.skippedDuplicates)
        assertEquals(0, result.updated)
        assertEquals(0, result.failed)
        assertEquals(2, result.imported + result.skippedDuplicates + result.updated + result.failed)
        assertEquals(1, passwordDao.getPasswordsByVaultIdOnce(vault.id).size)
    }

    @Test fun chromeOverwritePreservesFieldsMissingFromTheFile() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val id = passwordRepository.save(null, vault.id, "Example", "user", "before",
            "https://example.com", listOf("work"), "synthetic note", favorite = true)
        val result = importCsvAndAcknowledge(
            "name,url,username,password\nExample,https://example.com,user,after",
            vault.id, ImportConflictStrategy.OVERWRITE
        )
        assertEquals(1, result.updated)
        val updated = requireNotNull(passwordRepository.getDecrypted(id))
        assertEquals("after", updated.password)
        assertEquals("synthetic note", updated.note)
        assertEquals(listOf("work"), updated.tags)
        assertTrue(updated.favorite)
    }

    @Test fun overwriteSkipsAmbiguousMatches() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val ids = listOf("first", "second").map { password ->
            passwordRepository.save(null, vault.id, "Example", "user", password,
                "https://example.com", emptyList(), "")
        }
        val result = importCsvAndAcknowledge(
            "name,url,username,password\nExample,https://example.com,user,replacement",
            vault.id, ImportConflictStrategy.OVERWRITE
        )
        assertEquals(0, result.updated)
        assertEquals(0, result.imported)
        assertEquals(1, result.skippedDuplicates)
        assertEquals(listOf("first", "second"), ids.map { passwordRepository.getDecrypted(it)?.password })
    }

    @Test fun chromeOverwriteRejectsARowMissingThePasswordCell() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val id = passwordRepository.save(null, vault.id, "Example", "user", "original",
            "https://example.com", emptyList(), "")
        val result = importCsvAndAcknowledge(
            "name,url,username,password\nExample,https://example.com,user",
            vault.id, ImportConflictStrategy.OVERWRITE
        )
        assertEquals(0, result.updated)
        assertEquals(1, result.failed)
        assertEquals("original", passwordRepository.getDecrypted(id)?.password)
    }

    @Test fun sameTitleAndUsernameOnDifferentHostsAreNotDuplicates() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        passwordRepository.save(
            id = null,
            vaultId = vault.id,
            title = "Google",
            username = "user@example.com",
            password = "first-password",
            url = "https://accounts.google.com",
            tags = emptyList(),
            note = ""
        )
        val csv = """
            name,url,username,password
            Google,https://mail.google.com,user@example.com,second-password
        """.trimIndent()

        val preview = manager.previewChromeCsv(csv, vault.id)
        assertEquals(1, preview.newItems)
        assertEquals(0, preview.duplicateItems)

        val result = importCsvAndAcknowledge(csv, vault.id, ImportConflictStrategy.SKIP)
        assertEquals(1, result.imported)
        assertEquals(0, result.skippedDuplicates)
        assertEquals(2, passwordDao.getPasswordsByVaultIdOnce(vault.id).size)
    }

    @Test fun encryptedJsonImportRejectsPlainJsonAndWrongPassword() = runBlocking {
        val plainJson = """{"vaults":[],"items":[]}"""

        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { manager.previewJsonBackup(plainJson, "backup-pass") }
        }

        val encrypted = manager.buildEncryptedJsonBackup("backup-pass")
        assertThrows(Exception::class.java) {
            runBlocking { manager.previewJsonBackup(encrypted, "incorrect-pass") }
        }
        val result = importJsonAndAcknowledge(plainJson, "backup-pass")
        assertEquals(0, result.imported)
        assertTrue(result.errors.single().contains("加密备份"))
    }

    @Test fun autofillUpsertOnlyUpdatesTheRequestedVault() = runBlocking {
        val firstVault = vaultRepository.create("个人", "lock")
        val secondVault = vaultRepository.create("工作", "lock")
        passwordRepository.save(
            id = null,
            vaultId = firstVault.id,
            title = "Example",
            username = "user@example.com",
            password = "first-password",
            url = "https://example.com",
            tags = emptyList(),
            note = ""
        )
        passwordRepository.save(
            id = null,
            vaultId = secondVault.id,
            title = "Example",
            username = "user@example.com",
            password = "second-password",
            url = "https://example.com",
            tags = emptyList(),
            note = ""
        )

        passwordRepository.upsertFromAutofill(
            secondVault.id,
            "example.com",
            "user@example.com",
            "updated-second-password"
        )

        assertEquals("first-password", passwordRepository.decryptedForVault(firstVault.id).single().password)
        assertEquals(
            "updated-second-password",
            passwordRepository.decryptedForVault(secondVault.id).single().password
        )
    }

    @Test fun autofillUpsertDoesNotOverwriteAnAmbiguousMatch() = runBlocking {
        val vault = vaultRepository.create("Synthetic", "lock")
        val ids = listOf("first", "second").map { password ->
            passwordRepository.save(null, vault.id, "Example", "user", password,
                "https://example.com", emptyList(), "")
        }
        assertThrows(AmbiguousAutofillCredentialException::class.java) {
            runBlocking { passwordRepository.upsertFromAutofill(vault.id, "example.com", "user", "replacement") }
        }
        assertEquals(listOf("first", "second"), ids.map { passwordRepository.getDecrypted(it)?.password })
        assertEquals(2, passwordDao.getPasswordsByVaultIdOnce(vault.id).size)
    }

    @Test fun capturedAutofillDoesNotOverwriteOrDuplicateAcrossVaults() = runBlocking {
        val otherVault = vaultRepository.create("个人", "lock")
        val fallbackVault = vaultRepository.create("工作", "lock")
        val otherId = passwordRepository.save(null, otherVault.id, "Example", "user", "other-original",
            "https://example.com", emptyList(), "")

        fun assertCaptureRejected() {
            assertThrows(AmbiguousAutofillCredentialException::class.java) {
                runBlocking {
                    passwordRepository.saveCapturedAutofill(fallbackVault.id, "example.com", "user", "replacement")
                }
            }
        }

        assertCaptureRejected()
        assertTrue(passwordRepository.decryptedForVault(fallbackVault.id).isEmpty())

        val fallbackId = passwordRepository.save(null, fallbackVault.id, "Example", "user", "fallback-original",
            "https://example.com", emptyList(), "")
        assertCaptureRejected()
        assertEquals("fallback-original", passwordRepository.getDecrypted(fallbackId)?.password)
        assertEquals("other-original", passwordRepository.getDecrypted(otherId)?.password)
    }

    @Test fun lockedSessionRejectsAllPasswordRepositoryWrites() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val id = passwordRepository.save(
            id = null,
            vaultId = vault.id,
            title = "Example",
            username = "user",
            password = "password",
            url = "https://example.com",
            tags = emptyList(),
            note = ""
        )
        passwordRepository.deleteById(id)
        SessionManager.lock()

        val writes = listOf<suspend () -> Unit>(
            { passwordRepository.save(null, vault.id, "new", "user", "password", "", emptyList(), "") },
            { passwordRepository.deleteById(id) },
            { passwordRepository.deleteMany(listOf(id)) },
            { passwordRepository.setFavorite(id, true) },
            { passwordRepository.restore(id) },
            { passwordRepository.permanentlyDelete(id) },
            { passwordRepository.emptyTrash() },
            { passwordRepository.purgeExpiredTrash() },
            { passwordRepository.upsertFromAutofill(vault.id, "example.com", "user", "new") },
            { passwordRepository.saveCapturedAutofill(vault.id, "example.com", "user", "new") },
            { passwordRepository.importDecrypted(vault.id, emptyList()) }
        )
        writes.forEach { write ->
            assertThrows(IllegalStateException::class.java) { runBlocking { write() } }
        }
        assertEquals(1, passwordDao.getAllIncludingTrashedOnce().size)
    }

    @Test fun lockedSessionRejectsAllSensitiveReads() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val id = passwordRepository.save(
            id = null,
            vaultId = vault.id,
            title = "Example",
            username = "user",
            password = "password",
            url = "https://example.com",
            tags = emptyList(),
            note = "private"
        )
        val encrypted = requireNotNull(passwordDao.getById(id))
        val generation = SessionManager.requireActiveSession()
        SessionManager.lock()

        val reads = listOf<suspend () -> Unit>(
            { passwordRepository.getDecrypted(id) },
            { passwordRepository.decryptForActiveSession(encrypted) },
            { passwordRepository.history(id) },
            { passwordRepository.allDecryptedSkippingCorrupt() },
            { passwordRepository.healthSnapshot(generation) },
            { passwordRepository.decryptedForVault(vault.id) },
            { passwordRepository.autofillAccounts { true } },
            { vaultRepository.getById(vault.id) },
            { vaultRepository.allOnce() },
            { manager.buildEncryptedJsonBackup("backup-pass") }
        )
        reads.forEach { read ->
            assertThrows(IllegalStateException::class.java) { runBlocking { read() } }
        }
    }

    @Test fun legacyMetadataMigratesInPlaceBeforeStrictReads() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val id = "legacy-credential"
        passwordDao.insert(
            PasswordEntity(
                id = id,
                vaultId = vault.id,
                title = "旧标题",
                username = "old-user",
                encryptedPassword = CryptoManager.encryptString(SessionManager.requireKey(), "old-password"),
                url = "https://legacy.example",
                tags = "旧标签",
                encryptedNote = CryptoManager.encryptString(SessionManager.requireKey(), "old-note")
            )
        )

        passwordRepository.migrateLegacyEncryption()

        val stored = requireNotNull(passwordDao.getById(id))
        assertTrue(EncryptedField.isContextBound(stored.title))
        assertTrue(EncryptedField.isContextBound(stored.username))
        assertTrue(EncryptedField.isContextBound(stored.url))
        assertTrue(EncryptedField.isContextBound(stored.tags))
        assertTrue(EncryptedField.isContextBound(stored.encryptedPassword))
        assertTrue(EncryptedField.isContextBound(stored.encryptedNote))
        assertEquals("old-password", passwordRepository.getDecrypted(id)?.password)
        assertEquals("old-note", passwordRepository.getDecrypted(id)?.note)
    }

    @Test fun invalidCsvRowDoesNotDiscardValidNeighbour() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val csv = """
            name,url,username,password
            Invalid,https://invalid.example,,
            Valid,https://valid.example,user,secret
        """.trimIndent()

        val result = importCsvAndAcknowledge(csv, vault.id)

        assertEquals(1, result.imported)
        assertEquals(1, result.failed)
        assertEquals(0, result.skippedDuplicates)
        assertEquals(2, result.imported + result.skippedDuplicates + result.updated + result.failed)
        assertEquals(1, passwordDao.getPasswordsByVaultIdOnce(vault.id).size)
    }

    @Test fun repeatedDeleteDoesNotExtendRecycleBinRetention() = runBlocking {
        val vault = vaultRepository.create("个人", "lock")
        val id = passwordRepository.save(
            id = null,
            vaultId = vault.id,
            title = "Example",
            username = "user",
            password = "password",
            url = "https://example.com",
            tags = emptyList(),
            note = ""
        )

        passwordRepository.deleteById(id)
        val firstDeletedAt = requireNotNull(passwordDao.getById(id)).deletedAt
        passwordRepository.deleteById(id)

        assertEquals(firstDeletedAt, requireNotNull(passwordDao.getById(id)).deletedAt)
    }

    private class InMemoryVaultDao : VaultDao {
        private val rows = MutableStateFlow<List<VaultEntity>>(emptyList())

        override suspend fun touch(id: String, updatedAt: Long) {
            rows.value = rows.value.map { if (it.id == id) it.copy(updatedAt = updatedAt) else it }
        }

        override suspend fun insert(vault: VaultEntity) {
            rows.value = rows.value.filterNot { it.id == vault.id } + vault
        }

        override suspend fun update(vault: VaultEntity) = insert(vault)

        override suspend fun delete(vault: VaultEntity) {
            rows.value = rows.value.filterNot { it.id == vault.id }
        }

        override suspend fun getById(id: String): VaultEntity? = rows.value.firstOrNull { it.id == id }
        override fun getAllVaults(): Flow<List<VaultEntity>> = rows
        override suspend fun getAllVaultsOnce(): List<VaultEntity> = rows.value
        override suspend fun firstVault(): VaultEntity? = rows.value.firstOrNull()
        override suspend fun migrateNameIfUnchanged(
            id: String,
            oldName: String,
            newName: String
        ): Int = 0
    }

    private class InMemoryFolderDao : FolderDao {
        private val rows = MutableStateFlow<List<FolderEntity>>(emptyList())
        override fun observeByVault(vaultId: String) = rows.map { list -> list.filter { it.vaultId == vaultId } }
        override suspend fun byVault(vaultId: String) = rows.value.filter { it.vaultId == vaultId }
        override suspend fun allOnce() = rows.value
        override suspend fun find(vaultId: String, id: String) = rows.value.find { it.id == id && it.vaultId == vaultId }
        override suspend fun insert(row: FolderEntity) {
            check(rows.value.none { it.id == row.id })
            rows.value += row
        }
        override suspend fun rename(vaultId: String, id: String, name: String): Int {
            val old = find(vaultId, id) ?: return 0
            rows.value = rows.value.map { if (it.id == id) old.copy(encryptedName = name) else it }
            return 1
        }
        override suspend fun delete(vaultId: String, id: String): Int {
            val old = find(vaultId, id) ?: return 0
            rows.value -= old
            return 1
        }
    }

    private class InMemoryPasswordDao : PasswordDao {
        private val rows = MutableStateFlow<List<PasswordEntity>>(emptyList())
        private val history = MutableStateFlow<List<PasswordHistoryEntity>>(emptyList())

        override suspend fun insert(item: PasswordEntity) {
            rows.value = rows.value.filterNot { it.id == item.id } + item
        }

        override suspend fun insertAll(items: List<PasswordEntity>) {
            val ids = items.mapTo(hashSetOf()) { it.id }
            rows.value = rows.value.filterNot { it.id in ids } + items
        }

        override suspend fun update(item: PasswordEntity) = insert(item)

        // Moves require a real Room transaction. Covered in CredentialMoveTest.
        override suspend fun insertForMove(item: PasswordEntity) = error("Room required")
        override suspend fun assignFolder(id: String, vaultId: String, folderId: String?): Int = error("Room required")
        override suspend fun deleteMovedSource(id: String, vaultId: String): Int = error("Room required")

        override suspend fun permanentlyDeleteTrashed(id: String): Int {
            if (rows.value.none { it.id == id && it.deletedAt > 0L }) return 0
            rows.value = rows.value.filterNot { it.id == id }
            history.value = history.value.filterNot { it.passwordId == id }
            return 1
        }

        override suspend fun getById(id: String): PasswordEntity? = rows.value.firstOrNull { it.id == id }
        override fun observeById(id: String): Flow<PasswordEntity?> =
            rows.map { list -> list.firstOrNull { it.id == id } }

        override fun getPasswordsByVaultId(vaultId: String): Flow<List<PasswordEntity>> =
            rows.map { list ->
                list.filter { it.vaultId == vaultId && it.deletedAt == 0L }
                    .sortedByDescending { it.updatedAt }
            }

        override suspend fun getPasswordsByVaultIdOnce(vaultId: String): List<PasswordEntity> =
            rows.value.filter { it.vaultId == vaultId && it.deletedAt == 0L }

        override suspend fun getAllOnce(): List<PasswordEntity> =
            rows.value.filter { it.deletedAt == 0L }

        override fun observeTotpSources() = rows.map { list ->
            list.filter { it.deletedAt == 0L && it.encryptedCustomFields.isNotEmpty() }
                .map {
                    com.offlinevault.data.dao.TotpSourceRow(
                        it.id, it.vaultId, it.title, it.username, it.updatedAt, it.encryptedCustomFields
                    )
                }
        }

        override suspend fun getAllIncludingTrashedOnce(): List<PasswordEntity> = rows.value
        override fun observeTrashed(): Flow<List<PasswordEntity>> =
            rows.map { list -> list.filter { it.deletedAt > 0L } }

        override suspend fun softDelete(id: String, deletedAt: Long): Int {
            val target = rows.value.firstOrNull { it.id == id && it.deletedAt == 0L } ?: return 0
            rows.value = rows.value.map { if (it.id == id) target.copy(deletedAt = deletedAt) else it }
            return 1
        }

        override suspend fun softDeleteMany(ids: List<String>, deletedAt: Long): Int {
            val selected = rows.value
                .filter { it.id in ids && it.deletedAt == 0L }
                .mapTo(hashSetOf()) { it.id }
            rows.value = rows.value.map { if (it.id in selected) it.copy(deletedAt = deletedAt) else it }
            return selected.size
        }

        override suspend fun setFavorite(id: String, favorite: Boolean) {
            rows.value = rows.value.map { if (it.id == id) it.copy(favorite = favorite) else it }
        }

        override suspend fun restore(id: String) {
            rows.value = rows.value.map { if (it.id == id) it.copy(deletedAt = 0L) else it }
        }

        override suspend fun restoreTrashedBatch(ids: List<String>): Int {
            var count = 0
            rows.value = rows.value.map { row ->
                if (row.id in ids && row.deletedAt > 0L) {
                    count++
                    row.copy(deletedAt = 0L)
                } else row
            }
            return count
        }

        override suspend fun purgeTrashedOlderThan(cutoff: Long) {
            rows.value = rows.value.filterNot { it.deletedAt > 0L && it.deletedAt < cutoff }
        }

        override suspend fun emptyTrash() {
            rows.value = rows.value.filterNot { it.deletedAt > 0L }
        }

        override suspend fun insertHistory(entry: PasswordHistoryEntity) {
            history.value = history.value + entry
        }

        override suspend fun migrateHistoryEncryptionIfUnchanged(
            id: String,
            oldEncryptedPassword: String,
            newEncryptedPassword: String
        ): Int {
            val existing = history.value.firstOrNull {
                it.id == id && it.encryptedPassword == oldEncryptedPassword
            } ?: return 0
            history.value = history.value.map {
                if (it.id == existing.id) it.copy(encryptedPassword = newEncryptedPassword) else it
            }
            return 1
        }

        override fun historyCount(passwordId: String): Flow<Int> =
            history.map { list -> list.count { it.passwordId == passwordId } }

        override suspend fun historyForOnce(passwordId: String): List<PasswordHistoryEntity> =
            allHistoryOnce().filter { it.passwordId == passwordId }

        override suspend fun allHistoryOnce(): List<PasswordHistoryEntity> =
            history.value.asReversed().sortedByDescending { it.changedAt }

        override suspend fun deleteHistoryVersions(passwordId: String, historyIds: List<String>) {
            history.value = history.value.filterNot { it.passwordId == passwordId && it.id in historyIds }
        }

        override suspend fun pruneHistory(passwordId: String, keep: Int) {
            val retained = historyForOnce(passwordId)
                .take(keep)
                .mapTo(hashSetOf()) { it.id }
            history.value = history.value.filter { it.passwordId != passwordId || it.id in retained }
        }

        override suspend fun migrateEncryptionIfUnchanged(
            id: String,
            oldTitle: String,
            oldUsername: String,
            oldPassword: String,
            oldUrl: String,
            oldTags: String,
            oldNote: String,
            newTitle: String,
            newUsername: String,
            newPassword: String,
            newUrl: String,
            newTags: String,
            newNote: String
        ): Int {
            val existing = rows.value.firstOrNull {
                it.id == id &&
                    it.title == oldTitle &&
                    it.username == oldUsername &&
                    it.encryptedPassword == oldPassword &&
                    it.url == oldUrl &&
                    it.tags == oldTags &&
                    it.encryptedNote == oldNote
            } ?: return 0
            rows.value = rows.value.map {
                if (it.id == existing.id) {
                    it.copy(
                        title = newTitle,
                        username = newUsername,
                        encryptedPassword = newPassword,
                        url = newUrl,
                        tags = newTags,
                        encryptedNote = newNote
                    )
                } else {
                    it
                }
            }
            return 1
        }
    }
}

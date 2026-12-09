package com.offlinevault.data.backup

/** Plain transfer objects used for JSON backup serialization (via Gson). */
data class BackupVault(
    val id: String,
    val name: String,
    val icon: String
)

data class BackupFolder(val id: String, val vaultId: String, val name: String)

data class BackupItem(
    val vaultId: String,
    val title: String,
    val username: String,
    val password: String,
    val url: String,
    val tags: List<String>,
    val note: String,
    // Default keeps older backups (which lack this field) importable.
    val favorite: Boolean = false,
    val customFields: List<com.offlinevault.data.model.CustomField>? = null,
    // Old backups have no history to restore. This field is only written inside authenticated JSON.
    val history: List<BackupPasswordVersion>? = null,
    val folderId: String? = null
)

class BackupPasswordVersion(val password: String, val changedAt: Long)

data class BackupData(
    val vaults: List<BackupVault>,
    val items: List<BackupItem>,
    val folders: List<BackupFolder>? = null
)

/** On-disk wrapper for an ENCRYPTED JSON backup. [data] is Base64(IV || ciphertext). */
data class EncryptedBackup(
    val format: String = "offline-vault-backup",
    val version: Int = 1,
    val encrypted: Boolean = true,
    val salt: String = "",
    val data: String = "",
    /** PBKDF2 iterations used to derive the backup key. 0/absent => legacy backup. */
    val iterations: Int = 0,
    /** KDF algorithm identifier. Empty means the legacy PBKDF2-HMAC-SHA256 format. */
    val kdfVersion: String = "",
    /** Legacy v1 checksum, read-only compatibility. New backups rely on GCM authentication. */
    val integrityHash: String = ""
)

enum class ImportConflictStrategy {
    SKIP,
    OVERWRITE,
    KEEP_BOTH
}

/** Counts in authenticated, valid rows. No passwords, seeds or account identifiers. */
data class BackupPreflight(
    val version: Int,
    val vaultCount: Int,
    val historyCount: Int,
    val totpCount: Int,
    val customFieldCount: Int,
    val newVaultCount: Int = 0,
    val folderCount: Int = 0,
    val newFolderCount: Int = 0
)

internal class UnsupportedBackupVersionException :
    IllegalArgumentException("不支持此备份版本，请使用兼容版本导入")

data class ImportPreview(
    val formatLabel: String,
    val targetLabel: String,
    val totalItems: Int,
    val newItems: Int,
    val duplicateItems: Int,
    val invalidItems: Int,
    val sampleTitles: List<String>,
    val warnings: List<String> = emptyList(),
    val backup: BackupPreflight? = null
) {
    val canConfirm: Boolean
        get() = totalItems > invalidItems ||
            (totalItems == 0 && backup?.let { it.newVaultCount + it.newFolderCount > 0 } == true)
}

/** Result of importing a Chrome CSV / JSON file. */
data class ImportResult(
    val imported: Int,
    val skippedDuplicates: Int,
    val failed: Int,
    val errors: List<String>,
    val updated: Int = 0,
    val createdVaults: Int = 0,
    val createdFolders: Int = 0,
    /** Opaque local review identifier. Not part of any backup format. */
    internal val commitReceipt: String? = null
)

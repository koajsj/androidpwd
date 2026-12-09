package com.offlinevault.data.repository

import com.offlinevault.data.model.CustomFieldCodec
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.model.PasswordHistoryEntity
import com.offlinevault.security.EncryptedField
import java.util.UUID

/** Existing credential formats bind ordinary fields to ID; a new ID gives each moved field new AAD. */
internal fun relocateEncryptedCredential(
    source: PasswordEntity,
    targetVaultId: String,
    targetFolderId: String?,
    targetId: String = UUID.randomUUID().toString()
): PasswordEntity {
    require(source.id != targetId && source.vaultId != targetVaultId && source.deletedAt == 0L)
    fun rebindMetadata(value: String, field: String): String = EncryptedField.encrypt(
        EncryptedField.decrypt(value, EncryptedField.credentialContext(source.id, field)),
        EncryptedField.credentialContext(targetId, field)
    )
    fun rebindSecret(value: String, field: String): String = EncryptedField.encryptSecret(
        EncryptedField.decryptSecret(value, EncryptedField.credentialContext(source.id, field)),
        EncryptedField.credentialContext(targetId, field)
    )
    val customFields = if (source.encryptedCustomFields.isEmpty()) "" else {
        val payload = EncryptedField.decryptSecret(
            source.encryptedCustomFields, EncryptedField.customFieldsContext(source.id, source.vaultId)
        )
        CustomFieldCodec.decode(payload) // Reject malformed data instead of moving an unreadable entry.
        EncryptedField.encryptSecret(payload, EncryptedField.customFieldsContext(targetId, targetVaultId))
    }
    return source.copy(
        id = targetId,
        vaultId = targetVaultId,
        folderId = targetFolderId,
        title = rebindMetadata(source.title, "title"),
        username = rebindMetadata(source.username, "username"),
        url = rebindMetadata(source.url, "url"),
        tags = rebindMetadata(source.tags, "tags"),
        encryptedPassword = rebindSecret(source.encryptedPassword, "password"),
        encryptedNote = source.encryptedNote.takeIf(String::isNotEmpty)?.let { rebindSecret(it, "note") }.orEmpty(),
        encryptedCustomFields = customFields
    )
}

internal fun relocateHistory(
    version: PasswordHistoryEntity,
    source: PasswordEntity,
    target: PasswordEntity,
    targetHistoryId: String = UUID.randomUUID().toString()
): PasswordHistoryEntity {
    require(version.passwordId == source.id && source.id != target.id && version.id != targetHistoryId)
    val value = EncryptedField.decryptHistorySecret(version.encryptedPassword, source.vaultId, source.id, version.id)
    return version.copy(
        id = targetHistoryId,
        passwordId = target.id,
        encryptedPassword = EncryptedField.encryptHistorySecret(value, target.vaultId, target.id, targetHistoryId)
    )
}

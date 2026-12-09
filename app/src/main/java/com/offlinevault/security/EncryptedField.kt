package com.offlinevault.security

/**
 * Versioned field encryption for database values.
 *
 * v1 authenticated only the ciphertext. v2 additionally binds it to a stable record/field context
 * through AES-GCM AAD, preventing valid ciphertext from being moved between fields or records.
 */
object EncryptedField {
    internal fun credentialContext(id: String, field: String): String = "credential:$id:$field"

    internal fun folderNameContext(vaultId: String, folderId: String): String =
        "folder-name:${vaultId.length}:$vaultId:${folderId.length}:$folderId"

    /** Length-prefix IDs so imported identifiers cannot create an ambiguous AAD context. */
    fun customFieldsContext(credentialId: String, vaultId: String): String =
        "credential-custom:${vaultId.length}:$vaultId:${credentialId.length}:$credentialId"
    private const val PREFIX_V1 = "enc:v1:"
    private const val PREFIX_V2 = "enc:v2:"
    // History evolved from live credential ciphertext, to per-row v3, to vault-scoped v4.
    private const val PREFIX_V3_HISTORY = "enc:v3:"
    private const val PREFIX_V4_HISTORY = "enc:v4:"
    private const val AAD_DOMAIN = "offline-vault-field:"

    fun isContextBound(value: String): Boolean = value.startsWith(PREFIX_V2)

    /** True when a metadata value still needs the unlock-time legacy migration. */
    fun requiresMetadataMigration(value: String): Boolean = !isContextBound(value)

    /** Encrypts a caller-supplied plaintext value into the current context-bound format. */
    fun encrypt(value: String, context: String): String {
        return PREFIX_V2 + CryptoManager.encryptString(
            SessionManager.requireKey(),
            value,
            aad(context)
        )
    }

    /** Upgrades a stored plaintext/v1 metadata value without double-encrypting current v2 data. */
    fun migrate(value: String, context: String): String {
        if (isContextBound(value)) return value
        val plaintext = if (value.startsWith(PREFIX_V1)) {
            CryptoManager.decryptString(SessionManager.requireKey(), value.removePrefix(PREFIX_V1))
        } else {
            value
        }
        return encrypt(plaintext, context)
    }

    /**
     * Decrypts metadata written by a released encryption format. Plaintext metadata is deliberately
     * not accepted here: only [migrate] may read it, so a failed legacy migration cannot become a
     * permanent silent plaintext compatibility mode.
     */
    fun decrypt(value: String, context: String): String = when {
        value.startsWith(PREFIX_V2) ->
            CryptoManager.decryptString(
                SessionManager.requireKey(),
                value.removePrefix(PREFIX_V2),
                aad(context)
            )
        value.startsWith(PREFIX_V1) ->
            CryptoManager.decryptString(SessionManager.requireKey(), value.removePrefix(PREFIX_V1))
        else -> throw VaultDataCorruptionException("Unencrypted metadata requires migration")
    }

    /** Encrypts a password/note field. Unlike metadata, plaintext is never accepted on decrypt. */
    fun encryptSecret(value: String, context: String): String =
        PREFIX_V2 + CryptoManager.encryptString(SessionManager.requireKey(), value, aad(context))

    /** Reads current context-bound secrets and the unprefixed AES-GCM format used by older builds. */
    fun decryptSecret(value: String, context: String): String =
        if (value.startsWith(PREFIX_V2)) {
            CryptoManager.decryptString(
                SessionManager.requireKey(),
                value.removePrefix(PREFIX_V2),
                aad(context)
            )
        } else {
            CryptoManager.decryptString(SessionManager.requireKey(), value)
        }

    fun migrateSecret(value: String, context: String): String =
        if (isContextBound(value)) value else encryptSecret(decryptSecret(value, context), context)

    /**
     * Password history is a separate record from the current credential. Keep its envelope
     * versioned so older envelopes can still be authenticated without rewriting existing v3 rows.
     */
    fun encryptHistorySecret(value: String, vaultId: String, credentialId: String, historyId: String): String =
        PREFIX_V4_HISTORY + CryptoManager.encryptString(
            SessionManager.requireKey(),
            value,
            aad(historyContext(vaultId, credentialId, historyId))
        )

    fun decryptHistorySecret(value: String, vaultId: String, credentialId: String, historyId: String): String = when {
        value.startsWith(PREFIX_V4_HISTORY) ->
            CryptoManager.decryptString(
                SessionManager.requireKey(),
                value.removePrefix(PREFIX_V4_HISTORY),
                aad(historyContext(vaultId, credentialId, historyId))
            )
        value.startsWith(PREFIX_V3_HISTORY) ->
            CryptoManager.decryptString(
                SessionManager.requireKey(),
                value.removePrefix(PREFIX_V3_HISTORY),
                aad(legacyHistoryContext(credentialId, historyId))
            )
        // Legacy values copied the live credential ciphertext. A failed v3/v4 tag never falls back.
        else ->
            decryptSecret(value, "credential:$credentialId:password")
    }

    /** Retain the pre-existing v1/v2 migration; never rewrite already-bound history on unlock. */
    fun migrateLegacyHistorySecret(value: String, credentialId: String, historyId: String): String =
        if (value.startsWith(PREFIX_V3_HISTORY) || value.startsWith(PREFIX_V4_HISTORY)) value else
            PREFIX_V3_HISTORY + CryptoManager.encryptString(
                SessionManager.requireKey(),
                decryptSecret(value, "credential:$credentialId:password"),
                aad(legacyHistoryContext(credentialId, historyId))
            )

    private fun aad(context: String): String {
        require(context.isNotBlank()) { "Encrypted field context is required" }
        require(context.length <= 512) { "Encrypted field context is too large" }
        return AAD_DOMAIN + context
    }

    private fun historyContext(vaultId: String, credentialId: String, historyId: String): String =
        "history-v4:${vaultId.length}:$vaultId:${credentialId.length}:$credentialId:${historyId.length}:$historyId"

    private fun legacyHistoryContext(credentialId: String, historyId: String): String =
        "history:$historyId:credential:$credentialId:password"
}

class VaultDataCorruptionException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

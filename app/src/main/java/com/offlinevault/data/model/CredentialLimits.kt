package com.offlinevault.data.model

/** The bounds already supported by the backup formats also apply to new writes. */
internal object CredentialLimits {
    const val MAX_PASSWORD_CHARS = 32 * 1024
    private const val MAX_TITLE_CHARS = 512
    private const val MAX_USERNAME_CHARS = 1_024
    private const val MAX_URL_CHARS = 4 * 1_024
    private const val MAX_NOTE_CHARS = 128 * 1_024
    private const val MAX_TAGS = 100
    private const val MAX_TAG_CHARS = 256

    fun acceptsTags(tags: List<String>): Boolean =
        tags.size <= MAX_TAGS && tags.all { it.length <= MAX_TAG_CHARS }

    fun accepts(
        title: String, username: String, password: String, url: String, tags: List<String>, note: String
    ): Boolean =
        title.length <= MAX_TITLE_CHARS &&
            username.length <= MAX_USERNAME_CHARS &&
            password.length <= MAX_PASSWORD_CHARS &&
            url.length <= MAX_URL_CHARS &&
            note.length <= MAX_NOTE_CHARS &&
            acceptsTags(tags)
}

internal class CredentialLimitException : IllegalArgumentException("Credential fields exceed supported limits")

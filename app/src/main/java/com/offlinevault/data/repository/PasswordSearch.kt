package com.offlinevault.data.repository

import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext

/** Only metadata that the unlocked credential list already displays. */
internal data class PasswordSearchRow(
    val id: String,
    val vaultId: String,
    val title: String,
    val username: String,
    val url: String,
    val tags: List<String>,
    val favorite: Boolean = false,
    val createdAt: Long = 0L,
    val updatedAt: Long = 0L
) {
    override fun toString(): String = "PasswordSearchRow"
}

internal class PasswordSearchSnapshot(val rows: List<PasswordSearchRow>, val unreadableCount: Int)

internal data class PasswordSearchRef(val id: String, val vaultId: String) {
    override fun toString(): String = "PasswordSearchRef"
}

internal enum class PasswordSearchCollection { ALL, FAVORITES, RECENTLY_ADDED, RECENTLY_UPDATED }

internal class PasswordSearchMatches(val rows: List<PasswordSearchRow>, val matchCount: Int)

internal const val PASSWORD_SEARCH_INPUT_LIMIT = 256
internal const val PASSWORD_SEARCH_MAX_RESULTS = 500
internal const val PASSWORD_MOVE_LIMIT = 500
private const val RECENT_WINDOW_MILLIS = 30L * 86_400_000
private val searchWhitespace = Regex("\\s+")

internal fun passwordSearchTerms(query: String): List<String> =
    query.take(PASSWORD_SEARCH_INPUT_LIMIT).trim().split(searchWhitespace).filter(String::isNotEmpty)

/**
 * Scope is resolved at the repository query. This filters the already-decrypted, non-secret
 * metadata without creating further plaintext copies of fields or repeatedly opening Room.
 */
internal suspend fun filterSearchRows(
    rows: List<PasswordSearchRow>,
    query: String,
    tag: String,
    collection: PasswordSearchCollection = PasswordSearchCollection.ALL,
    now: Long = System.currentTimeMillis()
): PasswordSearchMatches {
    val terms = passwordSearchTerms(query)
    val wantedTag = tag.take(PASSWORD_SEARCH_INPUT_LIMIT).trim()
    val recentCutoff = (now - RECENT_WINDOW_MILLIS).coerceAtLeast(1L)
    val matches = ArrayList<PasswordSearchRow>(minOf(rows.size, PASSWORD_SEARCH_MAX_RESULTS))
    var matchCount = 0
    for (row in rows) {
        coroutineContext.ensureActive()
        if (wantedTag.isNotEmpty() && row.tags.none { it.equals(wantedTag, ignoreCase = true) }) continue
        val belongs = when (collection) {
            PasswordSearchCollection.ALL -> true
            PasswordSearchCollection.FAVORITES -> row.favorite
            PasswordSearchCollection.RECENTLY_ADDED -> row.createdAt in recentCutoff..now
            PasswordSearchCollection.RECENTLY_UPDATED -> row.updatedAt in recentCutoff..now
        }
        if (!belongs) continue
        if (terms.all { term ->
                row.title.contains(term, ignoreCase = true) || row.username.contains(term, ignoreCase = true) ||
                    row.url.contains(term, ignoreCase = true) || row.tags.any { it.contains(term, ignoreCase = true) }
            }) {
            matchCount++
            if (matches.size < PASSWORD_SEARCH_MAX_RESULTS) matches.add(row)
        }
    }
    return PasswordSearchMatches(matches, matchCount)
}

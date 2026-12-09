package com.offlinevault.data.repository

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordSearchTest {
    @Test
    fun allTermsCanMatchAcrossFieldsAndTagFilterIsExact() = runBlocking {
        val rows = listOf(
            row("one", "personal", "Example", "安娜", "example.test", listOf("Work")),
            row("two", "work", "Example", "安娜", "example.test", listOf("Workshop")),
            row("three", "work", "Example", "安娜", "different.test", listOf("Work"))
        )
        val result = filterSearchRows(rows, " 安娜  Example.TEST ", " work ")
        assertEquals(1, result.matchCount)
        assertEquals(listOf("one"), result.rows.map { it.id })
        assertTrue(filterSearchRows(rows, "Example.test missing", "").rows.isEmpty())
    }

    @Test
    fun browseIsBoundedButStillReportsTheNumberOfMatches() = runBlocking {
        val rows = List(510) { i -> row("id-$i", "vault", "Synthetic", "", "", emptyList()) }
        val result = filterSearchRows(rows, "", "")
        assertEquals(510, result.matchCount)
        assertEquals(500, result.rows.size)
        assertEquals("id-0", result.rows.first().id)
        assertEquals("id-499", result.rows.last().id)
    }

    @Test
    fun builtInCollectionsUseIndependentFieldsAndRejectUnknownOrFutureDates() = runBlocking {
        val now = 3_000_000_000L
        val first = row("added", "vault", "", "", "", emptyList()).copy(createdAt = now)
        val second = row("updated", "vault", "", "", "", emptyList()).copy(updatedAt = now, favorite = true)
        val future = second.copy(id = "future", updatedAt = now + 1, favorite = false)
        val rows = listOf(first, second, future)
        suspend fun found(collection: PasswordSearchCollection) =
            filterSearchRows(rows, "", "", collection, now).rows.map { it.id }
        assertEquals(listOf("added"), found(PasswordSearchCollection.RECENTLY_ADDED))
        assertEquals(listOf("updated"), found(PasswordSearchCollection.RECENTLY_UPDATED))
        assertEquals(listOf("updated"), found(PasswordSearchCollection.FAVORITES))
    }

    @Test
    fun debugOutputDoesNotExposeMetadata() {
        val entry = row("private-id", "private-vault", "Confidential title",
            "private-account", "private.example", listOf("private-tag"))
        assertEquals("PasswordSearchRow", entry.toString())
    }

    private fun row(id: String, vaultId: String, title: String, username: String, url: String, tags: List<String>) =
        PasswordSearchRow(id, vaultId, title, username, url, tags)
}

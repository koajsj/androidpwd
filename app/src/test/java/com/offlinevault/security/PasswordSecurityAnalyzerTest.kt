package com.offlinevault.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordSecurityAnalyzerTest {

    private val now = 1_800_000_000_000L

    @Test
    fun healthyUniqueCredentials_receiveFullScore() {
        val report = PasswordSecurityAnalyzer.analyze(
            listOf(
                candidate("one", "first"),
                candidate("two", "second")
            ),
            now
        )

        assertEquals(100, report.score)
        assertEquals(SecurityScoreComponents(100, 100, 100), report.components)
        assertEquals(SecurityLevel.LOW, report.level)
        assertTrue(report.risks.isEmpty())
    }

    @Test
    fun weakReusedAndStaleCredentials_areReportedWithoutPasswordMaterial() {
        val old = now - 366L * 24 * 60 * 60 * 1_000L
        val report = PasswordSecurityAnalyzer.analyze(
            listOf(
                PasswordSecurityCandidate("one", 5, "same", 6, 1, true, old),
                PasswordSecurityCandidate("two", 5, "same", 6, 1, true, old)
            ),
            now
        )

        assertEquals(SecurityLevel.CRITICAL, report.level)
        assertEquals(setOf("one", "two"), report.weakCredentialIds)
        assertEquals(setOf("one", "two"), report.reusedCredentialIds)
        assertEquals(mapOf("one" to 2, "two" to 2), report.reuseGroupSizes)
        assertEquals(setOf("one", "two"), report.staleCredentialIds)
        assertEquals(2, report.risks.size)
    }

    @Test fun ageAloneDoesNotReduceScoreOrCreateARisk() {
        val fresh = candidate("one", "unique")
        val old = fresh.copy(updatedAt = now - 1000L * 24 * 60 * 60 * 1000)
        val current = PasswordSecurityAnalyzer.analyze(listOf(fresh), now)
        val historical = PasswordSecurityAnalyzer.analyze(listOf(old), now)
        assertEquals(current.score, historical.score)
        assertTrue(historical.risks.isEmpty())
        assertEquals(setOf("one"), historical.staleCredentialIds)
    }

    @Test
    fun emptyPassword_isNeverTreatedAsUniqueOrHealthy() {
        val report = PasswordSecurityAnalyzer.analyze(
            listOf(
                PasswordSecurityCandidate("empty", 0, null, 0, 0, false, now)
            ),
            now
        )

        assertEquals(setOf("empty"), report.weakCredentialIds)
        assertEquals(WeakPasswordReason.EMPTY, report.weakReasons["empty"])
        assertEquals(SecurityScoreComponents(0, 0, 0), report.components)
        assertEquals(0, report.score)
    }

    @Test
    fun weakReasonsDistinguishShortCommonAndOtherLowStrengthPasswords() {
        val report = PasswordSecurityAnalyzer.analyze(
            listOf(
                candidate("short", "one").copy(strengthScore = 65, passwordLength = 7),
                candidate("common", "two").copy(strengthScore = 5, isCommonWeakPassword = true),
                candidate("weak", "three").copy(strengthScore = 32)
            ),
            now
        )
        assertEquals(
            mapOf(
                "short" to WeakPasswordReason.SHORT,
                "common" to WeakPasswordReason.COMMON,
                "weak" to WeakPasswordReason.LOW_STRENGTH
            ),
            report.weakReasons
        )
        assertEquals((report.components.length * 30 + report.components.complexity * 30 +
            report.components.uniqueness * 20) / 80, report.score)
    }

    private fun candidate(id: String, fingerprint: String) = PasswordSecurityCandidate(
        id = id,
        strengthScore = 90,
        passwordFingerprint = fingerprint,
        passwordLength = 16,
        characterClasses = 4,
        isCommonWeakPassword = false,
        updatedAt = now
    )
}

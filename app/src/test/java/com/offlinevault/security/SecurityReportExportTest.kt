package com.offlinevault.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityReportExportTest {
    private val report = SecurityReport.empty().copy(
        totalCredentials = 3,
        weakCredentialIds = setOf("private-weak-id", "private-shared-id"),
        reusedCredentialIds = setOf("private-reused-id", "private-shared-id")
    )

    @Test fun exportUsesOnlyCountsAndDoesNotDoubleCountSharedFindings() {
        val export = requireNotNull(SecurityReportExport.create(
            report = report,
            unreadableCredentials = 0,
            totpConfigured = 1,
            unreadableCustomFields = 0,
            recoveryConfigured = true,
            backupWritten = null,
            initiallyFlagged = setOf("private-resolved-id", "private-shared-id")
        ))
        val json = export.toJson()
        assertTrue(json.contains("\"credentialCount\":3"))
        assertTrue(json.contains("\"riskCount\":3"))
        assertTrue(json.contains("\"initialRiskCount\":2"))
        assertTrue(json.contains("\"noLongerFlaggedCount\":1"))
        assertTrue(json.contains("\"totpConfiguredCount\":1"))
        assertTrue(json.contains("\"recoveryConfigured\":true"))
        assertTrue(json.contains("\"backupWritten\":null"))
        assertTrue(json.contains("\"replace_weak_passwords\", \"use_unique_passwords\""))
        assertFalse(json.contains("private-"))
    }

    @Test fun eitherIncompleteScanBlocksExport() {
        for ((credentials, fields) in listOf(1 to 0, 0 to 1)) {
            assertNull(SecurityReportExport.create(report, credentials, 0, fields, null, null, null))
        }
    }
}

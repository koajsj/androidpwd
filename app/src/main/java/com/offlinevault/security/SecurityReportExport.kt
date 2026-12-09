package com.offlinevault.security

/** Export boundary: all inputs that can identify an account are reduced to counts here. */
internal class SecurityReportExport private constructor(
    private val credentialCount: Int,
    private val weakCount: Int,
    private val reusedCount: Int,
    private val riskCount: Int,
    private val totpConfiguredCount: Int,
    private val recoveryConfigured: Boolean?,
    private val backupWritten: Boolean?,
    private val initialRiskCount: Int?,
    private val noLongerFlaggedCount: Int?
) {
    // Every value is a primitive or a fixed recommendation code. No user-controlled text enters the JSON.
    fun toJson(): String {
        val recommendations = buildList {
            if (weakCount > 0) add("replace_weak_passwords")
            if (reusedCount > 0) add("use_unique_passwords")
            if (recoveryConfigured == false) add("configure_mnemonic_recovery")
            if (backupWritten == false) add("create_encrypted_backup")
            if (backupWritten == true) add("check_backup_restore")
        }.joinToString(prefix = "[", postfix = "]") { "\"$it\"" }
        return """{"format":"offline-vault-security-report","version":1,"credentialCount":$credentialCount,"weakCount":$weakCount,"reusedCount":$reusedCount,"riskCount":$riskCount,"totpConfiguredCount":$totpConfiguredCount,"recoveryConfigured":$recoveryConfigured,"backupWritten":$backupWritten,"initialRiskCount":$initialRiskCount,"noLongerFlaggedCount":$noLongerFlaggedCount,"recommendations":$recommendations}"""
    }

    companion object {
        fun create(
            report: SecurityReport,
            unreadableCredentials: Int,
            totpConfigured: Int,
            unreadableCustomFields: Int,
            recoveryConfigured: Boolean?,
            backupWritten: Boolean?,
            initiallyFlagged: Set<String>?
        ): SecurityReportExport? {
            if (unreadableCredentials != 0 || unreadableCustomFields != 0) return null
            val flagged = report.weakCredentialIds + report.reusedCredentialIds
            return SecurityReportExport(
                credentialCount = report.totalCredentials,
                weakCount = report.weakCredentialIds.size,
                reusedCount = report.reusedCredentialIds.size,
                riskCount = flagged.size,
                totpConfiguredCount = totpConfigured,
                recoveryConfigured = recoveryConfigured,
                backupWritten = backupWritten,
                initialRiskCount = initiallyFlagged?.size,
                noLongerFlaggedCount = initiallyFlagged?.count { it !in flagged }
            )
        }
    }
}

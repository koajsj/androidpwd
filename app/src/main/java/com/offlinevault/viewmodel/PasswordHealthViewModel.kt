package com.offlinevault.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.security.PasswordSecurityAnalyzer
import com.offlinevault.security.SecurityReport
import com.offlinevault.security.SecurityReportExport
import com.offlinevault.security.SessionManager
import com.offlinevault.data.preferences.SecurityPreferences
import com.offlinevault.security.CredentialType
import com.offlinevault.security.VaultLockedException
import com.offlinevault.security.WeakPasswordReason
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Computes an offline "password health" report: weak, reused and stale credentials. Results are
 * reduced to metadata, aggregate counts and reasons. Passwords and fingerprints never enter UI state.
 */
class PasswordHealthViewModel(
    private val passwordRepository: PasswordRepository,
    prefs: SecurityPreferences
) : ViewModel() {
    data class RecoveryStatus(
        val mnemonic: Boolean,
        val legacyAnswerPending: Boolean?,
        val lastBackupAt: Long?,
        val credentialType: CredentialType,
        val biometricEnabled: Boolean,
        val historyKeep: Int?
    )

    private val recoverySettings = combine(
        prefs.mnemonicEnabledFlow,
        prefs.legacyAnswerPendingFlow,
        prefs.lastBackupWrittenAtFlow,
        prefs.credentialTypeFlow,
        prefs.biometricEnabledFlow
    ) { words, legacy, backup, type, biometric ->
        RecoveryStatus(words, legacy, backup, CredentialType.fromKey(type), biometric, historyKeep = null)
    }
    val recoveryStatus: StateFlow<RecoveryStatus?> = combine(
        recoverySettings, prefs.passwordHistoryKeepFlow
    ) { settings, keep -> settings.copy(historyKeep = keep) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    data class HealthEntry(
        val id: String,
        val title: String,
        val username: String,
        val weakReason: WeakPasswordReason?,
        val reuseGroupSize: Int?,
        val stale: Boolean
    )

    data class HealthReport(
        val security: SecurityReport,
        val entries: List<HealthEntry>,
        val unreadableCredentials: Int,
        val totpConfiguredCredentials: Int,
        val unreadableCustomFields: Int
    ) {
        val total: Int get() = security.totalCredentials
        val isComplete: Boolean get() = unreadableCredentials == 0 && unreadableCustomFields == 0
    }

    data class UiState(
        val generation: Long? = null,
        val loading: Boolean = true,
        val error: Boolean = false,
        val report: HealthReport? = null,
        val initialRiskIds: Set<String>? = null
    )

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()
    private var loadJob: Job? = null

    init {
        viewModelScope.launch {
            SessionManager.activeGeneration.collect { generation ->
                if (_state.value.generation != generation) {
                    loadJob?.cancel()
                    _state.value = UiState()
                }
            }
        }
    }

    fun load() {
        val generation = try {
            SessionManager.requireActiveSession()
        } catch (_: VaultLockedException) {
            return
        }
        val previous = _state.value
        if (loadJob?.isActive == true && previous.generation == generation) return
        loadJob?.cancel()
        try {
            SessionManager.withActiveSessionNow(generation) {
                _state.value = if (previous.generation == generation) previous.copy(loading = true, error = false)
                else UiState(generation = generation)
            }
        } catch (_: VaultLockedException) {
            return
        }
        loadJob = viewModelScope.launch {
            try {
                val report = withContext(Dispatchers.Default) { buildReport(generation) }
                SessionManager.withActiveSessionNow(generation) {
                    val initial = _state.value.initialRiskIds ?: if (report.unreadableCredentials == 0) {
                        report.security.weakCredentialIds + report.security.reusedCredentialIds
                    } else null
                    _state.value = UiState(generation, loading = false, report = report, initialRiskIds = initial)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: VaultLockedException) {
                // The generation collector clears stale state; a lock is not a data error.
            } catch (_: Exception) {
                try {
                    SessionManager.withActiveSessionNow(generation) {
                        _state.value = _state.value.copy(loading = false, error = true, report = null)
                    }
                } catch (_: VaultLockedException) {
                    // Do not publish an earlier session's error after locking.
                }
            }
        }
    }

    internal fun captureReportExport(expectedGeneration: Long): SecurityReportExport? = try {
        SessionManager.withActiveSessionNow(expectedGeneration) {
            val current = state.value
            val report = current.report
            if (current.generation != expectedGeneration || current.loading || current.error || report == null) {
                return@withActiveSessionNow null
            }
            val settings = recoveryStatus.value
            SecurityReportExport.create(
                report = report.security,
                unreadableCredentials = report.unreadableCredentials,
                totpConfigured = report.totpConfiguredCredentials,
                unreadableCustomFields = report.unreadableCustomFields,
                recoveryConfigured = settings?.takeIf { it.legacyAnswerPending != null }?.mnemonic,
                backupWritten = settings?.lastBackupAt?.let { it > 0L },
                initiallyFlagged = current.initialRiskIds
            )
        }
    } catch (_: VaultLockedException) {
        null
    }

    private suspend fun buildReport(generation: Long): HealthReport {
        val snapshot = passwordRepository.healthSnapshot(generation)
        val report = PasswordSecurityAnalyzer.analyze(snapshot.candidates.map { it.toSecurityCandidate() })
        val entries = snapshot.candidates.mapNotNull { candidate ->
            val weakReason = report.weakReasons[candidate.id]
            val reuseGroupSize = report.reuseGroupSizes[candidate.id]
            val stale = candidate.id in report.staleCredentialIds
            if (weakReason == null && reuseGroupSize == null && !stale) null
            else HealthEntry(candidate.id, candidate.title, candidate.username, weakReason, reuseGroupSize, stale)
        }
        return HealthReport(
            security = report,
            entries = entries,
            unreadableCredentials = snapshot.unreadableCredentials,
            totpConfiguredCredentials = snapshot.totpConfiguredCredentials,
            unreadableCustomFields = snapshot.unreadableCustomFields
        )
    }
}

package com.offlinevault

import android.app.Application
import android.widget.Toast
import com.offlinevault.autofill.PendingAutofillSave
import com.offlinevault.autofill.PendingAutofillSave.SaveReceipt.Status
import com.offlinevault.data.repository.AmbiguousAutofillCredentialException
import com.offlinevault.data.repository.AutofillUpdateNotConfirmedException
import com.offlinevault.security.SessionManager
import com.offlinevault.data.repository.DatabaseWriteGate
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import androidx.room.withTransaction
import com.offlinevault.utils.ClipboardHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

class OfflineVaultApp : Application() {

    private val applicationScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val autofillSaveMutex = Mutex()
    private val autofillReady = MutableStateFlow<Long?>(null)
    internal val autofillReadyGeneration = autofillReady.asStateFlow()

    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        // Re-arm a best-effort clipboard expiry if Android reclaimed the process before its
        // in-memory timer ran. Only a random marker and deadline are persisted, never the secret.
        ClipboardHelper.restorePendingSensitiveClear(this)
        applicationScope.launch {
            SessionManager.activeGeneration.collectLatest { generation ->
                autofillReady.value = null
                if (generation == null) return@collectLatest
                var recoveryMaterialMigrationFailed = false
                withContext(Dispatchers.IO) {
                    try {
                        // Remove the legacy non-biometric device envelope while its key is still
                        // available. A future Keystore reset must not invalidate master-password
                        // or mnemonic recovery of the vault.
                        container.keyManager.migrateLegacyDeviceWrappedMaterial()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        // The current master-password session remains usable. Make the recovery
                        // degradation visible below rather than silently claiming it is healthy.
                        recoveryMaterialMigrationFailed = true
                    }
                    try {
                        container.vaultRepository.migrateLegacyMetadata()
                        container.passwordRepository.migrateLegacyEncryption()
                        // Permanently remove recycle-bin items past their retention window.
                        container.passwordRepository.purgeExpiredTrash()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        // Maintenance is best-effort. A single damaged credential is already
                        // isolated by repository list/detail flows; locking the whole vault here
                        // would make the remaining recoverable records permanently inaccessible.
                    }
                }
                // The activity may have been backgrounded while maintenance was running.
                if (!SessionManager.isUnlocked || SessionManager.sessionGeneration != generation) {
                    return@collectLatest
                }
                if (recoveryMaterialMigrationFailed) {
                    Toast.makeText(
                        this@OfflineVaultApp,
                        "恢复材料迁移未完成。请尽快创建加密备份，并在设置中重新设置恢复方式。",
                        Toast.LENGTH_LONG
                    ).show()
                }
                val integrity = withContext(Dispatchers.IO) {
                    try {
                        Result.success(container.integrityChecker.inspect())
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        Result.failure(e)
                    }
                }
                // The activity may have been backgrounded (and the session locked) while the
                // integrity check was running; nothing left to protect.
                if (!SessionManager.isUnlocked || SessionManager.sessionGeneration != generation) {
                    return@collectLatest
                }
                val report = integrity.getOrNull()
                if (integrity.isFailure) {
                    // Fail closed: an integrity check that could not complete is NOT evidence the
                    // database is healthy. Lock rather than continue against an unverified vault.
                    SessionManager.lock()
                    Toast.makeText(
                        this@OfflineVaultApp,
                        "无法完成密码库结构校验，已锁定以保护数据。请重试解锁或使用加密备份恢复。",
                        Toast.LENGTH_LONG
                    ).show()
                    return@collectLatest
                }
                if (report?.databaseHealthy == false) {
                    SessionManager.lock()
                    Toast.makeText(
                        this@OfflineVaultApp,
                        "密码库结构校验失败，已锁定以保护数据。请使用加密备份恢复。",
                        Toast.LENGTH_LONG
                    ).show()
                    return@collectLatest
                }
                if (report?.hasEncryptedDataIssues == true) {
                    Toast.makeText(
                        this@OfflineVaultApp,
                        "发现未完成迁移、损坏或被修改的密码记录，已隔离异常项目。",
                        Toast.LENGTH_LONG
                    ).show()
                }
                autofillReady.value = generation
            }
        }
    }

    internal enum class AutofillSaveResult {
        SAVED, UNKNOWN, UNAVAILABLE, NEEDS_UPDATE_CONFIRMATION, AMBIGUOUS, DESTINATION_MISSING, FAILED
    }

    internal suspend fun previewPendingAutofill(generation: Long): PendingAutofillSave.Preview? =
        withContext(Dispatchers.IO) {
            if (autofillReady.value != generation) return@withContext null
            SessionManager.withActiveSession {
                SessionManager.requireActiveSession(generation)
                PendingAutofillSave.preview()
            }
        }

    internal suspend fun confirmPendingAutofill(
        generation: Long,
        receipt: PendingAutofillSave.SaveReceipt,
        vaultId: String,
        allowUpdate: Boolean
    ): AutofillSaveResult = autofillSaveMutex.withLock {
        withContext(Dispatchers.IO) {
            if (autofillReady.value != generation) return@withContext AutofillSaveResult.UNAVAILABLE
            SessionManager.requireActiveSession(generation)
            val capture = PendingAutofillSave.claim(receipt) ?: return@withContext AutofillSaveResult.UNAVAILABLE
            var requeued = false
            val result = try {
                DatabaseWriteGate.withTransaction(transaction = { action -> container.database.withTransaction { action() } }) {
                    SessionManager.requireActiveSession(generation)
                    if (container.vaultRepository.getById(vaultId) == null) throw AutofillDestinationMissing()
                    container.passwordRepository.upsertFromAutofill(
                        vaultId, capture.identifier, capture.username, capture.password, allowUpdate
                    )
                }
                receipt.status = Status.SAVED
                AutofillSaveResult.SAVED
            } catch (e: DatabaseWriteOutcomeException) {
                // Mark the receipt before switching dispatchers, even if the UI is no longer active.
                receipt.status = if (e.committed) Status.SAVED else Status.UNKNOWN
                if (e.committed) AutofillSaveResult.SAVED else AutofillSaveResult.UNKNOWN
            } catch (_: AutofillDestinationMissing) {
                AutofillSaveResult.DESTINATION_MISSING
            } catch (_: AutofillUpdateNotConfirmedException) {
                AutofillSaveResult.NEEDS_UPDATE_CONFIRMATION
            } catch (_: AmbiguousAutofillCredentialException) {
                AutofillSaveResult.AMBIGUOUS
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                AutofillSaveResult.FAILED
            } finally {
                // Only a known failure may be offered again. No automatic retry or destination
                // fallback; a stale UI confirmation also cannot claim the next queue entry.
                if (receipt.status == Status.PENDING) requeued = PendingAutofillSave.retry(capture)
            }
            if (receipt.status == Status.PENDING && !requeued) AutofillSaveResult.UNAVAILABLE else result
        }
    }

    private class AutofillDestinationMissing : IllegalStateException()
}

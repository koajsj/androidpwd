package com.offlinevault.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.offlinevault.data.backup.BackupManager
import com.offlinevault.data.backup.ImportConflictStrategy
import com.offlinevault.data.backup.ImportPreview
import com.offlinevault.data.backup.ImportResult
import com.offlinevault.data.model.VaultEntity
import com.offlinevault.data.preferences.SecurityPreferences
import com.offlinevault.data.repository.VaultRepository
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import com.offlinevault.security.KeyManager
import com.offlinevault.security.UnlockResult
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Job
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher

class SettingsViewModel(
    private val keyManager: KeyManager,
    private val prefs: SecurityPreferences,
    private val backupManager: BackupManager,
    private val vaultRepository: VaultRepository
) : ViewModel() {

    private var changeMasterJob: Job? = null
    private var importJob: Job? = null
    private var verifyMasterJob: Job? = null
    private var changeMnemonicJob: Job? = null
    private var disableMnemonicJob: Job? = null

    data class ExportPayload(
        val content: String? = null,
        val errorMessage: String? = null,
        val validated: Boolean = false
    )

    data class ImportPreviewPayload(
        val preview: ImportPreview? = null,
        val errorMessage: String? = null
    )

    val biometricEnabled: StateFlow<Boolean> =
        prefs.biometricEnabledFlow.stateIn(viewModelScope, SharingStarted.Eagerly, false)

    val autoLockSeconds: StateFlow<Int> =
        prefs.autoLockSecondsFlow.stateIn(viewModelScope, SharingStarted.Eagerly, 60)

    val screenshotBlocked: StateFlow<Boolean> =
        prefs.screenshotBlockedFlow.stateIn(viewModelScope, SharingStarted.Eagerly, true)

    val lockOnScreenOff: StateFlow<Boolean> =
        prefs.lockOnScreenOffFlow.stateIn(viewModelScope, SharingStarted.Eagerly, false)

    val healthCheckEnabled: StateFlow<Boolean> =
        prefs.healthCheckEnabledFlow.stateIn(viewModelScope, SharingStarted.Eagerly, true)

    val clipboardClearSeconds: StateFlow<Int> =
        prefs.clipboardClearSecondsFlow.stateIn(viewModelScope, SharingStarted.Eagerly, 10)

    val legacyAnswerPending: StateFlow<Boolean?> =
        prefs.legacyAnswerPendingFlow.stateIn(viewModelScope, SharingStarted.Eagerly, null)

    val mnemonicEnabled: StateFlow<Boolean> =
        prefs.mnemonicEnabledFlow.stateIn(viewModelScope, SharingStarted.Eagerly, false)

    val credentialType: StateFlow<com.offlinevault.security.CredentialType> =
        prefs.credentialTypeFlow
            .map { com.offlinevault.security.CredentialType.fromKey(it) }
            .stateIn(viewModelScope, SharingStarted.Eagerly, com.offlinevault.security.CredentialType.PIN6)

    val vaults: StateFlow<List<VaultEntity>> =
        vaultRepository.allVaults()
            .catch { error ->
                if (error is CancellationException) throw error
                emit(emptyList())
            }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    // ---- Settings toggles --------------------------------------------------

    fun setAutoLockSeconds(value: Int, onResult: (Boolean) -> Unit = {}) = viewModelScope.launch {
        onResult(runAction { prefs.setAutoLockSeconds(value) })
    }

    fun setScreenshotBlocked(value: Boolean, onResult: (Boolean) -> Unit = {}) = viewModelScope.launch {
        onResult(runAction { prefs.setScreenshotBlocked(value) })
    }

    fun setLockOnScreenOff(value: Boolean, onResult: (Boolean) -> Unit = {}) = viewModelScope.launch {
        onResult(runAction { prefs.setLockOnScreenOff(value) })
    }

    fun setHealthCheckEnabled(value: Boolean, onResult: (Boolean) -> Unit = {}) = viewModelScope.launch {
        onResult(runAction { prefs.setHealthCheckEnabled(value) })
    }

    fun setClipboardSeconds(value: Int, onResult: (Boolean) -> Unit = {}) = viewModelScope.launch {
        onResult(runAction { prefs.setClipboardClearSeconds(value) })
    }

    // ---- Master password / recovery ---------------------------------------

    fun changeMasterPassword(old: String, new: String, onResult: (Boolean, String?) -> Unit) {
        if (changeMasterJob?.isActive == true) return
        val generation = SessionManager.sessionGeneration
        changeMasterJob = viewModelScope.launch {
            try {
                when (val result = withContext(Dispatchers.Default) {
                    keyManager.changeMasterPassword(old, new, generation)
                }) {
                    is UnlockResult.Success -> onResult(true, null)
                    is UnlockResult.WrongCredential -> onResult(false, "当前密码不正确")
                    is UnlockResult.Delayed -> onResult(
                        false,
                        "失败次数过多，请在 ${result.secondsRemaining} 秒后重试"
                    )
                    is UnlockResult.Error -> onResult(false, result.message)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                onResult(false, "无法修改密码")
            }
        }
    }

    fun authorizeMnemonicRecoveryUpdate(masterPassword: String, onResult: (Boolean, String?) -> Unit) {
        if (verifyMasterJob?.isActive == true) return
        verifyMasterJob = viewModelScope.launch {
            try {
                when (val result = withContext(Dispatchers.Default) {
                    keyManager.authorizeMnemonicRecoveryUpdate(masterPassword)
                }) {
                    is UnlockResult.Success -> onResult(true, null)
                    is UnlockResult.WrongCredential -> onResult(false, "当前密码不正确")
                    is UnlockResult.Delayed -> onResult(false, "失败次数过多，请在 ${result.secondsRemaining} 秒后重试")
                    is UnlockResult.Error -> onResult(false, result.message)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                onResult(false, "无法验证当前密码")
            }
        }
    }

    /** The UI verifies the current master password immediately before calling this method. */
    fun updateMnemonicRecoveryForUnlockedSession(mnemonicPhrase: String, onResult: (Boolean, String?) -> Unit) {
        if (changeMnemonicJob?.isActive == true) return
        changeMnemonicJob = viewModelScope.launch {
            try {
                when (val result = withContext(Dispatchers.Default) {
                    keyManager.updateMnemonicRecoveryForUnlockedSession(mnemonicPhrase)
                }) {
                    is UnlockResult.Success -> onResult(true, null)
                    is UnlockResult.WrongCredential -> onResult(false, "当前密码不正确")
                    is UnlockResult.Delayed -> onResult(false, "失败次数过多，请在 ${result.secondsRemaining} 秒后重试")
                    is UnlockResult.Error -> onResult(false, result.message)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                onResult(false, "无法更新助记词")
            }
        }
    }

    fun disableMnemonicRecovery(masterPassword: String, onResult: (Boolean, String?) -> Unit) {
        if (disableMnemonicJob?.isActive == true) return
        disableMnemonicJob = viewModelScope.launch {
            try {
                when (val result = withContext(Dispatchers.Default) {
                    keyManager.disableMnemonicRecovery(masterPassword)
                }) {
                    is UnlockResult.Success -> onResult(true, null)
                    is UnlockResult.WrongCredential -> onResult(false, "当前密码不正确")
                    is UnlockResult.Delayed -> onResult(false, "失败次数过多，请在 ${result.secondsRemaining} 秒后重试")
                    is UnlockResult.Error -> onResult(false, result.message)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                onResult(false, "无法关闭助记词恢复")
            }
        }
    }

    // ---- Biometric ---------------------------------------------------------

    /** Builds an ENCRYPT cipher to enable biometric unlock. Null if Keystore key creation failed. */
    fun prepareEnableBiometricCipher(onReady: (Cipher?) -> Unit) {
        viewModelScope.launch {
            val cipher = withContext(Dispatchers.Default) {
                try {
                    keyManager.biometricEncryptCipher()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    null
                }
            }
            onReady(cipher)
        }
    }

    fun finishEnableBiometric(cipher: Cipher, onDone: (Boolean) -> Unit) {
        viewModelScope.launch {
            val success = try {
                withContext(Dispatchers.Default) { keyManager.storeBiometricWrappedDek(cipher) }
                true
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            }
            onDone(success)
        }
    }

    fun disableBiometric(onResult: (Boolean) -> Unit = {}) {
        val generation = SessionManager.sessionGeneration
        viewModelScope.launch {
            onResult(withContext(Dispatchers.Default) { runAction { keyManager.disableBiometric(generation) } })
        }
    }

    // ---- Import / export ---------------------------------------------------

    fun recordBackupWritten() {
        viewModelScope.launch {
            try { prefs.recordBackupWritten() }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { /* Export succeeded; a status-write failure must not negate it. */ }
        }
    }

    fun buildEncryptedJsonBackup(password: String, onResult: (ExportPayload) -> Unit) {
        val generation = SessionManager.sessionGeneration
        viewModelScope.launch {
            val result = try {
                ExportPayload(
                    content = withContext(Dispatchers.Default) {
                        backupManager.buildEncryptedJsonBackup(password)
                    },
                    validated = true
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ExportPayload(errorMessage = "无法创建加密备份，请检查记录是否损坏、字段过长或总大小超过 10 MB")
            }
            publishForSession(generation, { onResult(result) }) {
                onResult(ExportPayload(errorMessage = "密码库已锁定，请重新解锁后导出"))
            }
        }
    }

    fun previewJsonImport(content: String, password: String, onResult: (ImportPreviewPayload) -> Unit) {
        val generation = SessionManager.sessionGeneration
        viewModelScope.launch {
            val result = try {
                ImportPreviewPayload(
                    preview = withContext(Dispatchers.Default) {
                        backupManager.previewJsonBackup(content, password)
                    }
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ImportPreviewPayload(errorMessage = "无法预览备份：密码错误、格式无效或文件已损坏")
            }
            publishForSession(generation, { onResult(result) }) {
                onResult(ImportPreviewPayload(errorMessage = "密码库已锁定，请重新解锁后导入"))
            }
        }
    }

    fun previewCsvImport(content: String, vaultId: String, onResult: (ImportPreviewPayload) -> Unit) {
        val generation = SessionManager.sessionGeneration
        viewModelScope.launch {
            val result = try {
                ImportPreviewPayload(
                    preview = withContext(Dispatchers.Default) {
                        backupManager.previewChromeCsv(content, vaultId)
                    }
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: IllegalArgumentException) {
                ImportPreviewPayload(errorMessage = e.message ?: "无法预览 CSV")
            } catch (_: Exception) {
                ImportPreviewPayload(errorMessage = "无法预览 CSV")
            }
            publishForSession(generation, { onResult(result) }) {
                onResult(ImportPreviewPayload(errorMessage = "密码库已锁定，请重新解锁后导入"))
            }
        }
    }

    fun buildCsv(vaultId: String, slim: Boolean, onResult: (ExportPayload) -> Unit) {
        val generation = SessionManager.sessionGeneration
        viewModelScope.launch {
            val result = try {
                ExportPayload(
                    content = withContext(Dispatchers.Default) { backupManager.buildCsvForVault(vaultId, slim) }
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ExportPayload(errorMessage = if (slim) "无法无损导出浏览器 CSV，请选择完整 CSV 或加密 JSON"
                else "无法导出 CSV，请检查记录完整性和大小限制")
            }
            publishForSession(generation, { onResult(result) }) {
                onResult(ExportPayload(errorMessage = "密码库已锁定，请重新解锁后导出"))
            }
        }
    }

    fun importJson(
        content: String,
        password: String,
        strategy: ImportConflictStrategy = ImportConflictStrategy.SKIP,
        onResult: (ImportResult) -> Unit
    ) {
        if (importJob?.isActive == true) return
        importJob = viewModelScope.launch {
            val generation = SessionManager.sessionGeneration
            val completed = AtomicBoolean(false)
            val result = try {
                withContext(Dispatchers.Default) {
                    backupManager.importJsonBackup(content, password, strategy, generation).also { completed.set(true) }
                }
            } catch (e: CancellationException) {
                // The acknowledgement can be lost at the dispatcher boundary; never replay.
                backupManager.requireImportResultReview(generation)
                publishForSession(generation, {
                    onResult(ImportResult(0, 0, 0, listOf(if (completed.get())
                        "导入已返回结果，请核对列表，不要重复导入" else "导入结果未确认，请核对列表，不要重复导入")))
                }, {})
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                backupManager.requireImportResultReview(generation)
                ImportResult(0, 0, 0, listOf(requireNotNull(e.message)))
            } catch (_: Exception) {
                ImportResult(0, 0, 0, listOf("导入失败，请检查文件后重试"))
            }
            try {
                SessionManager.withActiveSessionNow(generation) {
                    onResult(result)
                    backupManager.acknowledgeImportResult(result)
                }
            } catch (_: VaultLockedException) {
                // Suppress the result of a page belonging to an expired session.
            }
        }
    }

    fun importCsv(
        content: String,
        vaultId: String,
        strategy: ImportConflictStrategy = ImportConflictStrategy.SKIP,
        onResult: (ImportResult) -> Unit
    ) {
        if (importJob?.isActive == true) return
        importJob = viewModelScope.launch {
            val generation = SessionManager.sessionGeneration
            val completed = AtomicBoolean(false)
            val result = try {
                withContext(Dispatchers.Default) {
                    backupManager.importChromeCsv(content, vaultId, strategy, generation).also { completed.set(true) }
                }
            } catch (e: CancellationException) {
                // The acknowledgement can be lost at the dispatcher boundary; never replay.
                backupManager.requireImportResultReview(generation)
                publishForSession(generation, {
                    onResult(ImportResult(0, 0, 0, listOf(if (completed.get())
                        "导入已返回结果，请核对列表，不要重复导入" else "导入结果未确认，请核对列表，不要重复导入")))
                }, {})
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                backupManager.requireImportResultReview(generation)
                ImportResult(0, 0, 0, listOf(requireNotNull(e.message)))
            } catch (_: Exception) {
                ImportResult(0, 0, 0, listOf("导入失败，请检查文件后重试"))
            }
            try {
                SessionManager.withActiveSessionNow(generation) {
                    onResult(result)
                    backupManager.acknowledgeImportResult(result)
                }
            } catch (_: VaultLockedException) {
                // Suppress the result of a page belonging to an expired session.
            }
        }
    }

    private fun publishForSession(generation: Long, publish: () -> Unit, onLocked: () -> Unit) {
        try {
            SessionManager.withActiveSessionNow(generation, publish)
        } catch (_: VaultLockedException) {
            onLocked()
        }
    }

    private suspend fun runAction(block: suspend () -> Unit): Boolean = try {
        block()
        true
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        false
    }
}

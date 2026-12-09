package com.offlinevault.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.offlinevault.data.repository.CredentialEditConflictException
import com.offlinevault.data.repository.CredentialEditRevision
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import java.util.concurrent.atomic.AtomicBoolean
import com.offlinevault.data.repository.VaultRepository
import com.offlinevault.data.model.CredentialLimitException
import com.offlinevault.data.model.CustomField
import com.offlinevault.data.model.CustomFieldCodec
import com.offlinevault.security.SessionManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class EditFormState(
    val id: String? = null,
    val vaultId: String = "",
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val url: String = "",
    val tags: String = "",
    val note: String = "",
    val isEditing: Boolean = false,
    val customFields: List<CustomField> = emptyList(),
    val destinationFolderId: String? = null
)

class PasswordEditViewModel(
    private val passwordRepository: PasswordRepository,
    private val vaultRepository: VaultRepository
) : ViewModel() {

    private val _form = MutableStateFlow(EditFormState())
    val form: StateFlow<EditFormState> = _form.asStateFlow()
    private val initialForm = MutableStateFlow(EditFormState())
    val hasUnsavedChanges: StateFlow<Boolean> =
        combine(_form, initialForm) { current, initial -> current != initial }
            .stateIn(viewModelScope, SharingStarted.Eagerly, false)

    private val _errorMessage = MutableStateFlow<String?>(null)
    val errorMessage: StateFlow<String?> = _errorMessage.asStateFlow()

    private val _isSaving = MutableStateFlow(false)
    val isSaving: StateFlow<Boolean> = _isSaving.asStateFlow()

    private val _isReady = MutableStateFlow(false)
    val isReady: StateFlow<Boolean> = _isReady.asStateFlow()

    private var loadedKey: Triple<String, String?, String?>? = null
    private var loadedGeneration: Long? = null
    private var editRevision: CredentialEditRevision? = null
    private var loadJob: Job? = null
    private var saveJob: Job? = null

    init {
        viewModelScope.launch {
            SessionManager.activeGeneration.collect { generation ->
                if (loadedGeneration != null && generation != loadedGeneration) {
                    loadJob?.cancel()
                    saveJob?.cancel()
                    loadedKey = null
                    loadedGeneration = null
                    editRevision = null
                    _isReady.value = false
                    setInitialForm(EditFormState())
                    _errorMessage.value = null
                    _isSaving.value = false
                }
            }
        }
    }

    /** Loads either a new (vaultId set) or existing (passwordId set) form exactly once per target. */
    fun initialize(vaultId: String, passwordId: String?, folderId: String?, generation: Long) {
        if (SessionManager.activeGeneration.value != generation) return
        val key = Triple(vaultId, passwordId, folderId)
        if (loadedKey == key && loadedGeneration == generation) return
        loadedKey = key
        loadedGeneration = generation
        editRevision = null
        loadJob?.cancel()
        _isReady.value = false
        setInitialForm(EditFormState(vaultId = vaultId, id = passwordId, isEditing = passwordId != null,
            destinationFolderId = folderId.takeIf { passwordId == null }))
        _errorMessage.value = null

        if (passwordId == null) {
            _isReady.value = true
        } else {
            loadJob = viewModelScope.launch {
                try {
                    val snapshot = withContext(Dispatchers.Default) {
                        passwordRepository.loadForEdit(passwordId, generation)
                    }
                    if (loadedKey != key || loadedGeneration != generation) return@launch
                    SessionManager.withActiveSessionNow(generation) {
                        if (snapshot != null) {
                            val item = snapshot.item
                            editRevision = snapshot.revision
                            setInitialForm(EditFormState(
                                id = item.id,
                                vaultId = item.vaultId,
                                title = item.title,
                                username = item.username,
                                password = item.password,
                                url = item.url,
                                tags = item.tags.joinToString("\n"),
                                note = item.note,
                                isEditing = true,
                                customFields = item.customFields
                            ))
                            _isReady.value = true
                        } else {
                            _errorMessage.value = "未找到这条密码"
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: com.offlinevault.security.VaultLockedException) {
                    // The old session no longer owns this form.
                } catch (_: Exception) {
                    _errorMessage.value = "无法读取这条密码"
                }
            }
        }
    }

    fun update(transform: (EditFormState) -> EditFormState) {
        if (!_isReady.value || _isSaving.value || loadedGeneration != SessionManager.activeGeneration.value) return
        _form.value = transform(_form.value)
    }

    fun setPassword(value: String) = update { it.copy(password = value) }

    fun save(onResult: (Boolean, String?) -> Unit) {
        if (saveJob?.isActive == true) return
        val generation = loadedGeneration ?: return
        if (!_isReady.value) {
            onResult(false, "密码尚未加载，请返回后重试")
            return
        }
        val f = _form.value
        val revision = editRevision
        try { CustomFieldCodec.validate(f.customFields) } catch (_: Exception) {
            onResult(false, "请检查安全字段名称、长度和 TOTP 配置")
            return
        }
        if (listOf(f.title, f.username, f.password, f.url, f.tags, f.note).all(String::isBlank) && f.customFields.isEmpty()) {
            onResult(false, "请至少填写标题、用户名、密码、网址、标签或备注中的一项")
            return
        }
        saveJob = viewModelScope.launch {
            _isSaving.value = true
            val committed = AtomicBoolean(false)
            try {
                SessionManager.requireActiveSession(generation)
                val tags = f.tags.lines()
                withContext(Dispatchers.Default) {
                    SessionManager.requireActiveSession(generation)
                    passwordRepository.save(
                        id = f.id,
                        vaultId = f.vaultId,
                        title = f.title.ifBlank { f.username.ifBlank { "无标题" } },
                        username = f.username,
                        password = f.password,
                        url = f.url,
                        tags = tags,
                        note = f.note,
                        customFields = f.customFields,
                        destinationFolderId = f.destinationFolderId,
                        editRevision = revision,
                        generation = generation
                    )
                    // Survives prompt cancellation while dispatching the result back to Main.
                    committed.set(true)
                }
                SessionManager.withActiveSessionNow(generation) {
                    initialForm.value = f
                    onResult(true, null)
                }
            } catch (e: CancellationException) {
                if (committed.get()) {
                    try {
                        SessionManager.withActiveSessionNow(generation) {
                            _isReady.value = false
                            _errorMessage.value = "操作已保存，请返回列表核对，不要重复保存"
                        }
                    } catch (_: com.offlinevault.security.VaultLockedException) {
                        // The old form has already been cleared on lock.
                    }
                }
                throw e
            } catch (e: DatabaseWriteOutcomeException) {
                // An uncertain insert must be reconciled from the list, not retried with a new ID.
                try {
                    SessionManager.withActiveSessionNow(generation) {
                        _isReady.value = false
                        onResult(false, e.message)
                    }
                } catch (_: com.offlinevault.security.VaultLockedException) {
                }
            } catch (_: com.offlinevault.security.VaultLockedException) {
                // Never deliver a late result into a subsequent authentication session.
            } catch (_: CredentialEditConflictException) {
                if (SessionManager.activeGeneration.value == generation) {
                    _isReady.value = false
                    onResult(false, "此记录已在别处更改或移除。本次未保存，请返回后重新打开。")
                }
            } catch (_: CredentialLimitException) {
                if (SessionManager.activeGeneration.value == generation) {
                    onResult(false, "有字段过长或标签过多，无法安全备份。请缩短后再保存。")
                }
            } catch (_: Exception) {
                onResult(false, "保存失败，请重新解锁后重试")
            } finally {
                _isSaving.value = false
            }
        }
    }

    fun clearError() {
        _errorMessage.value = null
    }

    private fun setInitialForm(value: EditFormState) {
        initialForm.value = value
        _form.value = value
    }
}

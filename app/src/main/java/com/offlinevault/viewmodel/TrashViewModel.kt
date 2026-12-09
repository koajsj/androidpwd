package com.offlinevault.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.data.repository.DatabaseWriteOutcomeException
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Drives the recycle-bin screen: lists trashed credentials and restores / erases them. */
class TrashViewModel(
    private val passwordRepository: PasswordRepository
) : ViewModel() {
    private var actionJob: Job? = null
    private val _busy = MutableStateFlow(false)
    val busy = _busy.asStateFlow()

    val items: StateFlow<List<PasswordEntity>> =
        passwordRepository.trashed()
            .flowOn(Dispatchers.Default)
            .catch { error ->
                if (error is CancellationException) throw error
                emit(emptyList())
            }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000, replayExpirationMillis = 0), emptyList())

    fun restore(id: String, onResult: (Boolean, String?) -> Unit = { _, _ -> }) {
        runAction(onResult) { passwordRepository.restore(id) }
    }

    fun deleteForever(id: String, onResult: (Boolean, String?) -> Unit = { _, _ -> }) {
        runAction(onResult) { passwordRepository.permanentlyDelete(id) }
    }

    fun emptyTrash(onResult: (Boolean, String?) -> Unit = { _, _ -> }) {
        runAction(onResult) { passwordRepository.emptyTrash() }
    }

    fun restoreSelected(ids: Set<String>, onResult: (Int?, String?) -> Unit) {
        if (ids.isEmpty()) return
        val generation = SessionManager.sessionGeneration
        runActionWithResult(onResult) { passwordRepository.restoreMany(ids, generation) }
    }

    private fun runAction(onResult: (Boolean, String?) -> Unit, block: suspend () -> Unit) {
        runActionWithResult({ value, message -> onResult(value != null, message) }, block)
    }

    private fun <T : Any> runActionWithResult(onResult: (T?, String?) -> Unit, block: suspend () -> T) {
        if (actionJob?.isActive == true) return
        actionJob = viewModelScope.launch {
            _busy.value = true
            val generation = SessionManager.sessionGeneration
            try {
                val result = try {
                    block() to null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: DatabaseWriteOutcomeException) {
                    null to e.message
                } catch (_: VaultLockedException) {
                    return@launch
                } catch (_: Exception) {
                    null to "操作失败"
                }
                SessionManager.withActiveSessionNow(generation) { onResult(result.first, result.second) }
            } catch (_: VaultLockedException) {
                // The old page is gone; do not deliver its callback into a new session.
            } finally {
                _busy.value = false
            }
        }
    }
}

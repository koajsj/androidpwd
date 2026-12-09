package com.offlinevault.autofill

import androidx.annotation.StringRes
import com.offlinevault.R
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** Opt-in, process-only diagnostics. Accepts no request metadata or exception text. */
internal object AutofillDiagnostics {
    enum class Fill(@StringRes val label: Int) {
        NO_STRUCTURE(R.string.autofill_diag_no_structure),
        FORM_REJECTED(R.string.autofill_diag_form_rejected),
        NO_FIELDS(R.string.autofill_diag_no_fields),
        LOCKED(R.string.autofill_diag_locked),
        PICKER_PREPARED(R.string.autofill_diag_picker_prepared),
        RESPONSE_FAILED(R.string.autofill_diag_response_failed)
    }

    enum class Picker(@StringRes val label: Int) {
        EXACT_RESULT_AVAILABLE(R.string.autofill_diag_exact_available),
        MULTIPLE_EXACT_RESULTS(R.string.autofill_diag_multiple),
        NO_EXACT_RESULT(R.string.autofill_diag_no_exact_result),
        READ_FAILED(R.string.autofill_diag_read_failed)
    }

    enum class Save(@StringRes val label: Int) {
        FORM_REJECTED(R.string.autofill_diag_form_rejected),
        FORM_CHANGED(R.string.autofill_diag_form_changed),
        DUPLICATE(R.string.autofill_diag_duplicate),
        STAGING_FAILED(R.string.autofill_diag_staging_failed),
        STAGED(R.string.autofill_diag_staged),
        SAVED(R.string.autofill_diag_saved),
        COMMIT_UNKNOWN(R.string.autofill_diag_commit_unknown),
        REVIEW_NEEDS_ACTION(R.string.autofill_diag_review_needs_action),
        UNAVAILABLE(R.string.autofill_diag_unavailable),
        DISCARDED(R.string.autofill_diag_discarded)
    }

    data class Snapshot(
        val enabled: Boolean = false,
        val fill: Fill? = null,
        val picker: Picker? = null,
        val save: Save? = null
    )

    private val current = MutableStateFlow(Snapshot())
    val state = current.asStateFlow()

    fun setEnabled(enabled: Boolean) {
        current.value = Snapshot(enabled = enabled)
    }

    fun clear() {
        current.update { Snapshot(enabled = it.enabled) }
    }

    fun recordFill(result: Fill) {
        current.update { if (it.enabled) it.copy(fill = result) else it }
    }

    fun recordPicker(result: Picker) {
        current.update { if (it.enabled) it.copy(picker = result) else it }
    }

    fun recordSave(result: Save) {
        current.update { if (it.enabled) it.copy(save = result) else it }
    }
}

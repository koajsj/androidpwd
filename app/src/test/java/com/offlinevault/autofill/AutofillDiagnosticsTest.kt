package com.offlinevault.autofill

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutofillDiagnosticsTest {
    @After
    fun reset() = AutofillDiagnostics.setEnabled(false)

    @Test
    fun diagnosticsIgnoreEventsUntilEnabledAndDiscardResultsWhenDisabled() {
        AutofillDiagnostics.setEnabled(false)
        AutofillDiagnostics.recordFill(AutofillDiagnostics.Fill.LOCKED)
        assertFalse(AutofillDiagnostics.state.value.enabled)
        assertNull(AutofillDiagnostics.state.value.fill)

        AutofillDiagnostics.setEnabled(true)
        AutofillDiagnostics.recordFill(AutofillDiagnostics.Fill.LOCKED)
        AutofillDiagnostics.recordFill(AutofillDiagnostics.Fill.PICKER_PREPARED)
        AutofillDiagnostics.recordPicker(AutofillDiagnostics.Picker.NO_EXACT_RESULT)
        AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.STAGED)
        val snapshot = AutofillDiagnostics.state.value
        assertEquals(AutofillDiagnostics.Fill.PICKER_PREPARED, snapshot.fill)
        assertEquals(AutofillDiagnostics.Picker.NO_EXACT_RESULT, snapshot.picker)
        assertEquals(AutofillDiagnostics.Save.STAGED, snapshot.save)

        AutofillDiagnostics.clear()
        assertTrue(AutofillDiagnostics.state.value.enabled)
        assertNull(AutofillDiagnostics.state.value.fill)
        assertNull(AutofillDiagnostics.state.value.picker)
        assertNull(AutofillDiagnostics.state.value.save)

        AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.COMMIT_UNKNOWN)
        AutofillDiagnostics.setEnabled(false)
        AutofillDiagnostics.recordSave(AutofillDiagnostics.Save.SAVED)
        assertNull(AutofillDiagnostics.state.value.save)
    }
}

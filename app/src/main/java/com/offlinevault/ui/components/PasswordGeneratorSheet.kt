package com.offlinevault.ui.components

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.offlinevault.R
import com.offlinevault.security.GeneratorIssue
import com.offlinevault.security.GeneratorOptions
import com.offlinevault.security.InvalidGeneratorOptions
import com.offlinevault.security.PasswordGenerator
import com.offlinevault.security.PasswordStrengthChecker
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import com.offlinevault.utils.ClipboardHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt

private enum class GeneratorPreset(@get:StringRes val label: Int, val options: GeneratorOptions?) {
    Daily(R.string.generator_preset_daily, GeneratorOptions()),
    Strong(R.string.generator_preset_strong, GeneratorOptions(length = 24)),
    Maximum(R.string.generator_preset_maximum, GeneratorOptions(length = 32, excludeAmbiguous = false)),
    Compatible(R.string.generator_preset_compatible, GeneratorOptions(useSymbols = false)),
    Custom(R.string.generator_preset_custom, null)
}

private class GeneratorPreview(val value: String, val entropyBits: Int, val strengthScore: Int? = null)
private class GeneratorBatch(val sessionGeneration: Long, val previews: List<GeneratorPreview>)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PasswordGeneratorSheet(
    onDismiss: () -> Unit,
    onUse: (String) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val context = LocalContext.current
    val sessionGeneration by SessionManager.activeGeneration.collectAsStateWithLifecycle()

    var options by remember { mutableStateOf(GeneratorOptions()) }
    var preset by remember { mutableStateOf(GeneratorPreset.Daily) }
    var showRules by remember { mutableStateOf(false) }
    var batch by remember(sessionGeneration) { mutableStateOf<GeneratorBatch?>(null) }
    var selectedResult by remember(sessionGeneration) { mutableStateOf(0) }
    var batchCount by remember { mutableStateOf(1) }
    var issue by remember { mutableStateOf<GeneratorIssue?>(null) }
    var generation by remember { mutableLongStateOf(0L) }
    var revealed by remember(sessionGeneration) { mutableStateOf(false) }
    var copied by remember { mutableStateOf(false) }
    var copyFailed by remember { mutableStateOf(false) }
    var phraseMode by remember { mutableStateOf(false) }
    var phraseWords by remember { mutableStateOf(6) }
    var phraseSeparator by remember { mutableStateOf("-") }
    var foreground by remember { mutableStateOf(false) }

    LaunchedEffect(generation, selectedResult, copied) {
        if (copied) { delay(1800); copied = false }
    }

    fun hideResult() {
        revealed = false
        copied = false
        copyFailed = false
    }

    fun clearResults() {
        batch = null
        selectedResult = 0
        issue = null
        hideResult()
    }

    fun regenerate() {
        clearResults()
        generation++
    }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { foreground = true }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) {
        foreground = false
        regenerate()
    }

    fun updateOptions(newOptions: GeneratorOptions) {
        options = newOptions
        preset = GeneratorPreset.Custom
        regenerate()
    }

    LaunchedEffect(generation, sessionGeneration, foreground) {
        val activeSession = sessionGeneration ?: return@LaunchedEffect
        if (!foreground) return@LaunchedEffect
        val requestedGeneration = generation
        val requestedCount = batchCount
        val requestedOptions = options
        val requestedPhraseMode = phraseMode
        val requestedWords = phraseWords
        val requestedSeparator = phraseSeparator
        try {
            // Keyboard edits and slider drags should not queue obsolete random draws.
            if (requestedGeneration != 0L) delay(80)
            val generated = withContext(Dispatchers.Default) {
                if (requestedPhraseMode) {
                    listOf(GeneratorPreview(
                        PasswordGenerator.generatePassphrase(requestedWords, requestedSeparator),
                        PasswordGenerator.passphraseEntropyBits(requestedWords).toInt()
                    ))
                } else {
                    PasswordGenerator.generateBatch(requestedOptions, requestedCount).map { result ->
                        GeneratorPreview(
                            result.value,
                            result.entropyBits.toInt(),
                            PasswordStrengthChecker.evaluate(result.value).score
                        )
                    }
                }
            }
            if (foreground && generation == requestedGeneration) {
                SessionManager.withActiveSessionNow(activeSession) {
                    batch = GeneratorBatch(activeSession, generated)
                }
            }
        } catch (error: InvalidGeneratorOptions) {
            if (foreground && generation == requestedGeneration) issue = error.issue
        } catch (_: VaultLockedException) {
            // A result from a revoked session must never reach the current editor.
        }
    }

    fun withCurrentResult(action: (GeneratorPreview) -> Unit) {
        val current = batch ?: return
        val result = current.previews.getOrNull(selectedResult) ?: return
        if (!foreground) return
        try {
            SessionManager.withActiveSessionNow(current.sessionGeneration) { action(result) }
        } catch (_: VaultLockedException) {
            clearResults()
        }
    }

    val enabledClassCount = listOf(
        options.useUpper,
        options.useLower,
        options.useDigits,
        options.useSymbols
    ).count { it }

    val validationMessage = when (issue) {
        GeneratorIssue.InvalidLength -> stringResource(
            R.string.generator_invalid_length,
            PasswordGenerator.MIN_LENGTH,
            PasswordGenerator.MAX_LENGTH
        )
        GeneratorIssue.InvalidCharacters -> stringResource(R.string.generator_invalid_characters)
        GeneratorIssue.TooFewCharacters -> stringResource(R.string.generator_too_few_characters)
        GeneratorIssue.UnavailableRequiredClass -> stringResource(R.string.generator_unavailable_class)
        null -> null
    }
    val clipboardLabel = stringResource(R.string.generator_clipboard_label)
    val previews = batch?.takeIf { foreground && it.sessionGeneration == SessionManager.sessionGeneration }
        ?.previews.orEmpty()
    val currentPreview = previews.getOrNull(selectedResult)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().wrapContentWidth().widthIn(max = 640.dp)
                .navigationBarsPadding().imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.generator_title), style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold)
                GeneratorCaption(stringResource(R.string.generator_subtitle))
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(R.string.generator_password to false, R.string.generator_phrase to true).forEach { (label, phrase) ->
                    FilterChip(
                        selected = phraseMode == phrase,
                        onClick = { if (phraseMode != phrase) { phraseMode = phrase; regenerate() } },
                        label = { Text(stringResource(label)) }
                    )
                }
            }

            SectionCard(Modifier.fillMaxWidth()) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (previews.size > 1) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            previews.indices.forEach { index ->
                                FilterChip(
                                    selected = selectedResult == index,
                                    onClick = {
                                        selectedResult = index
                                        hideResult()
                                    },
                                    label = { Text(stringResource(R.string.generator_result_number, index + 1)) }
                                )
                            }
                        }
                    }
                    Text(
                        when {
                            validationMessage != null -> validationMessage
                            currentPreview == null -> stringResource(R.string.generator_loading)
                            revealed -> currentPreview.value
                            else -> stringResource(R.string.generator_result_hidden)
                        },
                        color = if (validationMessage != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                        style = MaterialTheme.typography.titleMedium,
                        fontFamily = if (currentPreview != null && revealed) FontFamily.Monospace else null,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (currentPreview != null) {
                        Text(stringResource(R.string.generator_entropy, currentPreview.entropyBits),
                            style = MaterialTheme.typography.titleSmall)
                        currentPreview.strengthScore?.let { score ->
                            GeneratorCaption(stringResource(R.string.generator_heuristic_score, score))
                        }
                        GeneratorCaption(stringResource(if (phraseMode) R.string.generator_phrase_entropy_note
                            else R.string.generator_password_entropy_note))
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.End
                    ) {
                        IconButton(enabled = currentPreview != null, onClick = { withCurrentResult { revealed = !revealed } }) {
                            Icon(
                                ImageVector.vectorResource(if (revealed) R.drawable.ic_visibility_off else R.drawable.ic_visibility),
                                contentDescription = stringResource(if (revealed) R.string.generator_hide else R.string.generator_show)
                            )
                        }
                        IconButton(enabled = currentPreview != null, onClick = ::regenerate) {
                            Icon(Icons.Filled.Refresh, contentDescription = stringResource(R.string.generator_regenerate))
                        }
                        IconButton(
                            enabled = currentPreview != null,
                            onClick = {
                                withCurrentResult { latest ->
                                    copied = ClipboardHelper.copySensitive(context, clipboardLabel, latest.value, 10)
                                    copyFailed = !copied
                                }
                            }
                        ) {
                            Icon(
                                if (copied) Icons.Filled.Check else ImageVector.vectorResource(R.drawable.ic_content_copy),
                                contentDescription = stringResource(if (copied) R.string.generator_copied_short else R.string.generator_copy)
                            )
                        }
                    }
                    if (copyFailed) GeneratorCaption(stringResource(R.string.generator_copy_error), isError = true)
                    if (copied) GeneratorCaption(stringResource(R.string.generator_copied))
                }
            }

            if (phraseMode) {
                Text(stringResource(R.string.generator_word_count), style = MaterialTheme.typography.titleSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(6, 8, 10).forEach { count ->
                        FilterChip(
                            selected = phraseWords == count,
                            onClick = { if (phraseWords != count) { phraseWords = count; regenerate() } },
                            label = { Text(stringResource(R.string.generator_words, count)) }
                        )
                    }
                }
                Text(stringResource(R.string.generator_separator), style = MaterialTheme.typography.titleSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("-", " ", ".").forEach { separator ->
                        FilterChip(
                            selected = phraseSeparator == separator,
                            onClick = { if (phraseSeparator != separator) { phraseSeparator = separator; regenerate() } },
                            label = { Text(if (separator == " ") stringResource(R.string.generator_space) else separator) }
                        )
                    }
                }
            } else {
                Text(stringResource(R.string.generator_presets), style = MaterialTheme.typography.titleSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    GeneratorPreset.entries.forEach { choice ->
                        FilterChip(
                            selected = choice == preset,
                            onClick = {
                                preset = choice
                                showRules = choice.options == null
                                choice.options?.let { selected -> options = selected; regenerate() }
                            },
                            label = { Text(stringResource(choice.label)) }
                        )
                    }
                }
                Text(stringResource(R.string.generator_batch_title), style = MaterialTheme.typography.titleSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(1, 3, PasswordGenerator.MAX_BATCH_COUNT).forEach { count ->
                        FilterChip(
                            selected = batchCount == count,
                            onClick = { if (batchCount != count) { batchCount = count; regenerate() } },
                            label = { Text(count.toString()) }
                        )
                    }
                }
                if (batchCount > 1) GeneratorCaption(stringResource(R.string.generator_batch_hint))
                Text(stringResource(R.string.generator_length, options.length), style = MaterialTheme.typography.titleSmall)
                Slider(
                    value = options.length.toFloat(),
                    onValueChange = { value ->
                        val length = value.roundToInt()
                        if (length != options.length) updateOptions(options.copy(length = length))
                    },
                    valueRange = PasswordGenerator.MIN_LENGTH.toFloat()..PasswordGenerator.MAX_LENGTH.toFloat(),
                    steps = PasswordGenerator.MAX_LENGTH - PasswordGenerator.MIN_LENGTH - 1
                )
                TextButton(onClick = { showRules = !showRules }) {
                    Text(stringResource(if (showRules) R.string.generator_collapse_rules else R.string.generator_expand_rules))
                }
                if (showRules) {
                    SectionCard(Modifier.fillMaxWidth()) {
                        Column {
                            ToggleRow(stringResource(R.string.generator_custom_alphabet), options.customCharacters != null) { checked ->
                                updateOptions(options.copy(customCharacters = if (checked) "" else null))
                            }
                            val customAlphabet = options.customCharacters
                            if (customAlphabet != null) {
                                OutlinedTextField(
                                    value = customAlphabet,
                                    onValueChange = { input ->
                                        if (input.length <= PasswordGenerator.MAX_CUSTOM_INPUT) {
                                            updateOptions(options.copy(customCharacters = input))
                                        }
                                    },
                                    label = { Text(stringResource(R.string.generator_allowed_characters)) },
                                    supportingText = {
                                        Text(validationMessage ?: stringResource(R.string.generator_custom_alphabet_hint))
                                    },
                                    singleLine = true,
                                    isError = validationMessage != null,
                                    keyboardOptions = KeyboardOptions(
                                        keyboardType = KeyboardType.Password,
                                        autoCorrectEnabled = false,
                                        imeAction = ImeAction.Done
                                    ),
                                    modifier = Modifier.fillMaxWidth()
                                )
                            } else {
                                ToggleRow(stringResource(R.string.generator_upper), options.useUpper, enabled = !options.useUpper || enabledClassCount > 1) {
                                    updateOptions(options.copy(useUpper = it))
                                }
                                ToggleRow(stringResource(R.string.generator_lower), options.useLower, enabled = !options.useLower || enabledClassCount > 1) {
                                    updateOptions(options.copy(useLower = it))
                                }
                                ToggleRow(stringResource(R.string.generator_digits), options.useDigits, enabled = !options.useDigits || enabledClassCount > 1) {
                                    updateOptions(options.copy(useDigits = it))
                                }
                                ToggleRow(stringResource(R.string.generator_symbols), options.useSymbols, enabled = !options.useSymbols || enabledClassCount > 1) {
                                    updateOptions(options.copy(useSymbols = it))
                                }
                            }
                            ToggleRow(stringResource(R.string.generator_exclude_ambiguous), options.excludeAmbiguous) {
                                updateOptions(options.copy(excludeAmbiguous = it))
                            }
                            ToggleRow(stringResource(R.string.generator_require_classes), options.requireEveryClass) {
                                updateOptions(options.copy(requireEveryClass = it))
                            }
                            if (!options.requireEveryClass) {
                                Text(stringResource(R.string.generator_minimum_classes), style = MaterialTheme.typography.titleSmall)
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    (1..PasswordGenerator.MAX_CHARACTER_CLASSES).forEach { count ->
                                        FilterChip(
                                            selected = options.minimumClasses == count,
                                            onClick = { updateOptions(options.copy(minimumClasses = count)) },
                                            label = { Text(count.toString()) }
                                        )
                                    }
                                }
                            }
                            OutlinedTextField(
                                value = options.excludedCharacters,
                                onValueChange = { input ->
                                    if (input.length <= PasswordGenerator.MAX_CUSTOM_INPUT) {
                                        updateOptions(options.copy(excludedCharacters = input))
                                    }
                                },
                                label = { Text(stringResource(R.string.generator_excluded_characters)) },
                                supportingText = { Text(stringResource(R.string.generator_excluded_characters_hint)) },
                                singleLine = true,
                                isError = issue == GeneratorIssue.InvalidCharacters,
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password,
                                    autoCorrectEnabled = false,
                                    imeAction = ImeAction.Done
                                ),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                }
            }

            PrimaryButton(
                text = stringResource(R.string.generator_use),
                enabled = currentPreview != null,
                onClick = {
                    withCurrentResult { latest ->
                        clearResults()
                        onUse(latest.value)
                    }
                },
                modifier = Modifier.fillMaxWidth()
            )
        }
    }
}

@Composable
private fun GeneratorCaption(text: String, isError: Boolean = false) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp)
            .toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f).padding(end = 12.dp))
        Switch(checked = checked, onCheckedChange = null, enabled = enabled)
    }
}

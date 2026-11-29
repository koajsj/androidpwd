package com.offlinevault.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

@Composable
fun PasteImportDialog(
    onDismiss: () -> Unit,
    onImport: (String) -> Unit,
    maxChars: Int = 10 * 1024 * 1024
) {
    var content by remember { mutableStateOf("") }
    var tooLarge by remember { mutableStateOf(false) }
    val showEditor = content.length <= 32_768
    val canImport = !tooLarge && (!showEditor || content.isNotBlank())

    AlertDialog(
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        onDismissRequest = {
            content = ""
            onDismiss()
        },
        title = { Text("粘贴导入") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    "当系统文件选择器不可用时，可复制 JSON 备份或浏览器 CSV 全文后粘贴到这里导入。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(12.dp))
                if (showEditor) {
                    OutlinedTextField(
                        value = content,
                        onValueChange = {
                            tooLarge = it.length > maxChars
                            content = if (tooLarge) "" else it
                        },
                        label = { Text("JSON 或 CSV 内容") },
                        singleLine = false,
                        minLines = 4,
                        maxLines = 8,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth(),
                        shape = androidx.compose.foundation.shape.RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = MaterialTheme.colorScheme.primary,
                            unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                            cursorColor = MaterialTheme.colorScheme.primary
                        )
                    )
                } else {
                    Text("已接收较长内容。为避免卡顿，内容不在此预览。")
                    TextButton(onClick = { content = "" }) { Text("清空并重新粘贴") }
                }
                if (tooLarge) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "内容超过 10 MB，请改用较小备份文件。",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    // Trailing spaces can be part of a password in a browser CSV.
                    val importContent = content
                    content = ""
                    onImport(importContent)
                },
                enabled = canImport
            ) {
                Text("导入")
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    content = ""
                    onDismiss()
                }
            ) {
                Text("取消")
            }
        }
    )
}

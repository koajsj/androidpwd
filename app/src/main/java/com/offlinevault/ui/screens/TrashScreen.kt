package com.offlinevault.ui.screens

import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import com.offlinevault.R
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.offlinevault.data.model.PasswordEntity
import com.offlinevault.data.repository.PasswordRepository
import com.offlinevault.ui.components.SectionCard
import com.offlinevault.utils.Formatters
import com.offlinevault.viewmodel.TrashViewModel
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TrashScreen(
    viewModel: TrashViewModel,
    onBack: () -> Unit
) {
    val items by viewModel.items.collectAsStateWithLifecycle()
    val busy by viewModel.busy.collectAsStateWithLifecycle()
    val resources = LocalResources.current
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var confirmEmpty by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf<PasswordEntity?>(null) }
    var selecting by remember { mutableStateOf(false) }
    var selection by remember { mutableStateOf(emptySet<String>()) }
    var pendingRestore by remember { mutableStateOf<Set<String>?>(null) }

    fun exitSelection() {
        selecting = false
        selection = emptySet()
    }
    BackHandler(enabled = selecting) { if (!busy) exitSelection() }
    LaunchedEffect(items) {
        val visible = items.mapTo(HashSet()) { it.id }
        selection = selection.intersect(visible)
        if (visible.isEmpty()) exitSelection()
    }

    fun toast(msg: String) = scope.launch { snackbar.showSnackbar(msg) }

    Scaffold(
        containerColor = androidx.compose.ui.graphics.Color.Transparent,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text("回收站", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = { if (selecting) exitSelection() else onBack() }, enabled = !busy) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    if (selecting) {
                        TextButton(
                            onClick = { pendingRestore = selection },
                            enabled = !busy && selection.isNotEmpty()
                        ) { Text(stringResource(R.string.trash_restore_selection)) }
                    } else if (items.isNotEmpty()) {
                        TextButton(onClick = { selecting = true }, enabled = !busy) {
                            Text(stringResource(R.string.trash_select))
                        }
                        TextButton(onClick = { confirmEmpty = true }, enabled = !busy) {
                            Text("清空", color = MaterialTheme.colorScheme.error)
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = androidx.compose.ui.graphics.Color.Transparent,
                    titleContentColor = MaterialTheme.colorScheme.onBackground
                )
            )
        }
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp)
        ) {
            Text(
                "已删除的密码会在此保留 ${PasswordRepository.TRASH_RETENTION_DAYS} 天，到期自动永久删除。",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 12.dp)
            )

            if (selecting) {
                TextButton(
                    onClick = { selection = items.mapTo(HashSet()) { it.id } },
                    enabled = !busy && selection.size < items.size
                ) { Text(stringResource(R.string.list_select_visible)) }
            }

            if (items.isEmpty()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text("回收站是空的", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    items(items, key = { it.id }) { item ->
                        TrashRow(
                            item = item,
                            selected = if (selecting) item.id in selection else null,
                            enabled = !busy,
                            onToggleSelected = { checked -> selection = if (checked) selection + item.id else selection - item.id },
                            onRestore = {
                                viewModel.restore(item.id) { ok, message ->
                                    toast(if (ok) "已恢复" else message ?: "恢复失败")
                                }
                            },
                            onDelete = { confirmDelete = item }
                        )
                    }
                    item { Spacer(Modifier.height(16.dp)) }
                }
            }
        }
    }

    pendingRestore?.let { ids ->
        AlertDialog(
            onDismissRequest = { pendingRestore = null },
            title = { Text(stringResource(R.string.trash_restore_title, ids.size)) },
            text = { Text(stringResource(R.string.trash_restore_explanation)) },
            confirmButton = {
                TextButton(onClick = {
                    pendingRestore = null
                    exitSelection()
                    viewModel.restoreSelected(ids) { count, message ->
                        toast(when {
                            count == null -> message ?: "恢复失败"
                            count == 0 -> resources.getString(R.string.trash_restore_empty)
                            else -> resources.getString(R.string.trash_restore_success, count)
                        })
                    }
                }, enabled = !busy) { Text(stringResource(R.string.trash_confirm_restore)) }
            },
            dismissButton = { TextButton(onClick = { pendingRestore = null }) { Text("取消") } }
        )
    }

    confirmDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { confirmDelete = null },
            title = { Text("永久删除？") },
            text = { Text("「${target.title.ifBlank { "无标题" }}」将被永久删除，无法恢复。") },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = null
                    viewModel.deleteForever(target.id) { ok, message -> if (!ok) toast(message ?: "删除失败") }
                }) { Text("永久删除", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = null }) { Text("取消") } }
        )
    }

    if (confirmEmpty) {
        AlertDialog(
            onDismissRequest = { confirmEmpty = false },
            title = { Text("清空回收站？") },
            text = { Text("回收站中的所有项目将被永久删除，无法恢复。") },
            confirmButton = {
                TextButton(onClick = {
                    confirmEmpty = false
                    viewModel.emptyTrash { ok, message -> if (!ok) toast(message ?: "操作失败") }
                }) { Text("全部永久删除", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmEmpty = false }) { Text("取消") } }
        )
    }
}

@Composable
private fun TrashRow(
    item: PasswordEntity,
    selected: Boolean?,
    enabled: Boolean,
    onToggleSelected: (Boolean) -> Unit,
    onRestore: () -> Unit,
    onDelete: () -> Unit
) {
    SectionCard {
        val rowModifier = if (selected == null) Modifier else Modifier.toggleable(
            value = selected, enabled = enabled, role = Role.Checkbox, onValueChange = onToggleSelected
        )
        Row(rowModifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            if (selected != null) {
                Checkbox(checked = selected, onCheckedChange = null, enabled = enabled, modifier = Modifier.padding(end = 12.dp))
            }
            Column(Modifier.weight(1f)) {
                Text(
                    item.title.ifBlank { "无标题" },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                val subtitle = item.username.ifBlank { item.url }
                if (subtitle.isNotBlank()) {
                    Text(
                        subtitle,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(
                    "删除于 ${Formatters.relativeTime(item.deletedAt)}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (selected == null) {
                IconButton(onClick = onRestore, enabled = enabled) {
                    Icon(ImageVector.vectorResource(R.drawable.ic_restore_from_trash), contentDescription = "恢复", tint = MaterialTheme.colorScheme.primary)
                }
                IconButton(onClick = onDelete, enabled = enabled) {
                    Icon(ImageVector.vectorResource(R.drawable.ic_delete_forever), contentDescription = "永久删除", tint = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}

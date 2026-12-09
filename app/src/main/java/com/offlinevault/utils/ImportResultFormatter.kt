package com.offlinevault.utils

import android.content.res.Resources
import com.offlinevault.R
import com.offlinevault.data.backup.ImportResult

/** One concise result message shared by both import entry points. */
fun ImportResult.toUserMessage(resources: Resources): String {
    val firstError = errors.firstOrNull()
    val organization = buildList {
        if (createdVaults > 0) add(resources.getString(R.string.backup_vaults_created, createdVaults))
        if (createdFolders > 0) add(resources.getString(R.string.backup_folders_created, createdFolders))
    }.joinToString("\n")
    if (imported == 0 && updated == 0 && skippedDuplicates == 0 && failed == 0) {
        return firstError ?: organization.ifEmpty { "没有可导入的项目" }
    }
    val summary = "导入完成：新增 $imported 项，覆盖 $updated 项，跳过 $skippedDuplicates 项，失败 $failed 项"
    return buildString {
        append(summary)
        if (organization.isNotEmpty()) append('\n').append(organization)
        if (!firstError.isNullOrBlank()) append('\n').append(firstError)
    }
}

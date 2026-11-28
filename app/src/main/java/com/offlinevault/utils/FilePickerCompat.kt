package com.offlinevault.utils

import android.content.Intent
import android.net.Uri

object FilePickerCompat {
    /**
     * Backup files are detected by content. Avoid combining a wildcard with specific MIME
     * types: some providers mislabel CSV or JSON and the wildcard already covers both.
     */
    val importMimeTypes = arrayOf("*/*")

    /**
     * Fallback chooser for the rare device whose system DocumentsUI (ACTION_OPEN_DOCUMENT) is missing.
     * Uses ACTION_GET_CONTENT, which more apps respond to.
     */
    fun createFallbackImportChooser(): Intent =
        Intent.createChooser(buildGetContentIntent(), "选择导入文件")

    /**
     * Bare ACTION_GET_CONTENT without the chooser wrapper. Last resort for ROMs where even the
     * system chooser refuses to launch.
     */
    fun createDirectGetContentIntent(): Intent = buildGetContentIntent()

    fun extractUri(resultData: Intent?): Uri? =
        resultData?.data ?: runCatching {
            resultData?.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
        }.getOrNull()

    private fun buildGetContentIntent(): Intent =
        Intent(Intent.ACTION_GET_CONTENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
}

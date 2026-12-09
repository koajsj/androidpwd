package com.offlinevault.utils

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.result.contract.ActivityResultContracts

object FilePickerCompat {
    // Import detects the format by content: no redundant MIME array or chooser with no targets.
    internal fun createImportIntent(useFileManager: Boolean): Intent {
        val action = if (useFileManager) Intent.ACTION_GET_CONTENT else Intent.ACTION_OPEN_DOCUMENT
        return Intent(action).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            // This is a platform hint; it does not grant trust to a provider.
            putExtra(Intent.EXTRA_LOCAL_ONLY, true)
        }
    }

    internal class LocalCreateDocument(mimeType: String) : ActivityResultContracts.CreateDocument(mimeType) {
        override fun createIntent(context: Context, input: String): Intent =
            super.createIntent(context, input).putExtra(Intent.EXTRA_LOCAL_ONLY, true)
    }

    internal fun extractUri(resultData: Intent?): Uri? = try {
        resultData?.data?.takeIf(FileIo::isDocumentUri)
            ?: resultData?.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
                ?.takeIf(FileIo::isDocumentUri)
    } catch (_: RuntimeException) {
        // Some external pickers return invalid parcel data rather than a readable URI.
        null
    }
}

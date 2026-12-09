package com.offlinevault.utils

import android.content.Context
import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream

object FileIo {
    const val MAX_IMPORT_BYTES = 10 * 1024 * 1024
    // Different document URIs can refer to the same file. Serialize all app-owned writes
    // until the previous writer has closed both its provider and rollback descriptors.
    private val exportWrites = Mutex()

    /** Counts UTF-8 bytes without allocating a second copy of the input. */
    internal fun isTextWithinImportLimit(text: String, maxBytes: Int = MAX_IMPORT_BYTES): Boolean {
        if (text.length > maxBytes) return false
        var byteCount = 0
        var index = 0
        while (index < text.length) {
            val char = text[index++]
            byteCount += when {
                char.code <= 0x7f -> 1
                char.code <= 0x7ff -> 2
                char.isHighSurrogate() -> {
                    if (index == text.length || !text[index++].isLowSurrogate()) return false
                    4
                }
                char.isLowSurrogate() -> return false
                else -> 3
            }
            if (byteCount > maxBytes) return false
        }
        return true
    }

    suspend fun readText(context: Context, uri: Uri, sessionGeneration: Long): String? = withContext(Dispatchers.IO) {
        if (!isDocumentUri(uri)) return@withContext null
        try {
            ensureActive()
            SessionManager.requireActiveSession(sessionGeneration)
            val input = context.contentResolver.openInputStream(uri) ?: return@withContext null
            input.use {
                readUtf8Limited(it) {
                    ensureActive()
                    SessionManager.requireActiveSession(sessionGeneration)
                }
            }.also { SessionManager.requireActiveSession(sessionGeneration) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultLockedException) {
            throw e
        } catch (e: Exception) {
            null
        }
    }

    suspend fun writeText(
        context: Context,
        uri: Uri,
        content: String,
        sessionGeneration: Long,
        requireTruncatableFile: Boolean = false
    ): Boolean =
        withContext(Dispatchers.IO) {
            // A picker can be handled by another app. Never let its result open a local path
            // using our own process's filesystem permissions.
            if (!isDocumentUri(uri)) return@withContext false
            fun checkActive() {
                ensureActive()
                SessionManager.requireActiveSession(sessionGeneration)
            }
            exportWrites.lock()
            try {
                checkActive()
                val bytes = content.toByteArray(Charsets.UTF_8)
                try {
                    checkActive()
                    // Reject subranges: an asset output stream can silently stop writing at its
                    // declared length, then report success for an incomplete file.
                    val target = context.contentResolver.openFileDescriptor(uri, "wt")
                        ?: return@withContext false
                    var rollback: ParcelFileDescriptor? = null
                    var complete = false
                    try {
                        target.use { descriptor ->
                            checkActive()
                            if (descriptor.statSize >= 0L) {
                                val fd = descriptor.fileDescriptor
                                Os.lseek(fd, 0L, OsConstants.SEEK_SET)
                                Os.ftruncate(fd, 0L)
                                // Retain access to the same file even if provider close fails or
                                // the session is revoked while that close is in progress.
                                rollback = ParcelFileDescriptor.dup(fd)
                            } else if (requireTruncatableFile) {
                                // A pipe can forward bytes immediately; never send plaintext there.
                                return@withContext false
                            }
                            try {
                                // On Android this stream does not own the passed descriptor.
                                // Report errors to the provider before its descriptor is closed.
                                FileOutputStream(descriptor.fileDescriptor).use { output ->
                                    var offset = 0
                                    while (offset < bytes.size) {
                                        checkActive()
                                        val count = minOf(DEFAULT_BUFFER_SIZE, bytes.size - offset)
                                        output.write(bytes, offset, count)
                                        offset += count
                                    }
                                    checkActive()
                                    output.flush()
                                }
                                checkActive()
                            } catch (failure: Exception) {
                                rollback?.truncateInterruptedExport()
                                try {
                                    descriptor.closeWithError("Export interrupted")
                                } catch (_: IOException) {
                                    // Keep the original write, cancellation or session failure.
                                }
                                throw failure
                            }
                        }
                        checkActive()
                        complete = true
                        true
                    } finally {
                        rollback?.let { duplicate ->
                            if (!complete) duplicate.truncateInterruptedExport()
                            try {
                                duplicate.close()
                            } catch (_: IOException) {
                                // The provider's descriptor has already been closed.
                            }
                        }
                    }
                } finally {
                    bytes.fill(0)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VaultLockedException) {
                throw e
            } catch (e: Exception) {
                false
            } finally {
                exportWrites.unlock()
            }
        }

    private fun ParcelFileDescriptor.truncateInterruptedExport() {
        try {
            Os.ftruncate(fileDescriptor, 0L)
        } catch (_: ErrnoException) {
            // Best effort: a provider may have failed or have a copy outside this descriptor.
        }
    }

    internal fun isDocumentUri(uri: Uri): Boolean =
        uri.scheme == ContentResolver.SCHEME_CONTENT && !uri.authority.isNullOrBlank()

    internal fun readUtf8Limited(
        input: InputStream,
        maxBytes: Int = MAX_IMPORT_BYTES,
        checkActive: () -> Unit = {}
    ): String {
        val output = WipeableByteStream(maxBytes, "导入文件超过 ${maxBytes} 字节限制")
        val buffer = ByteArray(8 * 1024)
        try {
            while (true) {
                checkActive()
                val count = input.read(buffer)
                if (count < 0) break
                output.write(buffer, 0, count)
            }
            checkActive()
            return output.decodeUtf8()
        } finally {
            output.wipe()
            buffer.fill(0)
        }
    }
}

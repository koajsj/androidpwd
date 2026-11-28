package com.offlinevault.utils

import android.content.Context
import android.content.ContentResolver
import android.net.Uri
import com.offlinevault.security.SessionManager
import com.offlinevault.security.VaultLockedException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.ensureActive
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

object FileIo {
    const val MAX_IMPORT_BYTES = 10 * 1024 * 1024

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

    suspend fun writeText(context: Context, uri: Uri, content: String, sessionGeneration: Long): Boolean =
        withContext(Dispatchers.IO) {
            // A picker can be handled by another app. Never let its result open a local path
            // using our own process's filesystem permissions.
            if (!isDocumentUri(uri)) return@withContext false
            try {
                val bytes = content.toByteArray(Charsets.UTF_8)
                try {
                    ensureActive()
                    SessionManager.requireActiveSession(sessionGeneration)
                    val preferredStream = try {
                        context.contentResolver.openOutputStream(uri, "wt")
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        null
                    }
                    if (preferredStream != null) {
                        preferredStream.use {
                            ensureActive()
                            SessionManager.requireActiveSession(sessionGeneration)
                            it.write(bytes)
                            it.flush()
                        }
                        return@withContext true
                    }

                    // Some OEM document providers reject the mode argument even though they
                    // support a plain output stream. Keep this fallback in its own `use` block
                    // so both paths deterministically close the provider resource.
                    ensureActive()
                    SessionManager.requireActiveSession(sessionGeneration)
                    val fallbackStream = context.contentResolver.openOutputStream(uri)
                        ?: return@withContext false
                    fallbackStream.use {
                        ensureActive()
                        SessionManager.requireActiveSession(sessionGeneration)
                        it.write(bytes)
                        it.flush()
                    }
                    true
                } finally {
                    bytes.fill(0)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VaultLockedException) {
                throw e
            } catch (e: Exception) {
                false
            }
        }

    private fun isDocumentUri(uri: Uri): Boolean =
        uri.scheme == ContentResolver.SCHEME_CONTENT && !uri.authority.isNullOrBlank()

    internal fun readUtf8Limited(
        input: InputStream,
        maxBytes: Int = MAX_IMPORT_BYTES,
        checkActive: () -> Unit = {}
    ): String {
        val output = ImportBuffer(minOf(maxBytes, 64 * 1024))
        val buffer = ByteArray(8 * 1024)
        try {
            var total = 0
            while (true) {
                checkActive()
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                require(total <= maxBytes) { "导入文件超过 ${maxBytes} 字节限制" }
                output.write(buffer, 0, count)
            }
            checkActive()
            return output.decodeUtf8()
        } finally {
            output.wipe()
            buffer.fill(0)
        }
    }

    private class ImportBuffer(initialSize: Int) : ByteArrayOutputStream(initialSize) {
        fun decodeUtf8(): String = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(buf, 0, count))
            .toString()

        fun wipe() = buf.fill(0)
    }
}

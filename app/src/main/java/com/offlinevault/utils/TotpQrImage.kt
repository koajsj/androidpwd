package com.offlinevault.utils

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.QRCodeMultiReader
import com.offlinevault.security.SessionManager
import com.offlinevault.security.TotpProvisioning
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** Decodes one explicitly selected image entirely in memory. */
internal object TotpQrImage {
    private const val MAX_FILE_BYTES = 8 * 1024 * 1024
    private const val MAX_PIXELS = 2_000_000L
    private const val MAX_DIMENSION = 16_384

    suspend fun read(resolver: ContentResolver, uri: Uri, generation: Long): TotpProvisioning =
        withContext(Dispatchers.IO) {
            require(uri.scheme == ContentResolver.SCHEME_CONTENT && !uri.authority.isNullOrBlank())
            SessionManager.requireActiveSession(generation)
            val bytes = ByteArray(MAX_FILE_BYTES + 1)
            try {
                val input = requireNotNull(resolver.openInputStream(uri))
                val length = input.use {
                    var count = 0
                    while (count < bytes.size) {
                        ensureActive()
                        SessionManager.requireActiveSession(generation)
                        val n = it.read(bytes, count, minOf(64 * 1024, bytes.size - count))
                        if (n < 0) break
                        require(n > 0)
                        count += n
                    }
                    count
                }
                require(length in 1..MAX_FILE_BYTES)
                ensureActive()
                SessionManager.requireActiveSession(generation)
                val config = decodeImage(bytes, length)
                ensureActive()
                SessionManager.requireActiveSession(generation)
                config
            } finally {
                bytes.fill(0)
            }
        }

    private fun decodeImage(bytes: ByteArray, length: Int): TotpProvisioning {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, length, bounds)
        require(bounds.outWidth in 1..MAX_DIMENSION && bounds.outHeight in 1..MAX_DIMENSION)
        var sample = 1
        while (((bounds.outWidth + sample - 1L) / sample) * ((bounds.outHeight + sample - 1L) / sample) > MAX_PIXELS) {
            sample *= 2
        }
        val bitmap = requireNotNull(BitmapFactory.decodeByteArray(bytes, 0, length, BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
            inMutable = true
        }))
        try {
            require(bitmap.width.toLong() * bitmap.height <= MAX_PIXELS)
            val pixels = IntArray(bitmap.width * bitmap.height)
            try {
                bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
                return decodePixels(pixels, bitmap.width, bitmap.height)
            } finally {
                pixels.fill(0)
            }
        } finally {
            if (bitmap.isMutable) bitmap.eraseColor(0)
            bitmap.recycle()
        }
    }

    internal fun decodePixels(pixels: IntArray, width: Int, height: Int): TotpProvisioning {
        require(width > 0 && height > 0 && width.toLong() * height in 1..MAX_PIXELS &&
            width.toLong() * height == pixels.size.toLong())
        val source = RGBLuminanceSource(width, height, pixels)
        try {
            val results = QRCodeMultiReader().decodeMultiple(BinaryBitmap(HybridBinarizer(source)))
            try {
                require(results.size == 1)
                return TotpProvisioning.parse(results.single().text)
            } finally {
                results.forEach { it.rawBytes?.fill(0) }
            }
        } finally {
            source.matrix.fill(0)
        }
    }
}

package com.offlinevault.utils

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/** Bounded, operation-local buffer for plaintext import and backup serialization. */
internal class WipeableByteStream(
    private val limit: Int,
    private val limitMessage: String
) : ByteArrayOutputStream(minOf(limit, 64 * 1024)) {

    override fun write(value: Int) {
        reserve(1)
        super.write(value)
    }

    override fun write(bytes: ByteArray, offset: Int, length: Int) {
        reserve(length)
        super.write(bytes, offset, length)
    }

    fun decodeUtf8(): String {
        val decoded = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(buf, 0, count))
        return try {
            decoded.toString()
        } finally {
            if (decoded.hasArray()) decoded.array().fill('\u0000')
        }
    }

    fun wipe() {
        buf.fill(0)
        reset()
    }

    private fun reserve(length: Int) {
        require(length <= limit - count) { limitMessage }
        val needed = count + length
        if (needed <= buf.size) return
        val old = buf
        buf = old.copyOf(maxOf(needed, minOf(limit, old.size * 2)))
        old.fill(0)
    }
}

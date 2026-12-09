package com.offlinevault.autofill

import android.os.SystemClock
import com.offlinevault.security.KeystoreManager
import com.offlinevault.security.SessionManager
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.nio.ByteBuffer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Holds credentials captured by the autofill Save flow while the vault is locked.
 *
 * Only Keystore-encrypted bytes live in process memory between callbacks. After unlock the
 * user selects a destination; the queue is never written to disk or saved without confirmation.
 */
object PendingAutofillSave {

    data class Capture(
        val identifier: String,
        val username: String,
        val password: String,
        val capturedAt: Long = System.currentTimeMillis(),
        val requester: String = ""
    ) {
        // Shared with the encrypted queue entry, never the plaintext Capture itself.
        internal var receipt = SaveReceipt()
    }

    internal class SaveReceipt {
        enum class Status { PENDING, SAVED, UNKNOWN }

        @Volatile var status = Status.PENDING
    }

    internal data class Preview(
        val receipt: SaveReceipt,
        val identifier: String,
        val username: String,
        val requester: String,
        val expiresAt: Long
    )

    internal enum class StageResult { QUEUED, DUPLICATE, REJECTED }

    private const val MAX_PENDING_AGE_MS = 5 * 60 * 1000L
    private const val MAX_FIELD_BYTES = 64 * 1024
    private const val MAX_PENDING_CAPTURES = 4
    private const val MAX_REMEMBERED_REQUESTS = 64

    private data class PendingCapture(
        val encryptedCapture: ByteArray,
        val receipt: SaveReceipt,
        val createdAt: Long = System.currentTimeMillis()
    )

    private val pending = ArrayDeque<PendingCapture>()
    // Only opaque request identifiers, not usernames, domains, or passwords.
    private val stagedRequests = mutableMapOf<String, Long>()
    private val changes = MutableStateFlow(0L)
    internal val revision = changes.asStateFlow()

    /** The state flow carries no credentials. All updates happen under the queue monitor. */
    private fun notifyChanged() {
        changes.value += 1L
    }

    /** Failure to use the device Keystore rejects the capture instead of keeping plaintext. */
    fun set(capture: Capture): Boolean = enqueue(capture, first = false)

    @Synchronized
    internal fun stage(
        capture: Capture, requestToken: String, generation: Long = SessionManager.sessionGeneration
    ): StageResult {
        val now = SystemClock.elapsedRealtime()
        stagedRequests.values.removeAll { acceptedAt -> now - acceptedAt !in 0L until MAX_PENDING_AGE_MS }
        if (requestToken in stagedRequests) return StageResult.DUPLICATE
        if (stagedRequests.size >= MAX_REMEMBERED_REQUESTS || !enqueue(capture, first = false, generation = generation)) {
            return StageResult.REJECTED
        }
        stagedRequests[requestToken] = now
        return StageResult.QUEUED
    }

    /** A failed older save must retry before newer captures for the same account. */
    fun retry(capture: Capture): Boolean = enqueue(capture, first = true)

    @Synchronized
    private fun enqueue(capture: Capture, first: Boolean, generation: Long? = null): Boolean {
        val now = System.currentTimeMillis()
        // Expired captures must not monopolize the bounded queue while the vault stays locked.
        removeExpired(now)
        // A single consumer may be writing while four new captures arrive. Reserve one bounded
        // retry slot so cancellation/failure can put that in-flight capture back at the head.
        val capacity = MAX_PENDING_CAPTURES + if (first) 1 else 0
        if (pending.size >= capacity) return false
        val plain = try {
            encode(capture)
        } catch (_: Exception) {
            // AssistStructure comes from another app. A malformed or oversized field must only
            // drop this optional deferred save, never crash the Autofill service process.
            return false
        }
        val encrypted = try {
            KeystoreManager.wrapWithDeviceKey(plain)
        } catch (_: Exception) {
            return false
        } finally {
            plain.fill(0)
        }
        val entry = PendingCapture(encrypted, capture.receipt, capture.capturedAt)
        if (first) {
            pending.addFirst(entry)
        } else if (generation == null) {
            pending.addLast(entry)
        } else if (!SessionManager.runForGeneration(generation) { pending.addLast(entry) }) {
            // Keystore operations may finish after lock/unlock. Never queue an old capture then.
            encrypted.fill(0)
            return false
        }
        notifyChanged()
        return true
    }

    private fun removeExpired(now: Long) {
        val removed = pending.removeAll { entry ->
            val age = now - entry.createdAt
            (age < 0 || age >= MAX_PENDING_AGE_MS).also { expired ->
                if (expired) entry.encryptedCapture.fill(0)
            }
        }
        if (removed) notifyChanged()
    }

    /** Materialize only metadata while waiting for a choice; never construct a password String. */
    @Synchronized
    internal fun preview(): Preview? {
        removeExpired(System.currentTimeMillis())
        while (true) {
            val current = pending.firstOrNull() ?: return null
            try {
                val plain = KeystoreManager.unwrapWithDeviceKey(current.encryptedCapture)
                try {
                    return DataInputStream(ByteArrayInputStream(plain)).use { stream ->
                        Preview(
                            current.receipt,
                            stream.readField(),
                            stream.readField(),
                            stream.readField(),
                            current.createdAt + MAX_PENDING_AGE_MS
                        )
                    }
                } finally {
                    plain.fill(0)
                }
            } catch (_: Exception) {
                removeHead()
            }
        }
    }

    /** Never consume a newer capture in response to an older confirmation. */
    @Synchronized
    internal fun claim(receipt: SaveReceipt): Capture? = consumeHead(receipt)

    @Synchronized
    internal fun discard(receipt: SaveReceipt): Boolean {
        removeExpired(System.currentTimeMillis())
        if (pending.firstOrNull()?.receipt !== receipt) return false
        removeHead()
        return true
    }

    private fun removeHead() {
        pending.removeFirst().encryptedCapture.fill(0)
        notifyChanged()
    }

    /** Returns the oldest pending capture (if any) and removes it. */
    @Synchronized
    fun consume(): Capture? = consumeHead(null)

    private fun consumeHead(expected: SaveReceipt?): Capture? {
        removeExpired(System.currentTimeMillis())
        while (true) {
            if (expected != null && pending.firstOrNull()?.receipt !== expected) return null
            val current = pending.removeFirstOrNull() ?: return null
            notifyChanged()
            val plain = try {
                KeystoreManager.unwrapWithDeviceKey(current.encryptedCapture)
            } catch (_: Exception) {
                continue
            } finally {
                current.encryptedCapture.fill(0)
            }
            try {
                return decode(plain).copy(capturedAt = current.createdAt).also {
                    it.receipt = current.receipt
                }
            } catch (_: Exception) {
                // An invalid entry must not hide a later valid capture.
            } finally {
                plain.fill(0)
            }
        }
    }

    private fun encode(capture: Capture): ByteArray {
        val values = listOf(capture.identifier, capture.username, capture.requester, capture.password)
        val fields = arrayOfNulls<ByteArray>(values.size)
        try {
            var size = values.size * Int.SIZE_BYTES
            values.forEachIndexed { index, value ->
                require(value.length <= MAX_FIELD_BYTES) { "Autofill field is too large" }
                val bytes = value.toByteArray(Charsets.UTF_8)
                fields[index] = bytes
                require(bytes.size <= MAX_FIELD_BYTES) { "Autofill field is too large" }
                size += bytes.size
            }
            // Allocate once; a growing stream leaves additional copies of plaintext behind.
            val output = ByteBuffer.allocate(size)
            for (field in fields) {
                val bytes = checkNotNull(field)
                output.putInt(bytes.size)
                output.put(bytes)
            }
            return output.array()
        } finally {
            fields.forEach { it?.fill(0) }
        }
    }

    private fun decode(bytes: ByteArray): Capture =
        DataInputStream(ByteArrayInputStream(bytes)).use { stream ->
            Capture(
                identifier = stream.readField(),
                username = stream.readField(),
                requester = stream.readField(),
                password = stream.readField()
            )
        }

    private fun DataInputStream.readField(): String {
        val size = readInt()
        require(size in 0..MAX_FIELD_BYTES) { "Invalid autofill field length" }
        val bytes = ByteArray(size)
        return try {
            readFully(bytes)
            String(bytes, Charsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }
}

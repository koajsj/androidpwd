package com.offlinevault.data.repository

import com.offlinevault.security.SessionManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.coroutineContext

/** Never treat this as a rolled-back write or automatically replay it. Contains no user data. */
class DatabaseWriteOutcomeException(val committed: Boolean, cause: Throwable? = null) : IllegalStateException(
    if (committed) "操作已提交，请重新解锁后查看结果，不要重复提交"
    else "提交结果未确认，请重新打开列表核对，不要重复提交",
    cause
)

/** Acquire before Room transactions, never from inside a transaction owned by another writer. */
internal object DatabaseWriteGate {
    private val mutex = Mutex()

    // Room changes dispatchers inside withTransaction. Carry ownership through that handoff so
    // repository calls within the same import do not try to acquire their outer lock again.
    private class Ownership(val generation: Long) : AbstractCoroutineContextElement(Key) {
        companion object Key : CoroutineContext.Key<Ownership>
    }

    private class TransactionOwnership : AbstractCoroutineContextElement(Key) {
        companion object Key : CoroutineContext.Key<TransactionOwnership>
    }

    // Coroutines may copy ordinary exceptions at dispatcher boundaries. These private signals
    // carry the original as instance state and let us recognize an unmodified rollback signal.
    private sealed interface BodyAbort {
        val original: Exception
    }

    private class BodyFailure(override val original: Exception) : RuntimeException(null, original), BodyAbort

    // Keep cancellation a cancellation while it crosses the transaction boundary.
    private class BodyCancellation(override val original: CancellationException) : CancellationException(), BodyAbort {
        init { initCause(original) }
    }

    /**
     * [transaction] must return only after commit, or rethrow its block's abort after rollback.
     * A different transaction failure after the block has started leaves the outcome unknown.
     */
    suspend fun <T> withTransaction(
        transaction: suspend (suspend () -> T) -> T,
        block: suspend () -> T
    ): T {
        var committed = false
        var bodyEntered = false
        var bodyAbort: Exception? = null
        try {
            return withWrite {
                val generation = checkNotNull(coroutineContext[Ownership]).generation
                if (coroutineContext[TransactionOwnership] != null) {
                    return@withWrite SessionManager.withActiveSession(generation) { block() }
                }
                SessionManager.withDatabaseWrite(generation) {
                    val result = transaction {
                        withContext(TransactionOwnership()) {
                            bodyEntered = true
                            try {
                                SessionManager.withActiveSession(generation) {
                                    coroutineContext.ensureActive()
                                    // A final DAO can return without suspending; leave Room's
                                    // body by throwing if it was canceled before commit.
                                    block().also { coroutineContext.ensureActive() }
                                }
                            } catch (e: Exception) {
                                val abort = if (e is CancellationException) BodyCancellation(e) else BodyFailure(e)
                                bodyAbort = abort
                                throw abort
                            }
                        }
                    }
                    committed = true
                    // Do not release plaintext write results into a later or locked session.
                    if (!SessionManager.isUnlocked || SessionManager.sessionGeneration != generation) {
                        throw DatabaseWriteOutcomeException(committed = true)
                    }
                    result
                }
            }
        } catch (e: DatabaseWriteOutcomeException) {
            throw e
        } catch (e: Exception) {
            if (!committed && e is BodyAbort && e === bodyAbort && e.suppressed.isEmpty()) throw e.original
            if (committed || bodyEntered) throw DatabaseWriteOutcomeException(committed, e)
            throw e
        }
    }

    suspend fun <T> withWrite(block: suspend () -> T): T {
        val ownership = coroutineContext[Ownership]
        val generation = ownership?.generation ?: SessionManager.requireActiveSession()
        if (ownership != null) {
            SessionManager.requireActiveSession(generation)
            return block()
        }
        return mutex.withLock {
            // A writer queued in session A must not gain permission from a later session B.
            SessionManager.requireActiveSession(generation)
            withContext(Ownership(generation)) { block() }
        }
    }
}

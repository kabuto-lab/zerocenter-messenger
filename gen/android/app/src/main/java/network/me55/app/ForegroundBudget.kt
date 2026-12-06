package network.me55.app

/** Nonsecret lifetime state, independent of the node, profile and wall clock. */
internal data class ForegroundBudgetRecord(
    val version: Int,
    val exhausted: Boolean,
    val startedElapsed: Long,
    val deadlineElapsed: Long,
    val bootCount: Int
) {
    companion object {
        fun exhausted() = ForegroundBudgetRecord(1, true, 0L, 0L, 0)
    }
}

internal sealed class ForegroundAllowance {
    object Visible : ForegroundAllowance()
    data class Background(val remainingMs: Long) : ForegroundAllowance()
    object Exhausted : ForegroundAllowance()
}

/**
 * One persisted budget per absence of the UI. Recreating this object does not
 * renew it. An elapsed-realtime deadline belongs to one boot only; reboot or
 * an unreadable clock fails closed until the user makes the UI visible again.
 */
internal class ForegroundBudget(
    private val store: Store,
    private val clock: Clock,
    private val budgetMs: Long
) {
    interface Store {
        /** Missing is null; malformed/partial records must throw. */
        fun read(): ForegroundBudgetRecord?
        /** Must synchronously persist before reporting success. Null resets. */
        fun write(record: ForegroundBudgetRecord?): Boolean
    }

    interface Clock {
        fun elapsedRealtime(): Long
        fun bootCount(): Int
    }

    private var visible = false
    private var active = ForegroundBudgetRecord.exhausted()

    init {
        require(budgetMs > 0L)
    }

    fun onStart(uiVisible: Boolean): ForegroundAllowance {
        visible = false
        active = ForegroundBudgetRecord.exhausted()
        return try {
            if (uiVisible) {
                if (!store.write(null)) return ForegroundAllowance.Exhausted
                visible = true
                return ForegroundAllowance.Visible
            }
            val saved = store.read()
            val candidate = saved ?: run {
                val now = clock.elapsedRealtime()
                val boot = clock.bootCount()
                if (now < 0L || now > Long.MAX_VALUE - budgetMs || boot < 0) {
                    return ForegroundAllowance.Exhausted
                }
                ForegroundBudgetRecord(1, false, now, now + budgetMs, boot)
            }
            val allowance = remaining(candidate)
            if (allowance !is ForegroundAllowance.Background) return allowance
            // A cold/null-intent start may acquire the lease only after this
            // deadline is durable. Repeated starts never write a later one.
            if (saved == null && !store.write(candidate)) return ForegroundAllowance.Exhausted
            active = candidate
            allowance
        } catch (_: Exception) {
            ForegroundAllowance.Exhausted
        }
    }

    fun remaining(): ForegroundAllowance = if (visible) {
        ForegroundAllowance.Visible
    } else {
        try {
            remaining(active)
        } catch (_: Exception) {
            ForegroundAllowance.Exhausted
        }
    }

    /** Both Android timeout callbacks persist a tombstone, not a fresh budget. */
    fun exhaust(): Boolean {
        visible = false
        active = ForegroundBudgetRecord.exhausted()
        return try {
            store.write(active)
        } catch (_: Exception) {
            false
        }
    }

    private fun remaining(record: ForegroundBudgetRecord): ForegroundAllowance {
        val now = clock.elapsedRealtime()
        if (record.version != 1 || record.exhausted || record.bootCount < 0 ||
            record.bootCount != clock.bootCount() || record.startedElapsed < 0L ||
            record.startedElapsed > Long.MAX_VALUE - budgetMs ||
            record.deadlineElapsed != record.startedElapsed + budgetMs ||
            now < record.startedElapsed || now >= record.deadlineElapsed
        ) {
            return ForegroundAllowance.Exhausted
        }
        return ForegroundAllowance.Background(record.deadlineElapsed - now)
    }
}

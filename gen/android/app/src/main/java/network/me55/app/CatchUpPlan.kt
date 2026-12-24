package network.me55.app

/** [revision] grows with every stored change: messages, receipts, connections. */
internal data class NetworkStatus(val connected: Int, val revision: Long) {
    companion object {
        /** Format of `nativeNetworkStatus` in `src/mobile.rs`. */
        fun parse(text: String): NetworkStatus? {
            val parts = text.split(' ')
            if (parts.size != 2) return null
            return NetworkStatus(parts[0].toIntOrNull() ?: return null, parts[1].toLongOrNull() ?: return null)
        }
    }
}

/**
 * When one background check may end. The node asks a keeper for new messages
 * right after connecting and then every 15 seconds, so [QUIET_MS] without a
 * change covers two more answers. The node does not report "nothing left".
 */
internal class CatchUpPlan(private val startedAt: Long) {
    enum class End { NoNetwork, Done, OutOfTime }

    private var connectedOnce = false
    private var revision = -1L
    private var changedAt = startedAt

    /** Null: keep going. [now] is a monotonic clock in milliseconds. */
    fun next(now: Long, status: NetworkStatus?): End? {
        if (status != null) {
            if (status.connected > 0) connectedOnce = true
            if (status.revision != revision) {
                revision = status.revision
                changedAt = now
            }
        }
        return when {
            now - startedAt >= LIMIT_MS -> End.OutOfTime
            !connectedOnce -> if (now - startedAt >= CONNECT_MS) End.NoNetwork else null
            now - changedAt >= QUIET_MS -> End.Done
            else -> null
        }
    }

    companion object {
        const val START_MS = 60_000L
        const val CONNECT_MS = 60_000L
        const val QUIET_MS = 35_000L
        /** Well below the 10 minutes Android gives one job. */
        const val LIMIT_MS = 4 * 60_000L
        const val POLL_MS = 2_000L
    }
}

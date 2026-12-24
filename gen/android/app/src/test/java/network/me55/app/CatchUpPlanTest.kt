package network.me55.app

import network.me55.app.CatchUpPlan.Companion.CONNECT_MS
import network.me55.app.CatchUpPlan.Companion.LIMIT_MS
import network.me55.app.CatchUpPlan.Companion.QUIET_MS
import org.junit.Assert.*
import org.junit.Test

class CatchUpPlanTest {
    private val t0 = 1_000L

    @Test
    fun givesUpWithoutConnection() {
        val plan = CatchUpPlan(t0)
        assertNull(plan.next(t0 + CONNECT_MS - 1, NetworkStatus(0, 5)))
        assertEquals(CatchUpPlan.End.NoNetwork, plan.next(t0 + CONNECT_MS, NetworkStatus(0, 5)))
    }

    @Test
    fun silentNodeCountsAsNoConnection() {
        val plan = CatchUpPlan(t0)
        assertNull(plan.next(t0, null))
        assertEquals(CatchUpPlan.End.NoNetwork, plan.next(t0 + CONNECT_MS, null))
    }

    @Test
    fun endsAfterAQuietPeriodCountedFromTheLastChange() {
        val plan = CatchUpPlan(t0)
        assertNull(plan.next(t0, NetworkStatus(1, 1)))
        val message = t0 + QUIET_MS - 1
        assertNull(plan.next(message, NetworkStatus(1, 2)))
        assertNull(plan.next(message + QUIET_MS - 1, NetworkStatus(1, 2)))
        assertEquals(CatchUpPlan.End.Done, plan.next(message + QUIET_MS, NetworkStatus(1, 2)))
    }

    @Test
    fun shortLossOfConnectionDoesNotEndTheCheckEarly() {
        val plan = CatchUpPlan(t0)
        assertNull(plan.next(t0, NetworkStatus(1, 1)))
        assertNull(plan.next(t0 + CONNECT_MS, NetworkStatus(0, 2)))
    }

    @Test
    fun endlessActivityIsLimited() {
        val plan = CatchUpPlan(t0)
        var revision = 0L
        var now = t0
        while (now < t0 + LIMIT_MS) {
            assertNull(plan.next(now, NetworkStatus(1, ++revision)))
            now += 1_000L
        }
        assertEquals(CatchUpPlan.End.OutOfTime, plan.next(now, NetworkStatus(1, ++revision)))
    }

    @Test
    fun parsesOnlyTheNativeFormat() {
        assertEquals(NetworkStatus(2, 31), NetworkStatus.parse("2 31"))
        for (bad in listOf("", "2", "2 x", "a 1", "1 2 3")) assertNull(bad, NetworkStatus.parse(bad))
    }
}

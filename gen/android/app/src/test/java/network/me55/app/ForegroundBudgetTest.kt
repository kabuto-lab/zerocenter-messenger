package network.me55.app

import org.junit.Assert.*
import org.junit.Test

class ForegroundBudgetTest {
    private val tenMinutes = 600_000L

    private class TestClock(var now: Long = 10_000L, var boot: Int = 7) : ForegroundBudget.Clock {
        var broken = false
        override fun elapsedRealtime(): Long {
            check(!broken)
            return now
        }
        override fun bootCount(): Int {
            check(!broken)
            return boot
        }
    }

    private class MemoryDisk(var record: ForegroundBudgetRecord? = null) : ForegroundBudget.Store {
        var readBroken = false
        var writeSucceeds = true
        var writeThrows = false
        var writes = 0
        override fun read(): ForegroundBudgetRecord? {
            check(!readBroken)
            return record
        }
        override fun write(record: ForegroundBudgetRecord?): Boolean {
            writes++
            check(!writeThrows)
            if (!writeSucceeds) return false
            this.record = record
            return true
        }
    }

    private fun owner(disk: MemoryDisk, clock: TestClock) = ForegroundBudget(disk, clock, tenMinutes)
    private fun remaining(milliseconds: Long) = ForegroundAllowance.Background(milliseconds)

    @Test
    fun coldBackgroundOrNullIntentPersistsBeforeGrantingTenMinutes() {
        val disk = MemoryDisk()
        val clock = TestClock()
        val budget = owner(disk, clock)
        assertEquals(remaining(tenMinutes), budget.onStart(uiVisible = false))
        assertEquals(ForegroundBudgetRecord(1, false, 10_000L, 610_000L, 7), disk.record)
        assertEquals(1, disk.writes)
    }

    @Test
    fun repeatedBackgroundStartsAndHeartbeatReadsNeverExtendTheDeadline() {
        val disk = MemoryDisk()
        val clock = TestClock()
        val budget = owner(disk, clock)
        budget.onStart(false)
        val original = disk.record
        for (minute in 1L..9L) {
            clock.now = 10_000L + minute * 60_000L
            assertEquals(remaining(tenMinutes - minute * 60_000L), budget.onStart(false))
            repeat(10) {
                assertEquals(remaining(tenMinutes - minute * 60_000L), budget.remaining())
            }
            assertEquals(original, disk.record)
        }
        assertEquals(1, disk.writes)
    }

    @Test
    fun serviceRecreationAndColdProcessReloadReturnOnlyPersistedRemainder() {
        val disk = MemoryDisk()
        val clock = TestClock()
        owner(disk, clock).onStart(false)
        clock.now += 240_000L
        // A replacement Service has no old Handler or in-memory budget.
        assertEquals(remaining(360_000L), owner(disk, clock).onStart(false))
        clock.now += 180_000L
        // A fresh store instance models reloading the same durable record in
        // another process, with no static deadline carried over.
        val reloadedDisk = MemoryDisk(disk.record!!.copy())
        assertEquals(remaining(180_000L), owner(reloadedDisk, clock).onStart(false))
        assertEquals(0, reloadedDisk.writes)
        assertEquals(disk.record, reloadedDisk.record)
    }

    @Test
    fun elapsedDeadlineExpiresEvenIfHandlerWasSuspendedDuringSleep() {
        val disk = MemoryDisk()
        val clock = TestClock()
        val budget = owner(disk, clock)
        budget.onStart(false)
        clock.now += tenMinutes
        assertEquals(ForegroundAllowance.Exhausted, budget.remaining())
        assertEquals(ForegroundAllowance.Exhausted, owner(disk, clock).onStart(false))
        clock.now += tenMinutes
        assertEquals(ForegroundAllowance.Exhausted, owner(disk, clock).onStart(false))
        assertEquals(1, disk.writes)
    }

    @Test
    fun onlyExplicitVisibleUiResetsAnExpiredBudget() {
        val disk = MemoryDisk()
        val clock = TestClock()
        val budget = owner(disk, clock)
        budget.onStart(false)
        clock.now += tenMinutes
        assertEquals(ForegroundAllowance.Exhausted, budget.onStart(false))
        assertEquals(ForegroundAllowance.Visible, budget.onStart(true))
        assertNull(disk.record)
        clock.now += 5 * tenMinutes
        assertEquals(ForegroundAllowance.Visible, budget.remaining())
        assertEquals(remaining(tenMinutes), budget.onStart(false))
        assertEquals(clock.now + tenMinutes, disk.record!!.deadlineElapsed)
    }

    @Test
    fun bootChangeUnreadableClockAndElapsedRollbackFailClosed() {
        val disk = MemoryDisk()
        val clock = TestClock()
        owner(disk, clock).onStart(false)
        clock.boot++
        assertEquals(ForegroundAllowance.Exhausted, owner(disk, clock).onStart(false))
        clock.boot--
        clock.now = 9_999L
        assertEquals(ForegroundAllowance.Exhausted, owner(disk, clock).onStart(false))
        clock.now = 11_000L
        clock.broken = true
        assertEquals(ForegroundAllowance.Exhausted, owner(disk, clock).onStart(false))
        assertEquals(1, disk.writes)
    }

    @Test
    fun corruptPartialUnknownVersionOrOverlongDeadlineCannotCreateNewBudget() {
        val clock = TestClock()
        val valid = ForegroundBudgetRecord(1, false, clock.now, clock.now + tenMinutes, clock.boot)
        for (invalid in listOf(
            valid.copy(version = 2),
            valid.copy(startedElapsed = -1L),
            valid.copy(deadlineElapsed = valid.deadlineElapsed + 1L),
            valid.copy(deadlineElapsed = Long.MAX_VALUE),
            valid.copy(bootCount = -1)
        )) {
            val disk = MemoryDisk(invalid)
            assertEquals(ForegroundAllowance.Exhausted, owner(disk, clock).onStart(false))
            assertEquals(invalid, disk.record)
            assertEquals(0, disk.writes)
        }
        val malformed = MemoryDisk().apply { readBroken = true }
        assertEquals(ForegroundAllowance.Exhausted, owner(malformed, clock).onStart(false))
        assertEquals(0, malformed.writes)
    }

    @Test
    fun failedPersistenceCannotGrantBackgroundOrVisibleLeaseAllowance() {
        val clock = TestClock()
        for (throws in listOf(false, true)) {
            val disk = MemoryDisk().apply { writeSucceeds = false; writeThrows = throws }
            val budget = owner(disk, clock)
            assertEquals(ForegroundAllowance.Exhausted, budget.onStart(false))
            assertEquals(ForegroundAllowance.Exhausted, budget.remaining())
            assertEquals(ForegroundAllowance.Exhausted, budget.onStart(true))
            assertEquals(ForegroundAllowance.Exhausted, budget.remaining())
            assertNull(disk.record)
        }
    }

    @Test
    fun platformTimeoutDurablyExhaustsEvenAnOtherwiseVisibleService() {
        val disk = MemoryDisk()
        val clock = TestClock()
        val budget = owner(disk, clock)
        budget.onStart(true)
        assertTrue(budget.exhaust())
        assertEquals(ForegroundAllowance.Exhausted, budget.remaining())
        assertEquals(ForegroundBudgetRecord.exhausted(), disk.record)
        assertEquals(ForegroundAllowance.Exhausted, owner(MemoryDisk(disk.record), clock).onStart(false))
        // The second timeout overload takes this same idempotent path.
        assertTrue(budget.exhaust())
        assertEquals(ForegroundBudgetRecord.exhausted(), disk.record)
        assertEquals(ForegroundAllowance.Visible, budget.onStart(true))
    }

    @Test
    fun exhaustionWriteFailureStillRevokesTheCurrentAllowanceImmediately() {
        val disk = MemoryDisk()
        val clock = TestClock()
        val budget = owner(disk, clock)
        budget.onStart(false)
        val previous = disk.record
        disk.writeSucceeds = false
        assertFalse(budget.exhaust())
        assertEquals(ForegroundAllowance.Exhausted, budget.remaining())
        assertEquals(previous, disk.record)
    }

    @Test
    fun missingBootMarkerAndClockOverflowCannotArmColdStart() {
        for (clock in listOf(
            TestClock(boot = -1),
            TestClock(now = -1L),
            TestClock(now = Long.MAX_VALUE - tenMinutes + 1)
        )) {
            val disk = MemoryDisk()
            assertEquals(ForegroundAllowance.Exhausted, owner(disk, clock).onStart(false))
            assertEquals(0, disk.writes)
        }
    }
}

package network.me55.app

import org.junit.Assert.*
import org.junit.Test

class UiPresenceTest {
    @Test
    fun oneActivityAppearsAndLeaves() {
        val ui = UiPresence()
        assertFalse(ui.visible)
        assertTrue(ui.onStart())
        assertTrue(ui.visible)
        assertTrue(ui.onStop())
        assertFalse(ui.visible)
    }

    @Test
    fun oldActivityStoppingAfterTheNewOneStartedDoesNotHideTheUi() {
        val ui = UiPresence()
        assertTrue(ui.onStart())
        assertFalse(ui.onStart())
        assertFalse(ui.onStop())
        assertTrue(ui.visible)
        assertTrue(ui.onStop())
    }

    @Test
    fun strayStopIsIgnored() {
        val ui = UiPresence()
        assertFalse(ui.onStop())
        assertTrue(ui.onStart())
    }
}

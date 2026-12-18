package network.me55.app

import network.me55.app.VoiceSession.Phase
import org.junit.Assert.*
import org.junit.Test

class VoiceSessionTest {
    private class FakeHost : VoiceSession.Host {
        var focusAvailable = true
        var call = false
        var callStartsDuringFocusRequest = false
        var focusHeld = 0
        var screenOn = false
        val events = mutableListOf<String>()

        override fun requestAudioFocus(): Boolean {
            if (callStartsDuringFocusRequest) call = true
            if (focusAvailable) focusHeld++
            return focusAvailable
        }
        override fun abandonAudioFocus() { focusHeld-- }
        override fun callActive() = call
        override fun keepScreenOn(on: Boolean) { screenOn = on }
        override fun interrupted(reason: String) { events += reason }
    }

    private val host = FakeHost()
    private val session = VoiceSession(host).apply { onVisible() }

    private fun assertReleased() {
        assertEquals(Phase.Idle, session.phase)
        assertEquals(0, host.focusHeld)
        assertFalse(host.screenOn)
    }

    @Test
    fun normalRecordingHoldsFocusAndScreenAndReportsNothing() {
        session.onMicrophoneGranted()
        assertNull(session.start())
        assertEquals(Phase.Recording, session.phase)
        assertEquals(1, host.focusHeld)
        assertTrue(host.screenOn)
        session.stop()
        session.stop()
        assertReleased()
        assertTrue(host.events.isEmpty())
    }

    @Test
    fun repeatedStartTakesFocusOnce() {
        assertNull(session.start())
        assertNull(session.start())
        session.onMicrophoneGranted()
        assertEquals(Phase.Recording, session.phase)
        assertEquals(1, host.focusHeld)
        session.stop()
        assertReleased()
    }

    @Test
    fun leavingTheScreenInterruptsOnce() {
        session.start()
        session.onHidden()
        session.onHidden()
        session.onAudioFocusLost()
        assertEquals(listOf("background"), host.events)
        assertReleased()
    }

    @Test
    fun grantedMicrophoneWithoutARecordingIsAlsoClosedInBackground() {
        session.onMicrophoneGranted()
        session.onHidden()
        assertEquals(listOf("background"), host.events)
        assertReleased()
    }

    @Test
    fun startAfterLeavingTheScreenIsRefusedUntilVisibleAgain() {
        session.onMicrophoneGranted()
        session.onHidden()
        assertEquals("background", session.start())
        assertReleased()
        session.onVisible()
        assertNull(session.start())
    }

    @Test
    fun focusLossNamesACallApartFromAnotherApplication() {
        session.start()
        session.onAudioFocusLost()
        session.start()
        host.call = true
        session.onAudioFocusLost()
        assertEquals(listOf("audio_focus", "call"), host.events)
        assertReleased()
    }

    @Test
    fun startDuringACallOrWithoutFocusIsRefusedAndLeavesNothingHeld() {
        host.call = true
        assertEquals("call", session.start())
        host.call = false
        host.focusAvailable = false
        assertEquals("audio_focus", session.start())
        host.callStartsDuringFocusRequest = true
        assertEquals("call", session.start())
        assertReleased()
        assertTrue(host.events.isEmpty())
    }

    @Test
    fun nothingIsReportedWhenTheMicrophoneIsNotInUse() {
        session.onAudioFocusLost()
        session.onHidden()
        assertTrue(host.events.isEmpty())
    }
}

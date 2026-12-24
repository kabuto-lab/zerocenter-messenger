package network.me55.app

/**
 * Microphone use of one WebView page. Main thread only.
 *
 * Armed: the page was given the microphone but has not reported a recording.
 * An interruption is reported once; the page then stops its recorder and keeps
 * what was recorded. A new recording always needs a new user action.
 */
internal class VoiceSession(private val host: Host) {
    interface Host {
        fun requestAudioFocus(): Boolean
        fun abandonAudioFocus()
        fun callActive(): Boolean
        fun keepScreenOn(on: Boolean)
        fun interrupted(reason: String)
    }

    enum class Phase { Idle, Armed, Recording }

    var phase = Phase.Idle
        private set
    var visible = false
        private set

    fun onVisible() {
        visible = true
    }

    /** Background, screen off, or an Activity about to be recreated. */
    fun onHidden() {
        visible = false
        interrupt("background")
    }

    fun onMicrophoneGranted() {
        if (phase == Phase.Idle) phase = Phase.Armed
    }

    /** @return null when recording may go on, otherwise why it must stop now. */
    fun start(): String? {
        if (phase == Phase.Recording) return null
        val refusal = when {
            !visible -> "background"
            host.callActive() -> "call"
            !host.requestAudioFocus() -> if (host.callActive()) "call" else "audio_focus"
            else -> null
        }
        if (refusal != null) {
            phase = Phase.Idle
            return refusal
        }
        phase = Phase.Recording
        host.keepScreenOn(true)
        return null
    }

    fun stop() {
        val wasRecording = phase == Phase.Recording
        phase = Phase.Idle
        if (wasRecording) {
            host.keepScreenOn(false)
            host.abandonAudioFocus()
        }
    }

    fun onAudioFocusLost() {
        if (phase == Phase.Recording) interrupt(if (host.callActive()) "call" else "audio_focus")
    }

    private fun interrupt(reason: String) {
        if (phase == Phase.Idle) return
        stop()
        host.interrupted(reason)
    }
}

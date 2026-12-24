package network.me55.app

/**
 * How many Activities are on screen. A new MainActivity can start before the
 * old one stops; the old one must then not announce that the UI is gone.
 */
internal class UiPresence {
    // Written on the main thread, read by the background check too.
    @Volatile
    private var started = 0

    val visible get() = started > 0

    /** True when the UI has just appeared. */
    fun onStart(): Boolean = started++ == 0

    /** True when the last Activity has left the screen. */
    fun onStop(): Boolean {
        if (started == 0) return false
        return --started == 0
    }

    companion object {
        /** Changed on the main thread only. */
        val shared = UiPresence()
    }
}

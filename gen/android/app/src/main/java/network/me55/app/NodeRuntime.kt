package network.me55.app

import android.content.Context
import android.util.Log

/**
 * Process bridge to the Rust NodeCoordinator (`src/mobile.rs`).
 *
 * Loads the ME55 native library (same cdylib Tauri uses) and installs the
 * Application context so Keystore / getFilesDir work without a live Activity.
 * UI, Service and the periodic check hold independent leases; releasing one
 * does not stop the node while another is held, and there is never a second
 * node.
 */
object NodeRuntime {
    private const val TAG = "ME55NodeRuntime"
    private const val SERVICE_TOKEN = 0L
    /** Same value as ACTIVITY_OWNER_TOKEN in `src/mobile.rs`. */
    private const val ACTIVITY_TOKEN = 1L
    private const val WORK_TOKEN = 2L

    @Volatile
    private var loaded = false

    @Synchronized
    fun ensureLoaded(context: Context) {
        if (!loaded) {
            // [lib] name = ME55_messenger → libME55_messenger.so
            System.loadLibrary("ME55_messenger")
            loaded = true
            Log.i(TAG, "Loaded native library ME55_messenger")
        }
        nativeInstallContext(context.applicationContext)
    }

    fun acquireService(context: Context) {
        ensureLoaded(context)
        nativeAcquire(SERVICE_TOKEN)
    }

    fun releaseService() {
        if (loaded) nativeRelease(SERVICE_TOKEN)
    }

    /** The UI came to the screen. See [UiPresence] for several Activities. */
    fun acquireActivity(context: Context) {
        ensureLoaded(context)
        nativeAcquire(ACTIVITY_TOKEN)
    }

    fun releaseActivity() {
        if (loaded) nativeRelease(ACTIVITY_TOKEN)
    }

    /** Blocks until the node runs, fails or [timeoutMs] passes. Not on main. */
    fun acquireWork(context: Context, timeoutMs: Long): Boolean {
        ensureLoaded(context)
        return nativeAcquireAndWait(WORK_TOKEN, timeoutMs)
    }

    fun releaseWork() {
        if (loaded) nativeRelease(WORK_TOKEN)
    }

    fun statusJson(): String {
        return if (loaded) nativeStatusJson() else "{\"phase\":\"stopped\",\"generation\":0}"
    }

    /** Null when the node does not answer. Blocks, not on main. */
    internal fun networkStatus(): NetworkStatus? =
        if (loaded) NetworkStatus.parse(nativeNetworkStatus()) else null

    /** A received recording, null when there is none. Blocks, not on main. */
    internal fun voice(id: Long): ByteArray? = if (loaded) nativeVoice(id) else null

    // Which Activity the Tauri window belongs to, see `src/android_ui_host.rs`.
    // Ids are WryActivity.id.
    fun activityCreated(id: Int) {
        if (loaded) nativeActivityCreated(id)
    }

    fun activityLeaving(id: Int) {
        if (loaded) nativeActivityLeaving(id)
    }

    fun activityGone(id: Int) {
        if (loaded) nativeActivityGone(id)
    }

    private external fun nativeInstallContext(context: Context)
    private external fun nativeAcquire(token: Long)
    private external fun nativeRelease(token: Long)
    private external fun nativeAcquireAndWait(token: Long, timeoutMs: Long): Boolean
    private external fun nativeStatusJson(): String
    private external fun nativeNetworkStatus(): String
    private external fun nativeVoice(id: Long): ByteArray?
    private external fun nativeActivityCreated(id: Int)
    private external fun nativeActivityLeaving(id: Int)
    private external fun nativeActivityGone(id: Int)
}

package network.me55.app

import android.content.Context
import android.util.Log

/**
 * Process bridge to the Rust [NodeCoordinator].
 *
 * Loads the ME55 native library (same cdylib Tauri uses) and installs the
 * Application context so Keystore / getFilesDir work without a live Activity.
 * Activity and Service hold independent leases; releasing one does not stop
 * the node while the other is held.
 */
object NodeRuntime {
    private const val TAG = "ME55NodeRuntime"
    const val SERVICE_TOKEN = 0L
    const val ACTIVITY_TOKEN = 1L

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

    fun acquireActivity(context: Context) {
        ensureLoaded(context)
        nativeAcquire(ACTIVITY_TOKEN)
    }

    fun releaseActivity() {
        if (loaded) nativeRelease(ACTIVITY_TOKEN)
    }

    fun statusJson(): String {
        return if (loaded) nativeStatusJson() else "{\"phase\":\"stopped\",\"generation\":0}"
    }

    /** Wait until the node is Running, or throw on Failed. */
    fun waitRunning(timeoutMs: Long): Boolean {
        return nativeWaitRunning(timeoutMs)
    }

    private external fun nativeInstallContext(context: Context)
    private external fun nativeAcquire(token: Long)
    private external fun nativeRelease(token: Long)
    private external fun nativeStatusJson(): String
    private external fun nativeWaitRunning(timeoutMs: Long): Boolean
}

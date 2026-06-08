package network.me55.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log

/**
 * ME55 foreground Service (M5).
 *
 * The P2P node does NOT run inside this Service. It runs on a leaked tokio
 * runtime in the Activity process (see `src/mobile.rs`), spawned from Tauri's
 * `setup` hook. That node survives Activity destruction *as long as the
 * process is not killed*. The sole job of this Service is to PIN that process
 * by being a foreground service with a persistent notification, so Android
 * does not reclaim the process when the UI is backgrounded — which is exactly
 * what makes background message receive work (M5 v1).
 *
 * It also owns the notification channels:
 *  - a LOW-importance channel for the persistent "running" notification, and
 *  - a DEFAULT-importance channel for inbound-message alerts, which the Rust
 *    side posts into via JNI (see `src/gui/android_notify.rs`). The channel id
 *    here MUST match `MSG_CHANNEL_ID` in that Rust file.
 *
 * foregroundServiceType is `dataSync` (declared in the manifest) — the honest
 * type for a sync/messaging daemon. NOTE: on Android 15+ (targetSdk 35+) the
 * system caps `dataSync` foreground services at ~6h per 24h while the app is
 * backgrounded, after which `onTimeout` fires; we stop gracefully there. A
 * longer-lived background story (a different FGS type, or restart-on-foreground)
 * is future work beyond M5 v1.
 */
class ME55Service : Service() {

    companion object {
        private const val TAG = "ME55Service"

        // Persistent "running" notification.
        const val RUNNING_CHANNEL_ID = "me55_running"
        private const val RUNNING_NOTIFICATION_ID = 1

        // Inbound-message alerts. MUST match MSG_CHANNEL_ID in
        // src/gui/android_notify.rs.
        const val MSG_CHANNEL_ID = "me55_messages"

        /** Create both notification channels (idempotent, API 26+). Called by
         * the Service on start; safe to call more than once. */
        fun ensureChannels(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE)
                as NotificationManager

            val running = NotificationChannel(
                RUNNING_CHANNEL_ID,
                "ME55 background service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Keeps ME55 connected so messages arrive in the background"
                setShowBadge(false)
            }
            nm.createNotificationChannel(running)

            val messages = NotificationChannel(
                MSG_CHANNEL_ID,
                "Messages",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Incoming ME55 messages"
            }
            nm.createNotificationChannel(messages)
        }
    }

    override fun onCreate() {
        super.onCreate()
        ensureChannels(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notification = buildRunningNotification()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    RUNNING_NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                )
            } else {
                startForeground(RUNNING_NOTIFICATION_ID, notification)
            }
            Log.i(TAG, "ME55Service started in foreground (dataSync)")
        } catch (e: Exception) {
            // e.g. ForegroundServiceStartNotAllowedException if started from
            // the background on API 31+, or the dataSync time cap on API 35+.
            Log.e(TAG, "startForeground failed: ${e.message}", e)
            stopSelf()
            return START_NOT_STICKY
        }
        // START_STICKY: if the system kills us under memory pressure, ask it to
        // recreate the service (best-effort; vendor killers may ignore it).
        return START_STICKY
    }

    /**
     * Android 15+ data-sync time-limit callback. We must stop within a few
     * seconds or the system raises ForegroundServiceDidNotStopInTimeException.
     */
    override fun onTimeout(startId: Int) {
        Log.w(TAG, "ME55Service hit the dataSync foreground time limit; stopping")
        stopSelf()
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "ME55Service hit the dataSync foreground time limit (type=$fgsType); stopping")
        stopSelf()
    }

    // Not a bound service — the node runs in-process, not here.
    override fun onBind(intent: Intent?): IBinder? = null

    private fun buildRunningNotification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, RUNNING_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            // android.R.drawable.stat_notify_sync — guaranteed-present system icon.
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("ME55 is running")
            .setContentText("Connected so messages arrive in the background")
            .setOngoing(true)
            .build()
    }
}

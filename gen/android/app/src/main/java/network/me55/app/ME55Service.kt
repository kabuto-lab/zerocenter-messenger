package network.me55.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import org.json.JSONObject

/**
 * ME55 foreground Service (P15/P16).
 *
 * Holds Service lease token 0 on the process [NodeRuntime] / Rust
 * NodeCoordinator so the real node can run without a visible Activity.
 * Background budget after the UI leaves is at most [BACKGROUND_BUDGET_MS]
 * (10 minutes); repeating start intents in the background do not extend it.
 * Both onTimeout overloads release the lease immediately.
 */
class ME55Service : Service() {

    companion object {
        private const val TAG = "ME55Service"

        const val RUNNING_CHANNEL_ID = "me55_running"
        private const val RUNNING_NOTIFICATION_ID = 1
        const val MSG_CHANNEL_ID = "me55_messages"

        /** P16 contract: limited catch-up after leaving the UI. */
        const val BACKGROUND_BUDGET_MS = 10 * 60 * 1000L

        const val ACTION_UI_VISIBLE = "network.me55.app.ACTION_UI_VISIBLE"
        const val ACTION_UI_HIDDEN = "network.me55.app.ACTION_UI_HIDDEN"

        // SharedPreferences updates memory even when commit() fails. Do not
        // mistake that unpersisted value for durable state in a new Service.
        @Volatile
        private var budgetPersistenceFailed = false

        fun ensureChannels(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE)
                as NotificationManager

            val running = NotificationChannel(
                RUNNING_CHANNEL_ID,
                "ME55 background service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Keeps ME55 syncing for a limited time in the background"
                setShowBadge(false)
            }
            nm.createNotificationChannel(running)

            val messages = NotificationChannel(
                MSG_CHANNEL_ID,
                "Messages",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Incoming ME55 messages"
                setLockscreenVisibility(Notification.VISIBILITY_PRIVATE)
            }
            nm.createNotificationChannel(messages)
        }
    }

    private val handler = Handler(Looper.getMainLooper())
    private val backgroundBudget by lazy {
        ForegroundBudget(
            object : ForegroundBudget.Store {
                private val preferences = getSharedPreferences("me55_service_budget_v1", MODE_PRIVATE)
                override fun read(): ForegroundBudgetRecord? {
                    check(!budgetPersistenceFailed)
                    if (preferences.all.isEmpty()) return null
                    check(preferences.all.keys == setOf("version", "exhausted", "started", "deadline", "boot"))
                    return ForegroundBudgetRecord(
                        preferences.getInt("version", -1),
                        preferences.getBoolean("exhausted", true),
                        preferences.getLong("started", -1L),
                        preferences.getLong("deadline", -1L),
                        preferences.getInt("boot", -1)
                    )
                }

                override fun write(record: ForegroundBudgetRecord?): Boolean {
                    budgetPersistenceFailed = true
                    val editor = preferences.edit().clear()
                    if (record != null) {
                        editor.putInt("version", record.version)
                            .putBoolean("exhausted", record.exhausted)
                            .putLong("started", record.startedElapsed)
                            .putLong("deadline", record.deadlineElapsed)
                            .putInt("boot", record.bootCount)
                    }
                    // apply() could acknowledge before process death loses the
                    // deadline; budget persistence must precede Service acquire.
                    val committed = editor.commit()
                    if (committed) budgetPersistenceFailed = false
                    return committed
                }
            },
            object : ForegroundBudget.Clock {
                override fun elapsedRealtime() = SystemClock.elapsedRealtime()
                override fun bootCount() = Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, -1)
            },
            BACKGROUND_BUDGET_MS
        )
    }
    private val budgetExpired = Runnable {
        Log.i(TAG, "Background budget elapsed; releasing Service lease")
        stopGracefully("budget")
    }
    private val statusTicker = object : Runnable {
        override fun run() {
            // elapsedRealtime includes sleep while Handler delays use uptime.
            // Check again when scheduled work resumes, without a wake lock.
            if (backgroundBudget.remaining() == ForegroundAllowance.Exhausted) {
                stopGracefully("budget")
                return
            }
            updateRunningNotification()
            handler.postDelayed(this, 5_000L)
        }
    }

    override fun onCreate() {
        super.onCreate()
        ensureChannels(this)
        try {
            NodeRuntime.ensureLoaded(this)
        } catch (e: Throwable) {
            Log.e(TAG, "Native library load failed: ${e.message}", e)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Null intents after process death are background starts too. Always
        // reschedule the remaining deadline after Service recreation.
        val allowance = backgroundBudget.onStart(intent?.action == ACTION_UI_VISIBLE)
        handler.removeCallbacks(budgetExpired)

        val notification = buildRunningNotification("starting")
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
        } catch (e: Exception) {
            Log.e(TAG, "startForeground failed: ${e.message}", e)
            releaseLeaseQuietly()
            stopSelf()
            return START_NOT_STICKY
        }

        // Notification setup may have consumed time; never acquire using a
        // stale allowance calculated before it.
        val currentAllowance = if (allowance == ForegroundAllowance.Exhausted) {
            allowance
        } else {
            backgroundBudget.remaining()
        }
        when (currentAllowance) {
            ForegroundAllowance.Exhausted -> {
                stopGracefully("budget_unavailable")
                return START_NOT_STICKY
            }
            is ForegroundAllowance.Background -> handler.postDelayed(budgetExpired, currentAllowance.remainingMs)
            ForegroundAllowance.Visible -> Unit
        }

        try {
            NodeRuntime.acquireService(this)
            handler.removeCallbacks(statusTicker)
            handler.post(statusTicker)
        } catch (e: Throwable) {
            Log.e(TAG, "Service lease/acquire failed: ${e.message}", e)
            updateRunningNotificationFailed(e.message ?: "start_failed")
            releaseLeaseQuietly()
            stopSelf()
            return START_NOT_STICKY
        }

        return START_STICKY
    }

    override fun onTimeout(startId: Int) {
        Log.w(TAG, "dataSync onTimeout(startId); releasing lease")
        stopGracefully("fgs_timeout")
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "dataSync onTimeout(startId,type=$fgsType); releasing lease")
        stopGracefully("fgs_timeout")
    }

    override fun onDestroy() {
        handler.removeCallbacks(budgetExpired)
        handler.removeCallbacks(statusTicker)
        releaseLeaseQuietly()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun stopGracefully(reason: String) {
        handler.removeCallbacks(budgetExpired)
        handler.removeCallbacks(statusTicker)
        // Release immediately even if storage is slow or failing. Persisting
        // exhaustion prevents a sticky/null-intent restart from renewing it.
        releaseLeaseQuietly()
        if (!backgroundBudget.exhaust()) {
            Log.w(TAG, "Could not persist exhausted background budget")
        }
        Log.i(TAG, "Stopping Service ($reason)")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun releaseLeaseQuietly() {
        try {
            NodeRuntime.releaseService()
        } catch (e: Throwable) {
            Log.w(TAG, "releaseService: ${e.message}")
        }
    }

    private fun updateRunningNotification() {
        val phase = try {
            val json = JSONObject(NodeRuntime.statusJson())
            json.optString("phase", "unknown")
        } catch (_: Throwable) {
            "unknown"
        }
        val text = when (phase) {
            "starting" -> "Starting…"
            "running" -> "Running (syncing)"
            "stopping" -> "Stopping…"
            "failed" -> "Failed to start"
            "stopped" -> "Stopped"
            else -> phase
        }
        // Never claim "Connected" — that confuses network/peer/ACK state.
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(RUNNING_NOTIFICATION_ID, buildRunningNotification(text))
    }

    private fun updateRunningNotificationFailed(detail: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(RUNNING_NOTIFICATION_ID, buildRunningNotification("Failed: $detail"))
    }

    private fun buildRunningNotification(statusLine: String): Notification {
        val launch = packageManager.getLaunchIntentForPackage(packageName)
            ?: Intent(this, MainActivity::class.java)
        launch.flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        val piFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val contentPi = PendingIntent.getActivity(this, 0, launch, piFlags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, RUNNING_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("ME55")
            .setContentText(statusLine)
            .setContentIntent(contentPi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .build()
    }
}

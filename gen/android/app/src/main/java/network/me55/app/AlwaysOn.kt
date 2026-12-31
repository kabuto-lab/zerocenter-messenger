package network.me55.app

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import android.webkit.JavascriptInterface
import androidx.core.content.ContextCompat

/**
 * "Always connected": the Service keeps the node for as long as the phone is on.
 * Off until the user turns it on, see (c) in plans/RELEASE_100/reports/R3_ADR.md.
 */
internal object AlwaysOn {
    private const val TAG = "ME55AlwaysOn"
    private const val KEY = "on"

    private fun preferences(context: Context) =
        context.applicationContext.getSharedPreferences("me55_always_on", Context.MODE_PRIVATE)

    fun enabled(context: Context) = preferences(context).getBoolean(KEY, false)

    /** Synchronous: the Service reads it right after. */
    fun set(context: Context, on: Boolean): Boolean = preferences(context).edit().putBoolean(KEY, on).commit()

    /** Without this Android cuts the network off while the phone sleeps. */
    fun batteryUnrestricted(context: Context) =
        (context.getSystemService(Context.POWER_SERVICE) as PowerManager)
            .isIgnoringBatteryOptimizations(context.packageName)

    /** With no UI: after a reboot, an update, or when the Service was killed. */
    fun startIfEnabled(context: Context) {
        if (!enabled(context)) return
        try {
            ContextCompat.startForegroundService(
                context, Intent(context, ME55Service::class.java).setAction(ME55Service.ACTION_ALWAYS_ON)
            )
        } catch (e: Exception) {
            // Not allowed from the background without the battery exemption. The
            // periodic check still collects messages.
            Log.w(TAG, "Service is not started: ${e.javaClass.simpleName}")
        }
    }

    @SuppressLint("BatteryLife")
    fun askBattery(activity: MainActivity) {
        val direct = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.fromParts("package", activity.packageName, null)
        )
        for (intent in listOf(direct, Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))) {
            try {
                activity.startActivity(intent)
                return
            } catch (e: Exception) {
                Log.w(TAG, "Battery settings unavailable: ${e.javaClass.simpleName}")
            }
        }
    }
}

/** A reboot and an update stop the Service. Only system broadcasts reach it. */
class AlwaysOnReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action in ACTIONS) AlwaysOn.startIfEnabled(context)
    }

    private companion object {
        val ACTIONS = setOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED)
    }
}

/** `window.ME55Background` for the settings page. */
class BackgroundBridge(private val activity: MainActivity) {
    @JavascriptInterface
    fun status(): String = "{\"v\":1,\"alwaysOn\":${AlwaysOn.enabled(activity)}," +
        "\"batteryUnrestricted\":${AlwaysOn.batteryUnrestricted(activity)}}"

    /** The page has shown what it costs and got the consent. */
    @JavascriptInterface
    fun setAlwaysOn(on: Boolean): Boolean {
        if (!AlwaysOn.set(activity, on)) return false
        activity.runOnUiThread {
            activity.serviceModeChanged()
            if (on && !AlwaysOn.batteryUnrestricted(activity)) AlwaysOn.askBattery(activity)
        }
        return true
    }

    /** Voice messages of this contact play by themselves, see [VoiceAloud]. */
    @JavascriptInterface
    fun voiceAloud(peer: String?): Boolean = peer != null && VoiceAloud.enabled(activity, peer)

    @JavascriptInterface
    fun setVoiceAloud(peer: String?, on: Boolean): Boolean = peer != null && VoiceAloud.set(activity, peer, on)

    @JavascriptInterface
    fun askBattery() = activity.runOnUiThread { AlwaysOn.askBattery(activity) }
}

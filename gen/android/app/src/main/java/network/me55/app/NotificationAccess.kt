package network.me55.app

import android.Manifest
import android.app.ActivityManager
import android.app.AlertDialog
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.webkit.JavascriptInterface
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

/**
 * Asks for notifications once and says plainly what a refusal means. Receiving
 * does not depend on it.
 */
internal class NotificationAccess(private val activity: MainActivity) {
    private val preferences by lazy { activity.getSharedPreferences("me55_notifications", Context.MODE_PRIVATE) }
    private var dialog: AlertDialog? = null

    fun askOnce() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || preferences.getBoolean(ASKED, false)) return
        val granted = ContextCompat.checkSelfPermission(
            activity, Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            activity.requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_CODE)
        }
    }

    fun onAnswer(requestCode: Int, results: IntArray) {
        // An empty answer means the dialog was interrupted: ask next time.
        if (requestCode != REQUEST_CODE || results.isEmpty()) return
        preferences.edit().putBoolean(ASKED, true).apply()
        if (results[0] == PackageManager.PERMISSION_GRANTED || activity.isFinishing) return
        dialog = AlertDialog.Builder(activity)
            .setTitle(R.string.notifications_off_title)
            .setMessage(R.string.notifications_off_text)
            .setPositiveButton(R.string.notifications_open_settings) { _, _ -> openSettings(activity) }
            .setNegativeButton(R.string.notifications_understood, null)
            .show()
    }

    fun onDestroy() {
        dialog?.dismiss()
        dialog = null
    }

    companion object {
        private const val REQUEST_CODE = 1001
        private const val ASKED = "asked"

        fun openSettings(activity: MainActivity) {
            val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, activity.packageName)
            } else {
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", activity.packageName, null))
            }
            try {
                activity.startActivity(intent)
            } catch (e: Exception) {
                android.util.Log.w("ME55Main", "Notification settings unavailable: ${e.javaClass.simpleName}")
            }
        }

        /** Whether Android would show a message notification right now. */
        fun allowed(context: Context): Boolean {
            if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) return false
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return true
            val channel = MessageNotifications.manager(context).getNotificationChannel(MessageNotifications.CHANNEL_ID)
            return channel == null || channel.importance != NotificationManager.IMPORTANCE_NONE
        }

        /** The user or the phone's battery settings forbid background checks. */
        fun backgroundRestricted(context: Context) = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            (context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager).isBackgroundRestricted
    }
}

/** `window.ME55Notifications` for the settings page. */
class NotificationBridge(private val activity: MainActivity) {
    @JavascriptInterface
    fun status(): String = "{\"v\":1,\"allowed\":${NotificationAccess.allowed(activity)}," +
        "\"backgroundRestricted\":${NotificationAccess.backgroundRestricted(activity)}}"

    @JavascriptInterface
    fun openSettings() = activity.runOnUiThread { NotificationAccess.openSettings(activity) }
}

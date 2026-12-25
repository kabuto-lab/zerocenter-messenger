package network.me55.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import java.security.SecureRandom

/**
 * "New message" in the shade: one entry per chat, always without the text and
 * without the name, on the lock screen and off it.
 */
object MessageNotifications {
    const val CHANNEL_ID = "me55_messages"
    const val ACTION_OPEN_CHAT = "network.me55.app.OPEN_CHAT"
    const val EXTRA_CHAT = "network.me55.app.CHAT"
    const val EXTRA_PASS = "network.me55.app.PASS"
    private const val NOTIFICATION_ID = 1000

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.channel_messages),
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            description = context.getString(R.string.channel_messages_description)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        manager(context).createNotificationChannel(channel)
    }

    /** Called from `src/gui/android_notify.rs` on a node thread. */
    @JvmStatic
    fun post(context: Context, chat: String) {
        val key = ChatLink.parse(chat) ?: return
        ensureChannel(context)
        // System dumps show tags and request codes, so no contact ID there.
        val number = key.hashCode()
        val open = Intent(context, MainActivity::class.java)
            .setAction(ACTION_OPEN_CHAT)
            .putExtra(EXTRA_CHAT, key)
            .putExtra(EXTRA_PASS, pass(context))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val pending = PendingIntent.getActivity(
            context, number, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val text = context.getString(
            if (ChatLink.isGroup(key)) R.string.new_group_message else R.string.new_message
        )
        fun builder() = builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_email)
            .setContentTitle(context.getString(R.string.notification_title))
            .setContentText(text)
        manager(context).notify(
            "chat-$number",
            NOTIFICATION_ID,
            builder()
                .setContentIntent(pending)
                .setAutoCancel(true)
                // A group of its own: otherwise Android joins it with the Service
                // entry, and a tap on that bundle opens no chat.
                .setGroup("chat-$number")
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(builder().build())
                .build()
        )
    }

    /**
     * MainActivity is exported, so anybody can send it an Intent. This random
     * value is known only to our own notifications and outlives the process,
     * because they do.
     */
    @Synchronized
    fun pass(context: Context): String {
        val saved = context.getSharedPreferences("me55_notifications", Context.MODE_PRIVATE)
        saved.getString("pass", null)?.let { return it }
        val made = ByteArray(16).also { SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        saved.edit().putString("pass", made).apply()
        return made
    }

    /** The chat list on screen shows the same and more. */
    fun clear(context: Context) {
        val manager = manager(context)
        try {
            manager.activeNotifications
                .filter { it.id == NOTIFICATION_ID && it.tag?.startsWith("chat-") == true }
                .forEach { manager.cancel(it.tag, it.id) }
        } catch (_: RuntimeException) {
            // Some systems throw here; a stale entry is harmless.
        }
    }

    internal fun manager(context: Context) =
        context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

    @Suppress("DEPRECATION")
    internal fun builder(context: Context, channel: String) =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) Notification.Builder(context, channel)
        else Notification.Builder(context)
}

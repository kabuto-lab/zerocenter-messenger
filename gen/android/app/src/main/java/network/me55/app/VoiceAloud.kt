package network.me55.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.util.Log
import androidx.core.content.ContextCompat
import kotlin.concurrent.thread

/**
 * Plays voice messages of chosen contacts by themselves, also on a locked phone.
 * Off for everybody until the user turns it on in the contact.
 *
 * The page is not involved: it does not run while the phone is locked. The
 * recording goes from the node to the player in memory and never to a file. The
 * signal before it is the sound of the ordinary message notification.
 */
internal object VoiceAloud {
    private const val TAG = "ME55VoiceAloud"
    private const val CHANNEL_ID = "me55_voice_aloud"
    private const val NOTIFICATION_ID = 2
    private const val SIGNAL_MS = 1_500L
    private const val PEERS = "peers"

    private val main = Handler(Looper.getMainLooper())

    // Everything below is used on the main thread only.
    private val queue = ArrayDeque<Long>()
    private var current: Playback? = null

    private fun preferences(context: Context) =
        context.applicationContext.getSharedPreferences("me55_voice_aloud", Context.MODE_PRIVATE)

    private fun peers(context: Context) = preferences(context).getStringSet(PEERS, null).orEmpty()

    fun enabled(context: Context, peer: String) = peer in peers(context)

    @Synchronized
    fun set(context: Context, peer: String, on: Boolean): Boolean {
        if (ChatLink.parse("d:$peer") == null) return false
        // A new set: the one from getStringSet must not be changed.
        val changed = if (on) peers(context) + peer else peers(context) - peer
        if (!on) main.post { stop() }
        return preferences(context).edit().putStringSet(PEERS, changed).commit()
    }

    /** Called from `src/gui/android_notify.rs` on a node thread. */
    @JvmStatic
    fun receive(context: Context, peer: String, voiceId: Long) {
        if (!enabled(context, peer)) return
        val app = context.applicationContext
        main.post {
            queue.addLast(voiceId)
            if (current == null) next(app, SIGNAL_MS)
        }
    }

    fun stop() {
        queue.clear()
        current?.close()
        current = null
    }

    private fun next(context: Context, delayMs: Long) {
        val id = queue.removeFirstOrNull()
        if (id == null || !allowed(context)) {
            stop()
            return
        }
        val playback = current ?: Playback(context).also { current = it }
        // The phone sleeps between these steps otherwise.
        playback.stayAwake()
        thread(name = "me55-voice-aloud") {
            val bytes = try {
                NodeRuntime.voice(id)
            } catch (e: Throwable) {
                Log.w(TAG, "Recording unavailable: ${e.javaClass.simpleName}")
                null
            }
            main.postDelayed({
                if (current === playback) {
                    if (bytes == null || !allowed(context) || !playback.play(bytes)) next(context, 0)
                }
            }, delayMs)
        }
    }

    /** Silent mode, "Do not disturb", a call: the ordinary notification is enough. */
    private fun allowed(context: Context): Boolean {
        val audio = context.getSystemService(Context.AUDIO_SERVICE) as AudioManager
        val notifications = MessageNotifications.manager(context)
        return !UiPresence.shared.visible &&
            audio.ringerMode == AudioManager.RINGER_MODE_NORMAL &&
            audio.mode == AudioManager.MODE_NORMAL &&
            notifications.currentInterruptionFilter == NotificationManager.INTERRUPTION_FILTER_ALL &&
            // Without notifications there would be no way to stop it.
            notifications.areNotificationsEnabled()
    }

    /** From the first recording until the queue is empty. */
    private class Playback(private val context: Context) {
        private val audio = context.getSystemService(Context.AUDIO_SERVICE) as AudioManager
        private val attributes = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_MEDIA)
            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
            .build()
        // Exclusive: no notification sounds over the voice.
        private val focus = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE)
            .setAudioAttributes(attributes)
            .setOnAudioFocusChangeListener({ change ->
                // A call, or somebody started another sound.
                if (change == AudioManager.AUDIOFOCUS_LOSS || change == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT) stop()
            }, main)
            .build()
        private val awake = (context.getSystemService(Context.POWER_SERVICE) as PowerManager)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "me55:voice-aloud")
            .apply { setReferenceCounted(false) }
        // The phone was switched to silent, or the headphones came out.
        private val quiet = object : BroadcastReceiver() {
            override fun onReceive(receiver: Context, intent: Intent) {
                if (intent.action == AudioManager.ACTION_AUDIO_BECOMING_NOISY ||
                    audio.ringerMode != AudioManager.RINGER_MODE_NORMAL
                ) stop()
            }
        }
        private var player: MediaPlayer? = null
        private var started = false

        fun stayAwake() = awake.acquire(60_000L)

        fun play(bytes: ByteArray): Boolean {
            if (!started) {
                if (audio.requestAudioFocus(focus) != AudioManager.AUDIOFOCUS_REQUEST_GRANTED) return false
                started = true
                ContextCompat.registerReceiver(
                    context, quiet,
                    IntentFilter(AudioManager.ACTION_AUDIO_BECOMING_NOISY).apply {
                        addAction(AudioManager.RINGER_MODE_CHANGED_ACTION)
                    },
                    ContextCompat.RECEIVER_NOT_EXPORTED
                )
                show()
            }
            player?.release()
            val next = MediaPlayer()
            player = next
            return try {
                next.setAudioAttributes(attributes)
                next.setWakeMode(context, PowerManager.PARTIAL_WAKE_LOCK)
                next.setDataSource(Recording(withWebmSizes(bytes)))
                next.setOnPreparedListener { it.start() }
                next.setOnCompletionListener { finished(it) }
                next.setOnErrorListener { failed, what, extra ->
                    Log.w(TAG, "Playback failed: $what $extra")
                    finished(failed)
                    true
                }
                next.prepareAsync()
                true
            } catch (e: Exception) {
                Log.w(TAG, "Playback failed: ${e.javaClass.simpleName}")
                false
            }
        }

        private fun finished(which: MediaPlayer) {
            if (current === this && player === which) next(context, 0)
        }

        private fun show() {
            val manager = MessageNotifications.manager(context)
            // Heard already, so no sound of its own, but on the lock screen.
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID, context.getString(R.string.channel_aloud), NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    description = context.getString(R.string.channel_aloud_description)
                    setSound(null, null)
                    lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                }
            )
            val stop = PendingIntent.getBroadcast(
                context, 0, Intent(context, VoiceAloudStop::class.java), PendingIntent.FLAG_IMMUTABLE
            )
            manager.notify(
                NOTIFICATION_ID,
                Notification.Builder(context, CHANNEL_ID)
                    .setSmallIcon(android.R.drawable.ic_media_play)
                    .setContentTitle(context.getString(R.string.notification_title))
                    .setContentText(context.getString(R.string.aloud_playing))
                    .setVisibility(Notification.VISIBILITY_PUBLIC)
                    .setGroup("aloud")
                    .setDeleteIntent(stop)
                    .addAction(Notification.Action.Builder(null, context.getString(R.string.aloud_stop), stop).build())
                    .build()
            )
        }

        fun close() {
            player?.release()
            player = null
            if (started) {
                context.unregisterReceiver(quiet)
                audio.abandonAudioFocusRequest(focus)
                MessageNotifications.manager(context).cancel(NOTIFICATION_ID)
            }
            if (awake.isHeld) awake.release()
        }
    }

    private class Recording(private val bytes: ByteArray) : MediaDataSource() {
        override fun getSize() = bytes.size.toLong()

        override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
            if (position >= bytes.size) return -1
            val count = minOf(size, bytes.size - position.toInt())
            bytes.copyInto(buffer, offset, position.toInt(), position.toInt() + count)
            return count
        }

        override fun close() = Unit
    }
}

/**
 * The recorder writes WebM as a stream: the segment and its clusters, one a
 * second, have no size, and Android plays only the first of them. The size
 * fields are there, so the real sizes go in without moving anything. Anything
 * unexpected is returned as it came.
 */
internal fun withWebmSizes(bytes: ByteArray): ByteArray {
    // Value and width; the length marker stays in an id and is cut from a size.
    fun number(at: Int, id: Boolean): Pair<Long, Int>? {
        val first = bytes.getOrNull(at)?.toInt()?.and(0xFF) ?: return null
        val width = Integer.numberOfLeadingZeros(first) - 23
        if (width > 8 || at + width > bytes.size) return null
        var value = if (id) first.toLong() else (first and (0xFF shr width)).toLong()
        for (i in 1 until width) value = (value shl 8) or (bytes[at + i].toLong() and 0xFF)
        return value to width
    }

    val out = bytes.copyOf()
    // Position of an open size field to its width.
    var segment: Pair<Int, Int>? = null
    var cluster: Pair<Int, Int>? = null
    fun close(open: Pair<Int, Int>?, end: Int): Boolean {
        val (at, width) = open ?: return true
        val size = (end - at - width).toLong()
        if (size >= (1L shl (7 * width)) - 1) return false
        for (i in 0 until width) out[at + i] = (size shr (8 * (width - 1 - i))).toByte()
        out[at] = (out[at].toInt() or (0x80 shr (width - 1))).toByte()
        return true
    }

    var at = 0
    while (at < bytes.size) {
        val (id, idWidth) = number(at, true) ?: return bytes
        val (size, width) = number(at + idWidth, false) ?: return bytes
        val body = at + idWidth + width
        val unknown = size == (1L shl (7 * width)) - 1
        if (id == WEBM_CLUSTER) {
            if (!close(cluster, at)) return bytes
            cluster = null
        }
        if (unknown) {
            val open = at + idWidth to width
            when (id) {
                WEBM_SEGMENT -> segment = open
                WEBM_CLUSTER -> cluster = open
                else -> return bytes
            }
            at = body
        } else if (id == WEBM_SEGMENT) {
            at = body
        } else {
            if (size > bytes.size - body) return bytes
            at = body + size.toInt()
        }
    }
    return if (close(cluster, at) && close(segment, at)) out else bytes
}

private const val WEBM_SEGMENT = 0x18538067L
private const val WEBM_CLUSTER = 0x1F43B675L

/** "Stop" in the notification, or the notification was swiped away. */
class VoiceAloudStop : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) = VoiceAloud.stop()
}

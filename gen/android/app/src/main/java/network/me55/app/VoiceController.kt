package network.me55.app

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Base64
import android.util.Log
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.PermissionRequest
import android.webkit.WebView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.Callable
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/**
 * Connects the WebView microphone to Android: the runtime permission, audio
 * focus, visibility and the recording draft. The recording itself is done by
 * MediaRecorder inside the page; see [VoiceBridge] for what the page calls.
 *
 * Create as a field of the Activity: the permission launcher has to be
 * registered before the Activity starts.
 */
class VoiceController(private val activity: MainActivity) {
    private companion object {
        const val TAG = "ME55Voice"
        const val EVENT = "me55-voice"
        const val UI_TIMEOUT_MS = 2_000L
    }

    private val main = Handler(Looper.getMainLooper())
    private val audio by lazy { activity.getSystemService(Context.AUDIO_SERVICE) as AudioManager }
    private var webView: WebView? = null
    private var pending: PermissionRequest? = null
    private var rationaleBefore = false
    private var lastDenial: VoiceDenial? = null

    private val permissionLauncher = activity.registerForActivityResult(
        // The plural contract tells "no answer" (empty map) from a refusal.
        ActivityResultContracts.RequestMultiplePermissions()
    ) { onSystemAnswer(it[Manifest.permission.RECORD_AUDIO]) }

    private val focusListener = AudioManager.OnAudioFocusChangeListener { change ->
        // Ducking (a short notification sound) does not disturb a recording.
        if (change == AudioManager.AUDIOFOCUS_LOSS || change == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT) {
            session.onAudioFocusLost()
        }
    }
    private var focusRequest: AudioFocusRequest? = null

    private val session: VoiceSession = VoiceSession(object : VoiceSession.Host {
        override fun requestAudioFocus(): Boolean {
            val result = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val request = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE)
                    .setAudioAttributes(
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_MEDIA)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                            .build()
                    )
                    .setOnAudioFocusChangeListener(focusListener, main)
                    .build()
                focusRequest = request
                audio.requestAudioFocus(request)
            } else {
                @Suppress("DEPRECATION")
                audio.requestAudioFocus(
                    focusListener,
                    AudioManager.STREAM_MUSIC,
                    AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE
                )
            }
            return result == AudioManager.AUDIOFOCUS_REQUEST_GRANTED
        }

        override fun abandonAudioFocus() {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                focusRequest?.let { audio.abandonAudioFocusRequest(it) }
                focusRequest = null
            } else {
                @Suppress("DEPRECATION")
                audio.abandonAudioFocus(focusListener)
            }
        }

        override fun callActive() = this@VoiceController.callActive()

        // Without this the screen timeout would cut every longer recording.
        // The same property of the WebView does not reach the window.
        override fun keepScreenOn(on: Boolean) {
            val flag = WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON
            if (on) activity.window.addFlags(flag) else activity.window.clearFlags(flag)
        }

        override fun interrupted(reason: String) {
            Log.i(TAG, "Recording interrupted: $reason")
            emit("\"type\":\"interrupted\",\"reason\":\"$reason\"")
        }
    })

    /**
     * MODE_IN_COMMUNICATION is not counted: Chromium sets it itself while the
     * page holds the microphone.
     */
    private fun callActive() = when (audio.mode) {
        AudioManager.MODE_RINGTONE,
        AudioManager.MODE_IN_CALL,
        4 /* MODE_CALL_SCREENING, API 30 */ -> true
        else -> false
    }

    fun attach(webView: WebView) {
        this.webView = webView
        webView.addJavascriptInterface(VoiceBridge(this), "ME55Voice")
    }

    fun onStart() = session.onVisible()

    fun onStop() = session.onHidden()

    fun onDestroy() {
        session.stop()
        webView = null
        pending = null
    }

    // ---- permission ----

    fun onPermissionRequest(request: PermissionRequest) {
        val trusted = VoicePermissionPolicy.isTrusted(
            request.origin?.toString(), webView?.url, request.resources.toList()
        )
        val (decision, denial) = VoicePermissionPolicy.decide(
            trusted, session.visible, callActive(), pending != null, microphoneGranted()
        )
        when (decision) {
            VoicePermissionDecision.Refuse -> {
                if (denial == null) Log.w(TAG, "Refused a WebView permission request from ${request.origin}")
                refuse(request, denial)
            }
            VoicePermissionDecision.Grant -> grant(request)
            VoicePermissionDecision.AskSystem -> {
                pending = request
                rationaleBefore = rationale()
                try {
                    permissionLauncher.launch(arrayOf(Manifest.permission.RECORD_AUDIO))
                } catch (e: Exception) {
                    Log.e(TAG, "Permission dialog failed: ${e.message}", e)
                    onSystemAnswer(null)
                }
            }
        }
    }

    fun onPermissionRequestCanceled(request: PermissionRequest) {
        if (pending === request) pending = null
    }

    private fun onSystemAnswer(answer: Boolean?) {
        // Null after the page withdrew the request or the Activity was
        // recreated under the dialog: the next tap finds the permission ready.
        val request = pending ?: return
        pending = null
        val denial = VoicePermissionPolicy.denialAfterDialog(answer, rationaleBefore, rationale())
        if (denial == null) grant(request) else refuse(request, denial)
    }

    private fun grant(request: PermissionRequest) {
        lastDenial = null
        session.onMicrophoneGranted()
        request.grant(arrayOf(PermissionRequest.RESOURCE_AUDIO_CAPTURE))
    }

    private fun refuse(request: PermissionRequest, denial: VoiceDenial?) {
        if (denial != null) {
            lastDenial = denial
            emit("\"type\":\"permission-denied\",${denial.fields()}")
        }
        request.deny()
    }

    private fun microphoneGranted() = ContextCompat.checkSelfPermission(
        activity, Manifest.permission.RECORD_AUDIO
    ) == PackageManager.PERMISSION_GRANTED

    private fun rationale() =
        ActivityCompat.shouldShowRequestPermissionRationale(activity, Manifest.permission.RECORD_AUDIO)

    // ---- page ----

    /** [fields] are built only from constants and booleans of this package. */
    private fun emit(fields: String) {
        val view = webView ?: return
        if (!VoicePermissionPolicy.isAppPage(view.url)) return
        view.evaluateJavascript(
            "window.dispatchEvent(new CustomEvent('$EVENT',{detail:{\"v\":1,$fields}}))", null
        )
    }

    /** Runs [block] on the main thread for our own page only, else [refused]. */
    internal fun <T> forPage(refused: T, block: () -> T): T {
        val task = FutureTask(Callable {
            if (VoicePermissionPolicy.isAppPage(webView?.url)) block() else refused
        })
        main.post(task)
        return try {
            task.get(UI_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            // Not started yet: it must not take effect after this answer.
            task.cancel(false)
            Log.w(TAG, "Bridge call refused: ${e.javaClass.simpleName}")
            refused
        }
    }

    internal fun statusJson(): String {
        val denial = lastDenial?.let { "{${it.fields()}}" } ?: "null"
        return "{\"v\":1,\"granted\":${microphoneGranted()},\"recording\":" +
            "${session.phase == VoiceSession.Phase.Recording},\"lastDenial\":$denial}"
    }

    internal fun recordingStarted(): String {
        val refusal = session.start() ?: return "{\"ok\":true}"
        return "{\"ok\":false,\"reason\":\"$refusal\"}"
    }

    internal fun recordingStopped() = session.stop()

    internal fun openSettings(): Boolean = try {
        activity.startActivity(
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", activity.packageName, null))
        )
        true
    } catch (e: Exception) {
        Log.e(TAG, "Application settings unavailable: ${e.message}", e)
        false
    }
}

/** `window.ME55Voice`. Called by WebView on its own thread, never on main. */
class VoiceBridge(private val controller: VoiceController) {
    private val draft = VoiceDraft.shared

    @JavascriptInterface
    fun status(): String = controller.forPage("null") { controller.statusJson() }

    @JavascriptInterface
    fun recordingStarted(): String =
        controller.forPage("{\"ok\":false,\"reason\":\"unavailable\"}") { controller.recordingStarted() }

    @JavascriptInterface
    fun recordingStopped() = controller.forPage(Unit) { controller.recordingStopped() }

    @JavascriptInterface
    fun openSettings(): Boolean = controller.forPage(false) { controller.openSettings() }

    @JavascriptInterface
    fun draftBegin(chat: String?, mime: String?): Boolean =
        controller.forPage(false) { draft.begin(chat, mime) }

    @JavascriptInterface
    fun draftAppend(index: Int, base64: String?, durationMs: Double): Int {
        if (base64 == null || base64.length > VoiceDraft.MAX_BYTES * 2) return -1
        val chunk = try {
            Base64.decode(base64, Base64.DEFAULT)
        } catch (_: IllegalArgumentException) {
            return -1
        }
        return controller.forPage(-1) { draft.append(index, chunk, durationMs.toLong()) }
    }

    @JavascriptInterface
    fun draftFinish(durationMs: Double): Boolean =
        controller.forPage(false) { draft.finish(durationMs.toLong()) }

    @JavascriptInterface
    fun draftInfo(): String = controller.forPage("null") { draft.infoJson() }

    @JavascriptInterface
    fun draftRead(offset: Int): String =
        Base64.encodeToString(controller.forPage(ByteArray(0)) { draft.read(offset) }, Base64.NO_WRAP)

    @JavascriptInterface
    fun draftClear() = controller.forPage(Unit) { draft.clear() }
}

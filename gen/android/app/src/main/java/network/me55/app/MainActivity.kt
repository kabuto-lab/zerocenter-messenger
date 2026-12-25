package network.me55.app

import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.core.content.ContextCompat

class MainActivity : TauriActivity() {

  private companion object {
    const val TAG = "ME55Main"
    /** Key WryActivity reads its id from. */
    const val WRY_ACTIVITY_ID = "__wryActivityId"
    const val PAGE_TIMEOUT_MS = 20_000L
    /** Ids of Activities being recreated for a new configuration. Main thread. */
    val recreating = HashSet<Int>()
  }

  private val main = Handler(Looper.getMainLooper())
  // Fields, not created later: they register launchers.
  private val voice = VoiceController(this)
  private val notifications = NotificationAccess(this)
  private val backups = BackupSaver(this)
  private lateinit var wryChromeClient: RustWebChromeClient
  private var webView: WebView? = null
  private var pendingChat: String? = null
  private var oldWebView: AlertDialog? = null

  override fun onWebViewCreate(webView: WebView) {
    this.webView = webView
    webView.addJavascriptInterface(ThemeShareBridge(this), "ME55Theme")
    webView.addJavascriptInterface(NotificationBridge(this), "ME55Notifications")
    webView.addJavascriptInterface(BackgroundBridge(this), "ME55Background")
    webView.addJavascriptInterface(BackupBridge(this, backups), "ME55Backup")
    webView.addJavascriptInterface(TextShareBridge(this), "ME55Share")
    voice.attach(webView)
    // wry installs its own client right after this callback, within the same
    // main-loop message, and starts loading the page in later ones.
    main.post {
      if (!isDestroyed) webView.webChromeClient = VoiceChromeClient(wryChromeClient, voice)
      if (!isDestroyed && !isFinishing) oldWebView = WebViewAge.warn(this, webView)
    }
    openPendingChat()
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    // Install Application context BEFORE super.onCreate: Tauri/mobile_entry
    // runs during super and must not start the node without JNI context.
    try {
      NodeRuntime.ensureLoaded(applicationContext)
    } catch (e: Throwable) {
      Log.e(TAG, "Native context install failed: ${e.javaClass.simpleName}", e)
    }
    // Wry takes the id from here. Any extras without it would mean id 0, the
    // same for two Activities, and closing one would then destroy the other.
    val newId = System.identityHashCode(this)
    intent.putExtra(WRY_ACTIVITY_ID, newId)
    // A restored Activity brings the id of a destroyed one, which tao and wry
    // may still be forgetting. Only a new configuration continues the old id.
    if (savedInstanceState != null && !recreating.remove(savedInstanceState.getInt(WRY_ACTIVITY_ID))) {
      savedInstanceState.putInt(WRY_ACTIVITY_ID, newId)
    }

    super.onCreate(savedInstanceState)

    // WebView.getWebChromeClient() needs API 26, so the wrapper gets an
    // instance of its own; it registers launchers and must exist before start.
    wryChromeClient = RustWebChromeClient(this)
    NodeRuntime.activityCreated(id)

    CatchUpWorker.schedule(applicationContext)
    // A recreated Activity has the Intent it already followed.
    if (savedInstanceState == null) takeChat(intent)
    notifications.askOnce()
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    takeChat(intent)
  }

  override fun onStart() {
    super.onStart()
    voice.onStart()
    if (UiPresence.shared.onStart()) {
      try {
        NodeRuntime.acquireActivity(this)
      } catch (e: Throwable) {
        Log.e(TAG, "Activity lease failed: ${e.javaClass.simpleName}", e)
      }
      startME55Service(ME55Service.ACTION_UI_VISIBLE)
    }
    MessageNotifications.clear(this)
  }

  override fun onStop() {
    // First, so that the page can still close its recorder.
    voice.onStop()
    if (UiPresence.shared.onStop()) {
      // UI no longer visible: Service keeps the node for at most 10 minutes.
      NodeRuntime.releaseActivity()
      startME55Service(ME55Service.ACTION_UI_HIDDEN)
    }
    super.onStop()
  }

  override fun onDestroy() {
    voice.onDestroy()
    notifications.onDestroy()
    oldWebView?.dismiss()
    main.removeCallbacksAndMessages(null)
    webView = null
    // For a new configuration tao and wry keep the window under the same id.
    val closing = !isChangingConfigurations
    if (closing) NodeRuntime.activityLeaving(id) else recreating.add(id)
    super.onDestroy()
    if (closing) NodeRuntime.activityGone(id)
  }

  @Deprecated("Deprecated in Java")
  override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
    super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    notifications.onAnswer(requestCode, grantResults)
  }

  private fun takeChat(intent: Intent?) {
    if (intent?.action != MessageNotifications.ACTION_OPEN_CHAT) return
    pendingChat = ChatLink.accept(
      intent.getStringExtra(MessageNotifications.EXTRA_CHAT),
      intent.getStringExtra(MessageNotifications.EXTRA_PASS),
      MessageNotifications.pass(this)
    ) ?: return
    openPendingChat()
  }

  /** Waits for our page: a script given to the blank one before it is lost. */
  private fun openPendingChat(deadline: Long = SystemClock.uptimeMillis() + PAGE_TIMEOUT_MS) {
    val view = webView ?: return
    val chat = pendingChat ?: return
    if (VoicePermissionPolicy.isAppPage(view.url) && view.progress == 100) {
      pendingChat = null
      view.evaluateJavascript(ChatLink.script(chat), null)
    } else if (SystemClock.uptimeMillis() < deadline) {
      main.postDelayed({ openPendingChat(deadline) }, 200)
    }
  }

  /** The Service starts again in its other mode. */
  internal fun serviceModeChanged() {
    if (UiPresence.shared.visible) startME55Service(ME55Service.ACTION_UI_VISIBLE)
  }

  internal fun backupSaved(saved: Boolean) {
    webView?.evaluateJavascript("window.ME55BackupSaved&&window.ME55BackupSaved($saved)", null)
  }

  private fun startME55Service(action: String) {
    val intent = Intent(this, ME55Service::class.java).setAction(action)
    try {
      ContextCompat.startForegroundService(this, intent)
    } catch (e: Exception) {
      Log.e(TAG, "startForegroundService failed: ${e.javaClass.simpleName}", e)
    }
  }
}

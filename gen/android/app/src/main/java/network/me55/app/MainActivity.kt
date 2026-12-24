package network.me55.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.core.content.ContextCompat

class MainActivity : TauriActivity() {

  companion object {
    private const val REQ_POST_NOTIFICATIONS = 1001
  }

  // A field, not created later: it registers a permission launcher.
  private val voice = VoiceController(this)
  private lateinit var wryChromeClient: RustWebChromeClient

  override fun onWebViewCreate(webView: WebView) {
    webView.addJavascriptInterface(ThemeShareBridge(this), "ME55Theme")
    voice.attach(webView)
    // wry installs its own client right after this callback, within the same
    // main-loop message, and starts loading the page in later ones.
    Handler(Looper.getMainLooper()).post {
      if (!isDestroyed) webView.webChromeClient = VoiceChromeClient(wryChromeClient, voice)
    }
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    // Install Application context BEFORE super.onCreate: Tauri/mobile_entry
    // runs during super and must not start the node without JNI context.
    try {
      NodeRuntime.ensureLoaded(applicationContext)
    } catch (e: Throwable) {
      android.util.Log.e("ME55Main", "Native context install failed: ${e.message}", e)
    }

    super.onCreate(savedInstanceState)

    // WebView.getWebChromeClient() needs API 26, so the wrapper gets an
    // instance of its own; it registers launchers and must exist before start.
    wryChromeClient = RustWebChromeClient(this)

    try {
      NodeRuntime.ensureLoaded(this)
      NodeRuntime.acquireActivity(this)
    } catch (e: Throwable) {
      android.util.Log.e("ME55Main", "Activity lease failed: ${e.message}", e)
    }

    startME55Service(ME55Service.ACTION_UI_VISIBLE)
    requestNotificationPermissionIfNeeded()
  }

  override fun onStart() {
    super.onStart()
    voice.onStart()
    startME55Service(ME55Service.ACTION_UI_VISIBLE)
    try {
      NodeRuntime.acquireActivity(this)
    } catch (_: Throwable) {
    }
  }

  override fun onStop() {
    // First, so that the page can still close its recorder.
    voice.onStop()
    // UI no longer visible: Service keeps the only lease with a 10-minute budget.
    try {
      NodeRuntime.releaseActivity()
    } catch (_: Throwable) {
    }
    startME55Service(ME55Service.ACTION_UI_HIDDEN)
    super.onStop()
  }

  override fun onDestroy() {
    voice.onDestroy()
    super.onDestroy()
  }

  private fun startME55Service(action: String) {
    val intent = Intent(this, ME55Service::class.java).setAction(action)
    try {
      ContextCompat.startForegroundService(this, intent)
    } catch (e: Exception) {
      android.util.Log.e("ME55Main", "startForegroundService failed: ${e.message}", e)
    }
  }

  private fun requestNotificationPermissionIfNeeded() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      val granted = ContextCompat.checkSelfPermission(
        this, Manifest.permission.POST_NOTIFICATIONS
      ) == PackageManager.PERMISSION_GRANTED
      if (!granted) {
        requestPermissions(
          arrayOf(Manifest.permission.POST_NOTIFICATIONS),
          REQ_POST_NOTIFICATIONS
        )
      }
    }
  }
}

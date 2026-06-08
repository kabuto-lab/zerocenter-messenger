package network.me55.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.enableEdgeToEdge
import androidx.core.content.ContextCompat

class MainActivity : TauriActivity() {

  companion object {
    private const val REQ_POST_NOTIFICATIONS = 1001
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)

    // M5: pin the process with a foreground Service so the in-process P2P
    // node keeps receiving messages while the UI is backgrounded. The node
    // itself runs on the leaked tokio runtime in THIS process (see
    // src/mobile.rs); the Service exists only to stop Android from reclaiming
    // the process. Channels are created by the Service's onCreate.
    startME55Service()

    // M5: request POST_NOTIFICATIONS (runtime permission on API 33+) so the
    // inbound-message notifications posted from Rust actually display. On API
    // < 33 the permission is granted at install time, so nothing to ask.
    requestNotificationPermissionIfNeeded()
  }

  private fun startME55Service() {
    val intent = Intent(this, ME55Service::class.java)
    ContextCompat.startForegroundService(this, intent)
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

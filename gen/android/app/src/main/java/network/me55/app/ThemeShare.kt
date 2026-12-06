package network.me55.app

import android.content.ClipData
import android.content.Intent
import android.util.Log
import android.webkit.JavascriptInterface
import androidx.core.content.FileProvider
import java.io.File

/** Hands a theme JSON to the Android share sheet. The same me55-theme file PC downloads. */
class ThemeShareBridge(private val activity: MainActivity) {
    @JavascriptInterface
    fun share(filename: String?, json: String?) {
        val body = json ?: return
        if (body.length > 100_000) return
        val safe = (filename ?: "me55-theme.json")
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .ifBlank { "me55-theme.json" }
            .let { if (it.endsWith(".json")) it else "$it.json" }
            .take(80)
        activity.runOnUiThread {
            try {
                val dir = File(activity.cacheDir, "themes").apply { mkdirs() }
                val file = File(dir, safe)
                file.writeText(body, Charsets.UTF_8)
                val uri = FileProvider.getUriForFile(
                    activity,
                    "${activity.packageName}.fileprovider",
                    file
                )
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "application/json"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    putExtra(Intent.EXTRA_TITLE, safe)
                    clipData = ClipData.newRawUri(safe, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                activity.startActivity(Intent.createChooser(send, "Выгрузить тему"))
            } catch (e: Exception) {
                Log.e("ME55Theme", "share failed: ${e.message}", e)
            }
        }
    }
}

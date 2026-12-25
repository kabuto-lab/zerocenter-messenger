package network.me55.app

import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.util.Log
import android.webkit.WebView
import androidx.webkit.WebViewCompat

/**
 * The page is drawn by the phone's own WebView. An old one cannot read our
 * scripts at all and leaves an empty window without a word, so say it here.
 */
internal object WebViewAge {
    /** `Object.hasOwn` in dist/app.js. `??=` needs 85, below that nothing runs. */
    const val NEEDED = 93

    /** By the engine, not by the package: Huawei numbers its WebView its own way. */
    fun engine(userAgent: String?): Int? =
        userAgent?.let { Regex("Chrome/(\\d{1,5})\\.").find(it) }?.groupValues?.get(1)?.toIntOrNull()

    /** The version if it is too old. An unknown engine is not accused. */
    fun tooOld(userAgent: String?): Int? = engine(userAgent)?.takeIf { it < NEEDED }

    fun warn(activity: MainActivity, webView: WebView): AlertDialog? {
        val version = tooOld(webView.settings.userAgentString) ?: return null
        // Android 8 and 9 may use Chrome itself for this.
        val name = WebViewCompat.getCurrentWebViewPackage(activity)?.packageName ?: "com.google.android.webview"
        return AlertDialog.Builder(activity)
            .setTitle(R.string.webview_old_title)
            .setMessage(activity.getString(R.string.webview_old_text, version, NEEDED))
            .setPositiveButton(R.string.webview_old_update) { _, _ ->
                try {
                    activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=$name")))
                } catch (e: Exception) {
                    Log.w("ME55Main", "No application store: ${e.javaClass.simpleName}")
                }
            }
            .setNegativeButton(R.string.notifications_understood, null)
            .show()
    }
}

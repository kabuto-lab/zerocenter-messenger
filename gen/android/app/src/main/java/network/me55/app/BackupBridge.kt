package network.me55.app

import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.util.Log
import android.webkit.JavascriptInterface
import androidx.activity.result.contract.ActivityResultContracts
import java.io.File
import java.io.IOException

/** `window.ME55Backup`: puts a finished backup where the user wants it. */
internal class BackupSaver(private val activity: MainActivity) {
    // The user may take minutes, and Android may recreate the Activity meanwhile.
    private val place = activity.registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { target -> onPlace(target) }

    fun ask(name: String) {
        if (!NAME.matches(name) || !File(folder(), name).isFile) return report(false)
        pending = name
        try {
            place.launch(name)
        } catch (e: Exception) {
            Log.w(TAG, "No window for saving a file: ${e.javaClass.simpleName}")
            report(false)
        }
    }

    private fun folder() = File(activity.cacheDir, "backup")

    private fun onPlace(target: Uri?) {
        val name = pending
        pending = null
        // On refusal the file stays for another try, the next backup removes it.
        if (target == null || name == null) return report(false)
        val file = File(folder(), name)
        val resolver = activity.applicationContext.contentResolver
        Thread {
            val saved = try {
                val out = resolver.openOutputStream(target, "wt") ?: throw IOException("no stream")
                out.use { to -> file.inputStream().use { it.copyTo(to) } }
                file.delete()
                true
            } catch (e: Exception) {
                Log.w(TAG, "Backup is not saved: ${e.javaClass.simpleName}")
                // Half a backup must not look like one.
                try {
                    DocumentsContract.deleteDocument(resolver, target)
                } catch (_: Exception) {
                }
                false
            }
            report(saved)
        }.start()
    }

    private fun report(saved: Boolean) = activity.runOnUiThread { activity.backupSaved(saved) }

    companion object {
        private const val TAG = "ME55Backup"
        /** As `free_name` in `src/gui/backup_ipc.rs` makes them. */
        val NAME = Regex("ME55-\\d{4}-\\d{2}-\\d{2}(-\\d{1,4})?\\.me55backup")
        private var pending: String? = null
    }
}

class BackupBridge internal constructor(private val activity: MainActivity, private val saver: BackupSaver) {
    @JavascriptInterface
    fun save(name: String?) = activity.runOnUiThread { saver.ask(name.orEmpty()) }
}

/** `window.ME55Share`: the contact code as text. */
class TextShareBridge(private val activity: MainActivity) {
    @JavascriptInterface
    fun shareText(title: String?, text: String?) {
        val body = text?.takeIf { it.isNotBlank() && it.length <= 4_000 } ?: return
        val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, body)
        activity.runOnUiThread {
            try {
                activity.startActivity(Intent.createChooser(send, title?.take(100)))
            } catch (e: Exception) {
                Log.w("ME55Share", "share failed: ${e.javaClass.simpleName}")
            }
        }
    }
}

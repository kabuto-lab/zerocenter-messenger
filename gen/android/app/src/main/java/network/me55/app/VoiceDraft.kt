package network.me55.app

import java.io.ByteArrayOutputStream

/**
 * The recording not sent yet, held in process memory so it outlives the
 * Activity and its WebView. Deliberately never written to disk: the history is
 * encrypted at rest and a plaintext recording beside it would not be. It is
 * lost when the process dies.
 */
internal class VoiceDraft(private val maxBytes: Int = MAX_BYTES) {
    companion object {
        /** Five minutes at 24 kbit/s is about 900 KB; the rest is headroom. */
        const val MAX_BYTES = 2 * 1024 * 1024
        const val MAX_READ = 256 * 1024

        private val CHAT = Regex("[A-Za-z0-9:._-]{1,200}")
        private val MIME = Regex("audio/[a-z0-9]{1,16}(; ?codecs=[A-Za-z0-9.]{1,32})?")

        /** One per process, shared by every Activity instance. */
        val shared = VoiceDraft()
    }

    private val bytes = ByteArrayOutputStream()
    private var chat: String? = null
    private var mime = ""
    private var chunks = 0
    private var durationMs = 0L
    private var complete = false

    /** Replaces any previous draft. */
    @Synchronized
    fun begin(chat: String?, mime: String?): Boolean {
        if (chat == null || mime == null || !CHAT.matches(chat) || !MIME.matches(mime)) return false
        clear()
        this.chat = chat
        this.mime = mime
        return true
    }

    /**
     * Chunks must arrive in order: a container with a hole cannot be played.
     * @return total size, or -1 when the chunk was not stored.
     */
    @Synchronized
    fun append(index: Int, chunk: ByteArray, durationMs: Long): Int {
        if (chat == null || complete || index != chunks || chunk.isEmpty()) return -1
        if (durationMs < this.durationMs || chunk.size > maxBytes - bytes.size()) return -1
        bytes.write(chunk, 0, chunk.size)
        chunks++
        this.durationMs = durationMs
        return bytes.size()
    }

    @Synchronized
    fun finish(durationMs: Long): Boolean {
        if (chat == null || bytes.size() == 0 || durationMs < this.durationMs) return false
        this.durationMs = durationMs
        complete = true
        return true
    }

    /** Patterns above leave nothing that would need JSON escaping. */
    @Synchronized
    fun infoJson(): String =
        if (chat == null || bytes.size() == 0) "null"
        else "{\"chat\":\"$chat\",\"mime\":\"$mime\",\"bytes\":${bytes.size()},\"chunks\":$chunks," +
            "\"durationMs\":$durationMs,\"complete\":$complete}"

    /** At most [MAX_READ] bytes; empty at the end or outside the draft. */
    @Synchronized
    fun read(offset: Int): ByteArray {
        if (chat == null || offset < 0 || offset >= bytes.size()) return ByteArray(0)
        return bytes.toByteArray().copyOfRange(offset, minOf(bytes.size(), offset + MAX_READ))
    }

    @Synchronized
    fun clear() {
        bytes.reset()
        chat = null
        mime = ""
        chunks = 0
        durationMs = 0L
        complete = false
    }
}

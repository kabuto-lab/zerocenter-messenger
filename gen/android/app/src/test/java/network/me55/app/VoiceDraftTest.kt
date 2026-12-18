package network.me55.app

import org.junit.Assert.*
import org.junit.Test

class VoiceDraftTest {
    private val chat = "d:12D3KooWabc"
    private val mime = "audio/webm;codecs=opus"

    private fun begun(max: Int = VoiceDraft.MAX_BYTES) =
        VoiceDraft(max).apply { assertTrue(begin(chat, mime)) }

    @Test
    fun interruptedRecordingIsReadableButMarkedIncomplete() {
        val draft = begun()
        assertEquals("null", draft.infoJson())
        assertEquals(2, draft.append(0, byteArrayOf(1, 2), 1_000))
        assertEquals(3, draft.append(1, byteArrayOf(3), 2_000))
        assertEquals(
            "{\"chat\":\"$chat\",\"mime\":\"$mime\",\"bytes\":3,\"chunks\":2,\"durationMs\":2000,\"complete\":false}",
            draft.infoJson()
        )
        assertArrayEquals(byteArrayOf(1, 2, 3), draft.read(0))
    }

    @Test
    fun finishedDraftAcceptsNoMoreChunks() {
        val draft = begun()
        assertFalse(draft.finish(0))
        draft.append(0, byteArrayOf(1), 1_000)
        assertTrue(draft.finish(1_200))
        assertTrue(draft.infoJson().contains("\"durationMs\":1200,\"complete\":true"))
        assertEquals(-1, draft.append(1, byteArrayOf(2), 2_000))
    }

    @Test
    fun missingRepeatedEmptyAndBackdatedChunksAreRejected() {
        val draft = begun()
        draft.append(0, byteArrayOf(1), 1_000)
        assertEquals(-1, draft.append(0, byteArrayOf(1), 1_000))
        assertEquals(-1, draft.append(2, byteArrayOf(1), 2_000))
        assertEquals(-1, draft.append(1, ByteArray(0), 2_000))
        assertEquals(-1, draft.append(1, byteArrayOf(1), 999))
        assertFalse(draft.finish(999))
        assertArrayEquals(byteArrayOf(1), draft.read(0))
    }

    @Test
    fun sizeLimitKeepsWhatWasAlreadyStored() {
        val draft = begun(max = 3)
        assertEquals(2, draft.append(0, ByteArray(2), 1_000))
        assertEquals(-1, draft.append(1, ByteArray(2), 2_000))
        assertEquals(3, draft.append(1, ByteArray(1), 2_000))
    }

    @Test
    fun readingIsPagedAndBounded() {
        val draft = begun()
        val data = ByteArray(VoiceDraft.MAX_READ + 10) { it.toByte() }
        draft.append(0, data, 1_000)
        assertEquals(VoiceDraft.MAX_READ, draft.read(0).size)
        assertArrayEquals(data.copyOfRange(VoiceDraft.MAX_READ, data.size), draft.read(VoiceDraft.MAX_READ))
        assertEquals(0, draft.read(data.size).size)
        assertEquals(0, draft.read(-1).size)
        assertEquals(0, draft.read(Int.MAX_VALUE).size)
    }

    @Test
    fun namesThatCouldBreakOutOfJsonAreRejected() {
        val draft = VoiceDraft()
        for (bad in listOf(null, "", "a\"b", "a\\b", "a b", "a\nb", "x".repeat(201))) {
            assertFalse("$bad", draft.begin(bad, mime))
        }
        for (bad in listOf(null, "", "video/webm", "audio/webm\"", "audio/webm;codecs=\"opus\"", "audio/webm\n")) {
            assertFalse("$bad", draft.begin(chat, bad))
        }
        assertEquals(-1, draft.append(0, byteArrayOf(1), 1))
        assertTrue(draft.begin(chat, "audio/webm; codecs=opus"))
        assertTrue(draft.begin("g:0f-3a_b.c", "audio/mp4"))
    }

    @Test
    fun newRecordingAndClearDropThePreviousOne() {
        val draft = begun()
        draft.append(0, byteArrayOf(1), 5_000)
        draft.begin("g:2", mime)
        assertEquals("null", draft.infoJson())
        assertEquals(1, draft.append(0, byteArrayOf(9), 100))
        draft.clear()
        assertEquals("null", draft.infoJson())
        assertEquals(0, draft.read(0).size)
        assertEquals(-1, draft.append(0, byteArrayOf(1), 1))
    }
}

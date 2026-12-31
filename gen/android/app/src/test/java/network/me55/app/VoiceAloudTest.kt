package network.me55.app

import org.junit.Assert.*
import org.junit.Test

class VoiceAloudTest {
    private fun bytes(vararg parts: Any): ByteArray = parts.fold(ByteArray(0)) { all, part ->
        all + if (part is ByteArray) part else byteArrayOf((part as Int).toByte())
    }

    private val open = bytes(0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)
    private fun size(value: Int) = bytes(0x01, 0, 0, 0, 0, 0, 0, value)
    private val header = bytes(0x1A, 0x45, 0xDF, 0xA3, 0x81, 0x00)
    private val segment = bytes(0x18, 0x53, 0x80, 0x67)
    private val cluster = bytes(0x1F, 0x43, 0xB6, 0x75)

    /** Two seconds of a recording: a time and a block in each cluster. */
    private fun recording(whole: ByteArray, first: ByteArray, second: ByteArray) = bytes(
        header, segment, whole,
        cluster, first, 0xE7, 0x81, 0x00, 0xA3, 0x84, 0x81, 0x00, 0x00, 0x80,
        cluster, second, 0xE7, 0x81, 0x01, 0xA3, 0x85, 0x81, 0x00, 0x00, 0x80, 0x07
    )

    @Test
    fun openSizesAreFilledInWithoutMovingAnything() {
        assertArrayEquals(recording(size(43), size(9), size(10)), withWebmSizes(recording(open, open, open)))
    }

    @Test
    fun aFinishedOrForeignFileIsLeftAlone() {
        val finished = recording(size(43), size(9), size(10))
        assertArrayEquals(finished, withWebmSizes(finished))
        val cut = recording(open, open, open).copyOf(40)
        assertArrayEquals(cut, withWebmSizes(cut))
        for (other in listOf(bytes(), bytes(0), "OggS\u0000\u0002".toByteArray(), bytes(0, 0, 0, 0x20, 0x66, 0x74, 0x79, 0x70))) {
            assertArrayEquals(other, withWebmSizes(other))
        }
    }
}

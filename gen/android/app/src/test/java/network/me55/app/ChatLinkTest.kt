package network.me55.app

import org.junit.Assert.*
import org.junit.Test

class ChatLinkTest {
    private val direct = "d:12D3KooWAbCdEfGhJkLmNpQrStUvWxYz123456789AbCdEfGhJkL"
    private val group = "g:" + "0a".repeat(32)

    @Test
    fun acceptsBothKindsOfChats() {
        assertEquals(direct, ChatLink.parse(direct))
        assertEquals(group, ChatLink.parse(group))
        assertFalse(ChatLink.isGroup(direct))
        assertTrue(ChatLink.isGroup(group))
    }

    @Test
    fun followsOnlyOurOwnNotifications() {
        assertEquals(direct, ChatLink.accept(direct, "00ff", "00ff"))
        for (pass in listOf(null, "", "00fe", "00ff0", "00f")) {
            assertNull(pass, ChatLink.accept(direct, pass, "00ff"))
        }
        assertNull(ChatLink.accept(direct, "", ""))
        assertNull(ChatLink.accept("d:'", "00ff", "00ff"))
    }

    @Test
    fun refusesEverythingThatCouldLeaveTheScriptLiteral() {
        for (bad in listOf(
            null, "", "d:", "x:$direct", "$direct');alert(1)//", "$direct\n", "g:${"0A".repeat(32)}",
            "d:12D3KooW0OIl0OIl0OIl0OIl0OIl0OIl0OIl0OIl", "g:abc", " $direct"
        )) {
            assertNull(bad, ChatLink.parse(bad))
        }
        assertThrows(IllegalArgumentException::class.java) { ChatLink.script("d:'") }
        assertTrue(ChatLink.script(group).endsWith("('$group');"))
    }
}

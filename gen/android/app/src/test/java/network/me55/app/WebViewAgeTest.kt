package network.me55.app

import org.junit.Assert.*
import org.junit.Test

class WebViewAgeTest {
    private fun agent(engine: String) =
        "Mozilla/5.0 (Linux; Android 9; Phone; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 $engine Mobile Safari/537.36"

    @Test
    fun namesAnEngineThatCannotReadThePage() {
        assertEquals(69, WebViewAge.tooOld(agent("Chrome/69.0.3497.100")))
        assertEquals(WebViewAge.NEEDED - 1, WebViewAge.tooOld(agent("Chrome/${WebViewAge.NEEDED - 1}.0.1.2")))
    }

    @Test
    fun leavesAGoodOrUnknownEngineAlone() {
        for (good in listOf(agent("Chrome/${WebViewAge.NEEDED}.0.1.2"), agent("Chrome/143.0.0.0"), agent(""), "", null)) {
            assertNull(good, WebViewAge.tooOld(good))
        }
        // Huawei: its own number stands next to the engine's.
        assertNull(WebViewAge.tooOld(agent("Chrome/114.0.5735.196 HuaweiBrowser/14.0.0.331")))
    }
}

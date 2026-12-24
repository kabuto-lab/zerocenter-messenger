package network.me55.app

import java.io.File
import network.me55.app.VoicePermissionDecision.*
import org.junit.Assert.*
import org.junit.Test

class VoicePermissionPolicyTest {
    private val policy = VoicePermissionPolicy
    private val audio = listOf(VoicePermissionPolicy.AUDIO_CAPTURE)
    private val page = "http://tauri.localhost/"

    private fun decide(
        trusted: Boolean = true, visible: Boolean = true, call: Boolean = false,
        pending: Boolean = false, granted: Boolean = false
    ) = policy.decide(trusted, visible, call, pending, granted)

    @Test
    fun onlyTheExactApplicationOriginIsAccepted() {
        assertTrue(policy.isAppOrigin("http://tauri.localhost"))
        assertTrue(policy.isAppOrigin("http://tauri.localhost/"))
        for (other in listOf(
            null, "", "null", "about:blank", "file:///", "https://tauri.localhost/",
            "http://tauri.localhost:8080/", "http://tauri.localhost.evil.example/",
            "http://evil.tauri.localhost/", "http://ipc.localhost/", "http://localhost:1420/",
            "http://tauri.localhost@evil.example/", "HTTP://TAURI.LOCALHOST/", " http://tauri.localhost"
        )) assertFalse("$other", policy.isAppOrigin(other))
    }

    @Test
    fun theTopPageMustBeOursToo() {
        assertTrue(policy.isTrusted(page, "http://tauri.localhost/index.html#chat", audio))
        assertFalse(policy.isTrusted(page, "https://evil.example/", audio))
        assertFalse(policy.isTrusted(page, "http://tauri.localhost.evil.example/", audio))
        assertFalse(policy.isTrusted(page, "http://tauri.localhost@evil.example/", audio))
        assertFalse(policy.isTrusted(page, null, audio))
        assertFalse(policy.isTrusted("https://evil.example/", page, audio))
    }

    @Test
    fun cameraMidiDrmAndMixedRequestsAreRefused() {
        val video = "android.webkit.resource.VIDEO_CAPTURE"
        for (resources in listOf(
            emptyList(), listOf(video), audio + video, listOf("android.webkit.resource.MIDI_SYSEX"),
            listOf("android.webkit.resource.PROTECTED_MEDIA_ID"), audio + audio
        )) assertFalse("$resources", policy.isTrusted(page, page, resources))
    }

    @Test
    fun untrustedRequestIsRefusedEvenWithTheSystemPermissionAndWithoutAnEvent() {
        assertEquals(Refuse to null, decide(trusted = false, granted = true))
    }

    @Test
    fun trustedRequestAsksOnceAndThenIsGranted() {
        assertEquals(AskSystem to null, decide())
        assertEquals(Grant to null, decide(granted = true))
    }

    @Test
    fun backgroundCallAndOpenDialogRefuseWithAReason() {
        assertEquals(Refuse to VoiceDenial("background", true), decide(visible = false, granted = true))
        assertEquals(Refuse to VoiceDenial("call", true), decide(call = true, granted = true))
        assertEquals(Refuse to VoiceDenial("busy", true), decide(pending = true))
    }

    @Test
    fun systemAnswerTellsARefusalFromABlockAndFromNoAnswer() {
        assertNull(policy.denialAfterDialog(true, false, false))
        assertEquals(VoiceDenial("denied", true), policy.denialAfterDialog(false, false, true))
        assertEquals(VoiceDenial("denied", true), policy.denialAfterDialog(false, true, true))
        assertEquals(VoiceDenial("denied", false), policy.denialAfterDialog(false, true, false))
        assertEquals(VoiceDenial("denied", null), policy.denialAfterDialog(false, false, false))
        assertEquals(VoiceDenial("cancelled", true), policy.denialAfterDialog(null, false, false))
    }

    @Test
    fun denialFieldsAreTheContractWithThePage() {
        assertEquals("\"reason\":\"denied\",\"canAskAgain\":null", VoiceDenial("denied", null).fields())
        assertEquals("\"reason\":\"denied\",\"canAskAgain\":false", VoiceDenial("denied", false).fields())
    }

    /** The origin constant is only right while Tauri serves the UI over http. */
    @Test
    fun applicationOriginMatchesTheTauriConfiguration() {
        val config = File("../../../tauri.conf.json").readText()
        assertFalse(Regex("\"useHttpsScheme\"\\s*:\\s*true").containsMatchIn(config))
    }

    @Test
    fun manifestDeclaresTheMicrophoneButKeepsTheServiceType() {
        val manifest = File("src/main/AndroidManifest.xml").readText()
        for (name in listOf("RECORD_AUDIO", "MODIFY_AUDIO_SETTINGS")) {
            assertTrue(name, manifest.contains("<uses-permission android:name=\"android.permission.$name\" />"))
        }
        // specialUse is "always connected"; recording never runs in the Service.
        val types = Regex("android:foregroundServiceType=\"([^\"]*)\"").findAll(manifest).map { it.groupValues[1] }.toList()
        assertEquals(listOf("dataSync|specialUse"), types)
        assertFalse(manifest.contains("FOREGROUND_SERVICE_MICROPHONE"))
        assertFalse(manifest.contains("android.permission.CAMERA"))
    }
}

package network.me55.app

internal enum class VoicePermissionDecision { Refuse, Grant, AskSystem }

/**
 * Decides who may open the microphone. Anything that is not certainly this
 * application's own page asking for audio alone is refused.
 */
internal object VoicePermissionPolicy {
    /** Same value as PermissionRequest.RESOURCE_AUDIO_CAPTURE. */
    const val AUDIO_CAPTURE = "android.webkit.resource.AUDIO_CAPTURE"

    /**
     * Tauri serves the packaged UI from this origin on Android. It changes to
     * https only if `useHttpsScheme` is turned on in tauri.conf.json.
     */
    const val APP_ORIGIN = "http://tauri.localhost"

    /** WebView reports an origin with a trailing slash. No parsing, no aliases. */
    fun isAppOrigin(origin: String?) = origin == APP_ORIGIN || origin == "$APP_ORIGIN/"

    fun isAppPage(url: String?) = url != null && (url == APP_ORIGIN || url.startsWith("$APP_ORIGIN/"))

    fun isAudioOnly(resources: List<String>) = resources == listOf(AUDIO_CAPTURE)

    /** Requests failing this are refused silently: the page is not ours to notify. */
    fun isTrusted(origin: String?, pageUrl: String?, resources: List<String>) =
        isAppOrigin(origin) && isAppPage(pageUrl) && isAudioOnly(resources)

    fun decide(
        trusted: Boolean,
        visible: Boolean,
        callActive: Boolean,
        dialogPending: Boolean,
        granted: Boolean
    ): Pair<VoicePermissionDecision, VoiceDenial?> = when {
        !trusted -> VoicePermissionDecision.Refuse to null
        !visible -> refuse("background")
        callActive -> refuse("call")
        dialogPending -> refuse("busy")
        granted -> VoicePermissionDecision.Grant to null
        else -> VoicePermissionDecision.AskSystem to null
    }

    private fun refuse(reason: String) =
        VoicePermissionDecision.Refuse to VoiceDenial(reason, true)

    /**
     * @param answer null when Android returned no answer at all (another
     * permission dialog was open, or the request was cancelled).
     */
    fun denialAfterDialog(answer: Boolean?, rationaleBefore: Boolean, rationaleAfter: Boolean): VoiceDenial? =
        when {
            answer == true -> null
            answer == null -> VoiceDenial("cancelled", true)
            rationaleAfter -> VoiceDenial("denied", true)
            // The last allowed refusal: Android will not show the dialog again.
            rationaleBefore -> VoiceDenial("denied", false)
            // Dialog dismissed, or blocked earlier. Android does not tell which.
            else -> VoiceDenial("denied", null)
        }
}

/** [canAskAgain] is null when Android gives no way to know. */
internal data class VoiceDenial(val reason: String, val canAskAgain: Boolean?) {
    fun fields() = "\"reason\":\"$reason\",\"canAskAgain\":$canAskAgain"
}

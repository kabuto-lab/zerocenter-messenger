package network.me55.app

import android.graphics.Bitmap
import android.net.Uri
import android.os.Message
import android.view.View
import android.webkit.ConsoleMessage
import android.webkit.GeolocationPermissions
import android.webkit.JsPromptResult
import android.webkit.JsResult
import android.webkit.PermissionRequest
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebView

/**
 * wry's generated RustWebChromeClient with one answer replaced: it grants the
 * microphone to whatever page asks, without looking at the origin. That class
 * is final and rewritten by every build, so it is wrapped, not edited. JS
 * dialogs, the file chooser, the console and titles still go to [wry].
 */
class VoiceChromeClient(
    private val wry: WebChromeClient,
    private val voice: VoiceController
) : WebChromeClient() {
    override fun onPermissionRequest(request: PermissionRequest) = voice.onPermissionRequest(request)

    override fun onPermissionRequestCanceled(request: PermissionRequest) =
        voice.onPermissionRequestCanceled(request)

    override fun onShowFileChooser(
        webView: WebView, filePathCallback: ValueCallback<Array<Uri>>, fileChooserParams: FileChooserParams
    ) = wry.onShowFileChooser(webView, filePathCallback, fileChooserParams)

    override fun onJsAlert(view: WebView, url: String, message: String, result: JsResult) =
        wry.onJsAlert(view, url, message, result)

    override fun onJsConfirm(view: WebView, url: String, message: String, result: JsResult) =
        wry.onJsConfirm(view, url, message, result)

    override fun onJsPrompt(
        view: WebView, url: String, message: String, defaultValue: String, result: JsPromptResult
    ) = wry.onJsPrompt(view, url, message, defaultValue, result)

    override fun onJsBeforeUnload(view: WebView, url: String, message: String, result: JsResult) =
        wry.onJsBeforeUnload(view, url, message, result)

    override fun onGeolocationPermissionsShowPrompt(
        origin: String, callback: GeolocationPermissions.Callback
    ) = wry.onGeolocationPermissionsShowPrompt(origin, callback)

    override fun onGeolocationPermissionsHidePrompt() = wry.onGeolocationPermissionsHidePrompt()

    override fun onConsoleMessage(consoleMessage: ConsoleMessage) = wry.onConsoleMessage(consoleMessage)

    override fun onReceivedTitle(view: WebView, title: String) = wry.onReceivedTitle(view, title)

    override fun onReceivedIcon(view: WebView, icon: Bitmap) = wry.onReceivedIcon(view, icon)

    override fun onProgressChanged(view: WebView, newProgress: Int) = wry.onProgressChanged(view, newProgress)

    override fun onShowCustomView(view: View, callback: CustomViewCallback) = wry.onShowCustomView(view, callback)

    override fun onHideCustomView() = wry.onHideCustomView()

    override fun onCreateWindow(
        view: WebView, isDialog: Boolean, isUserGesture: Boolean, resultMsg: Message
    ) = wry.onCreateWindow(view, isDialog, isUserGesture, resultMsg)

    override fun onCloseWindow(window: WebView) = wry.onCloseWindow(window)

    override fun onRequestFocus(view: WebView) = wry.onRequestFocus(view)

    override fun getDefaultVideoPoster(): Bitmap? = wry.defaultVideoPoster

    override fun getVideoLoadingProgressView(): View? = wry.videoLoadingProgressView

    override fun getVisitedHistory(callback: ValueCallback<Array<String>>) = wry.getVisitedHistory(callback)
}

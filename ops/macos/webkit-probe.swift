// What does the WebKit of this macOS offer to dist/voice.js? Runs without a
// microphone: swiftc -o probe ops/macos/webkit-probe.swift && ./probe
//
// The page is served from tauri://localhost, as in the app. A synthetic tone is
// recorded with the settings of voice.js and played back from a blob: address.
// Exit 1: the app could not record here, or the file is not what the voice
// contract accepts. Recording that did not finish is only reported: a CI machine
// may have no sound output, and then WebKit does not run the audio graph.
import AppKit
import WebKit

let page = """
<!DOCTYPE html><meta charset="utf-8"><script>
const TYPE = 'audio/webm;codecs=opus';
const wait = ms => new Promise(done => setTimeout(done, ms));
const within = (promise, ms, what) => Promise.race([promise, wait(ms).then(() => { throw new Error('timeout: ' + what); })]);
async function tone() {
  const context = new AudioContext(), source = context.createOscillator(), out = context.createMediaStreamDestination();
  source.connect(out); source.start();
  await within(context.resume(), 5000, 'audio context');
  const recorder = new MediaRecorder(out.stream, {mimeType: TYPE, audioBitsPerSecond: 24000}), chunks = [];
  recorder.ondataavailable = event => { if (event.data.size) chunks.push(event.data); };
  const stopped = new Promise(done => { recorder.onstop = done; });
  recorder.start(1000);
  await wait(3000);
  recorder.stop();
  await within(stopped, 3000, 'recorder stop'); // voice.js waits as long.
  const blob = new Blob(chunks, {type: TYPE}), head = new Uint8Array(await blob.slice(0, 4).arrayBuffer());
  const result = {recordedType: recorder.mimeType, bytes: blob.size, chunks: chunks.length, magic: Array.from(head, b => b.toString(16).padStart(2, '0')).join('')};
  const audio = new Audio();
  audio.src = URL.createObjectURL(blob);
  try {
    const ended = new Promise((done, fail) => { audio.onended = done; audio.onerror = () => fail(new Error('media error ' + audio.error?.code)); });
    await within(audio.play(), 5000, 'play');
    await within(ended, 8000, 'playback end');
    result.playback = 'played ' + audio.currentTime.toFixed(1) + ' s';
  } catch (error) { result.playback = String(error); }
  return result;
}
(async () => {
  const audio = new Audio(), record = type => typeof MediaRecorder !== 'undefined' && MediaRecorder.isTypeSupported(type);
  const result = {
    secureContext: isSecureContext, getUserMedia: !!navigator.mediaDevices?.getUserMedia,
    recordWebm: record(TYPE), recordOgg: record('audio/ogg;codecs=opus'), recordMp4: record('audio/mp4'),
    playWebm: audio.canPlayType(TYPE), playOgg: audio.canPlayType('audio/ogg;codecs=opus'), userAgent: navigator.userAgent,
  };
  if (result.recordWebm) try { result.tone = await tone(); } catch (error) { result.toneError = String(error); }
  webkit.messageHandlers.probe.postMessage(JSON.stringify(result));
})();
</script>
"""

final class Probe: NSObject, WKURLSchemeHandler, WKScriptMessageHandler {
    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        let data = Data(page.utf8)
        task.didReceive(URLResponse(url: task.request.url!, mimeType: "text/html", expectedContentLength: data.count, textEncodingName: "utf-8"))
        task.didReceive(data)
        task.didFinish()
    }
    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        let text = message.body as? String ?? "{}"
        print(text)
        let result = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] ?? [:]
        var problems: [String] = []
        for key in ["secureContext", "getUserMedia"] where result[key] as? Bool != true { problems.append("no \(key)") }
        if (result["playWebm"] as? String ?? "").isEmpty { problems.append("cannot play WebM/Opus") }
        if #available(macOS 15.4, *), result["recordWebm"] as? Bool != true { problems.append("cannot record WebM/Opus") }
        if let tone = result["tone"] as? [String: Any], (tone["bytes"] as? Int ?? 0) > 0 {
            if tone["magic"] as? String != "1a45dfa3" { problems.append("the recording is not a WebM file") }
        } else {
            print("NOT PROVEN: no synthetic recording was made on this machine")
        }
        print(problems.isEmpty ? "probe passed" : "PROBE FAILED: " + problems.joined(separator: ", "))
        exit(problems.isEmpty ? 0 : 1)
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let probe = Probe()
let configuration = WKWebViewConfiguration()
configuration.setURLSchemeHandler(probe, forURLScheme: "tauri")
configuration.userContentController.add(probe, name: "probe")
configuration.mediaTypesRequiringUserActionForPlayback = [] // As wry does for the app.
let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 300), styleMask: [.titled], backing: .buffered, defer: false)
let view = WKWebView(frame: window.contentLayoutRect, configuration: configuration)
window.contentView = view
window.orderFrontRegardless()
view.load(URLRequest(url: URL(string: "tauri://localhost/")!))
DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
    print("PROBE FAILED: the page gave no answer in 60 seconds")
    exit(1)
}
app.run()

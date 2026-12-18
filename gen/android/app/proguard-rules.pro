# ME55 P15: keep JNI bridge used by Service cold-start without Activity.
-keep class network.me55.app.NodeRuntime { *; }
-keepclassmembers class network.me55.app.NodeRuntime {
    native <methods>;
}
-keep class network.me55.app.ME55Service { *; }
-keep class network.me55.app.MainActivity { *; }
-keep class network.me55.app.ThemeShareBridge { *; }
-keepclassmembers class network.me55.app.ThemeShareBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class network.me55.app.VoiceBridge {
    @android.webkit.JavascriptInterface <methods>;
}

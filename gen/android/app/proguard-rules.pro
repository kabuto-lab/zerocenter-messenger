# ME55 P15: keep JNI bridge used by Service cold-start without Activity.
-keep class network.me55.app.NodeRuntime { *; }
-keepclassmembers class network.me55.app.NodeRuntime {
    native <methods>;
}
-keep class network.me55.app.ME55Service { *; }
-keep class network.me55.app.MainActivity { *; }
# Called by name from src/gui/android_notify.rs.
-keep class network.me55.app.MessageNotifications {
    public static void post(android.content.Context, java.lang.String);
}
-keep class network.me55.app.VoiceAloud {
    public static void receive(android.content.Context, java.lang.String, long);
}
-keepclassmembers class network.me55.app.NotificationBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keep class network.me55.app.ThemeShareBridge { *; }
-keepclassmembers class network.me55.app.ThemeShareBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class network.me55.app.VoiceBridge {
    @android.webkit.JavascriptInterface <methods>;
}

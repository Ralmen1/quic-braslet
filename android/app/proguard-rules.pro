# Keep native JNI bridge for hev-socks5-tunnel (libhev-socks5-tunnel.so)
-keep class hev.htproxy.** { *; }

# Keep Android manifest components explicitly
-keep class com.quicbraslet.android.ui.MainActivity { *; }
-keep class com.quicbraslet.android.vpn.BrasletVpnService { *; }
-keep class com.quicbraslet.android.widget.BrasletWidgetProvider { *; }
-keep class com.quicbraslet.android.widget.BrasletTileService { *; }
-keep class androidx.core.content.FileProvider { *; }

# Keep helpful stack trace metadata for crash diagnostics
-keepattributes SourceFile,LineNumberTable,Signature,InnerClasses,EnclosingMethod

# Avoid harmless warnings from transitive annotations
-dontwarn javax.annotation.**
-dontwarn org.codehaus.mojo.animal_sniffer.**

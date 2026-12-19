# JNI siniflari ismini korumali
-keep class com.ikpehlivan.layerlab.guard.Native { *; }

# Guard ve interceptor siniflari: silinmesin, inline edilmesin (Frida ile hook edilebilir kalsin), ama isimleri R8 degistirebilir
-keep,allowobfuscation class com.ikpehlivan.layerlab.guard.** { *; }
-keep,allowobfuscation class com.ikpehlivan.layerlab.net.PinInterceptor { *; }

# L2/L3'te tum siniflari tek pakete topla
-repackageclasses ''
-allowaccessmodification

-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**

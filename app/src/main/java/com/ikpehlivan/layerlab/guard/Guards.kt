package com.ikpehlivan.layerlab.guard

import android.content.Context
import com.ikpehlivan.layerlab.BuildConfig

/** Her guard bir probe maskesi dondurur (0 = temiz). Verdict ve attestation bu maskelerden turetilir. */
data class Report(val root: Int, val emu: Int, val frida: Int, val tamper: Int, val nat: Int) {
    val detected: Boolean get() = (root or emu or frida or tamper or nat) != 0
}

object Guards {
    val ENFORCE: Boolean = BuildConfig.ENFORCE

    /** Application.onCreate: en erken tripwire. L2+ Frida'yi, L3 ayrica native watchdog'u baslatir. */
    fun boot(@Suppress("UNUSED_PARAMETER") ctx: Context) {
        if (BuildConfig.LEVEL >= 2 && FridaGuard.probe() != 0) die("frida@boot")
        if (BuildConfig.LEVEL >= 3) System.loadLibrary("guard") // JNI_OnLoad: ilk tarama + watchdog thread
    }

    fun collect(ctx: Context): Report {
        val l = BuildConfig.LEVEL
        return Report(
            root = RootGuard.probe(ctx, l),
            emu = EmulatorGuard.probe(l),
            frida = if (l >= 2) FridaGuard.probe() else 0,
            tamper = if (l >= 2) TamperGuard.probe(ctx) else 0,
            nat = if (l >= 3) Native.probe() else 0
        )
    }

    /** UI/tripwire karari. Sadece "verdict": sunucu bundan habersizdir. */
    fun allow(r: Report): Boolean = !r.detected

    /**
     * Sunucuya giden attestation anahtari. Verdict'ten degil probe maskelerinden turetilir:
     * allow()'i yamamak uygulamayi acar ama sunucu decoy flag dondurur.
     */
    fun attestKey(r: Report): ByteArray =
        if (BuildConfig.LEVEL >= 3) {
            Native.attestKey(r.root or (r.emu shl 8) or (r.frida shl 16) or (r.tamper shl 24))
        } else {
            Util.sha256("layerlab|${r.root}|${r.emu}|${r.frida}|${r.tamper}|${r.nat}".toByteArray())
        }

    fun die(reason: String) {
        if (!ENFORCE) return
        android.util.Log.e("LayerLab", "tripwire: $reason")
        android.os.Process.killProcess(android.os.Process.myPid())
        System.exit(10)
    }
}

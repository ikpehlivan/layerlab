package com.ikpehlivan.layerlab.guard

import android.os.Build
import java.io.File

/**
 * Emulator probe'lari. bit0 fingerprint | bit1 hardware | bit2 model | bit3 uretici/marka
 * bit4 qemu dosyalari | bit5 ro.kernel.qemu
 */
object EmulatorGuard {
    private val QEMU_FILES = arrayOf(
        "/dev/qemu_pipe", "/dev/goldfish_pipe", "/sys/qemu_trace",
        "/system/lib/libc_malloc_debug_qemu.so", "/system/bin/qemud"
    )

    fun probe(level: Int): Int {
        var m = 0
        val fp = Build.FINGERPRINT.lowercase()
        if (fp.startsWith("generic") || fp.contains("emulator") || fp.contains("sdk_gphone")) m = m or 1
        val hw = Build.HARDWARE.lowercase()
        if (hw.contains("goldfish") || hw.contains("ranchu") || hw.contains("vbox")) m = m or 2
        val model = Build.MODEL
        if (model.contains("Emulator") || model.contains("Android SDK built for") || model.contains("sdk_gphone")) m = m or 4
        if (Build.MANUFACTURER.equals("Genymotion", true) || Build.BRAND.equals("generic", true)) m = m or 8
        if (level >= 2) {
            if (QEMU_FILES.any { File(it).exists() }) m = m or 16
            if (Util.sysProp("ro.kernel.qemu") == "1") m = m or 32
        }
        return m
    }
}

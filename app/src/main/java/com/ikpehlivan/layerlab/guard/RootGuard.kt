package com.ikpehlivan.layerlab.guard

import android.content.Context
import android.os.Build
import java.io.File

/**
 * Root probe'lari. Donus degeri bir bit maskesidir: 0 = temiz.
 * bit0 su dosyasi | bit1 test-keys | bit2 root uygulamasi | bit3 tehlikeli prop | bit4 su exec | bit5 rw /system
 */
object RootGuard {
    private val SU_PATHS = arrayOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su", "/vendor/bin/su",
        "/su/bin/su", "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su"
    )
    private val ROOT_PKGS = arrayOf(
        "com.topjohnwu.magisk", "io.github.vvb2060.magisk", "com.noshufou.android.su",
        "eu.chainfire.supersu", "me.weishu.kernelsu", "com.koushikdutta.superuser"
    )
    private val BAD_PROPS = mapOf("ro.debuggable" to "1", "ro.secure" to "0")

    fun probe(ctx: Context, level: Int): Int {
        var m = 0
        if (SU_PATHS.any { File(it).exists() }) m = m or 1
        if (Build.TAGS?.contains("test-keys") == true) m = m or 2
        if (level >= 2) {
            if (ROOT_PKGS.any { pkgInstalled(ctx, it) }) m = m or 4
            if (BAD_PROPS.any { (k, v) -> Util.sysProp(k) == v }) m = m or 8
            if (suOnPath()) m = m or 16
            if (systemRw()) m = m or 32
        }
        return m
    }

    private fun pkgInstalled(ctx: Context, pkg: String): Boolean = try {
        ctx.packageManager.getPackageInfo(pkg, 0)
        true
    } catch (_: Throwable) {
        false
    }

    private fun suOnPath(): Boolean = try {
        val p = Runtime.getRuntime().exec(arrayOf("/system/bin/sh", "-c", "command -v su"))
        val out = p.inputStream.bufferedReader().readText().trim()
        p.waitFor()
        out.isNotEmpty()
    } catch (_: Throwable) {
        false
    }

    private fun systemRw(): Boolean = Util.readLines("/proc/mounts").any { line ->
        val f = line.split(" ")
        f.size > 3 && f[1] == "/system" && f[3].split(",").contains("rw")
    }
}

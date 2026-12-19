package com.ikpehlivan.layerlab.guard

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import com.ikpehlivan.layerlab.BuildConfig

/**
 * Tamper probe'lari. bit0 debuggable bayragi | bit1 debugger bagli | bit2 imza uyumsuz
 * Imza kontrolu icin gradle.properties icinde expectedSig (cert SHA-256, hex) tanimli olmali; bos ise atlanir.
 */
object TamperGuard {
    fun probe(ctx: Context): Int {
        var m = 0
        if (ctx.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) m = m or 1
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) m = m or 2
        if (BuildConfig.EXPECTED_SIG.isNotEmpty() && !signatureMatches(ctx)) m = m or 4
        return m
    }

    @Suppress("DEPRECATION")
    private fun signatureMatches(ctx: Context): Boolean = try {
        val pm = ctx.packageManager
        val sigs = if (Build.VERSION.SDK_INT >= 28) {
            pm.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo.apkContentsSigners
        } else {
            pm.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNATURES).signatures
        }
        sigs.any { Util.hex(Util.sha256(it.toByteArray())) == BuildConfig.EXPECTED_SIG }
    } catch (_: Throwable) {
        false
    }
}

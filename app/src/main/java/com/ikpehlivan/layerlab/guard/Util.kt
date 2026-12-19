package com.ikpehlivan.layerlab.guard

import java.io.File
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal object Util {
    /** Gizli API: android.os.SystemProperties.get (greylist). Hata olursa bos string. */
    fun sysProp(key: String): String = try {
        val c = Class.forName("android.os.SystemProperties")
        c.getMethod("get", String::class.java).invoke(null, key) as String
    } catch (_: Throwable) {
        ""
    }

    fun readLines(path: String): List<String> = try {
        File(path).readLines()
    } catch (_: Throwable) {
        emptyList()
    }

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    fun hmacHex(key: ByteArray, msg: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return hex(mac.doFinal(msg.toByteArray()))
    }
}

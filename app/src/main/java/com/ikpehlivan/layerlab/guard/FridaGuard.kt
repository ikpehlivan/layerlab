package com.ikpehlivan.layerlab.guard

import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Frida tespiti (Java katmani). bit0 frida-server portu | bit1 /proc/self/maps | bit2 thread isimleri | bit3 fd linkleri
 */
object FridaGuard {
    private val MAP_NEEDLES = arrayOf("frida", "gum-js", "linjector", "gadget")
    private val THREAD_NEEDLES = arrayOf("gum-js-loop", "gmain", "gdbus", "pool-frida")

    fun probe(): Int {
        var m = 0
        if (portOpen(27042)) m = m or 1
        if (mapsHit()) m = m or 2
        if (threadHit()) m = m or 4
        if (fdHit()) m = m or 8
        return m
    }

    // Ana thread'de ag islemi yasak oldugu icin ayri thread'de dene
    private fun portOpen(port: Int): Boolean {
        val open = AtomicBoolean(false)
        val t = Thread {
            try {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 150); open.set(true) }
            } catch (_: Throwable) {
            }
        }
        t.start()
        t.join(400)
        return open.get()
    }

    private fun mapsHit(): Boolean = Util.readLines("/proc/self/maps").any { line ->
        val l = line.lowercase()
        MAP_NEEDLES.any { l.contains(it) }
    }

    private fun threadHit(): Boolean {
        val tasks = File("/proc/self/task").listFiles() ?: return false
        return tasks.any { t ->
            val name = runCatching { File(t, "comm").readText().trim() }.getOrDefault("")
            THREAD_NEEDLES.any { name.contains(it) }
        }
    }

    private fun fdHit(): Boolean {
        val fds = File("/proc/self/fd").listFiles() ?: return false
        return fds.any { f ->
            val target = runCatching { Files.readSymbolicLink(f.toPath()).toString() }.getOrDefault("")
            target.contains("linjector") || target.contains("frida")
        }
    }
}

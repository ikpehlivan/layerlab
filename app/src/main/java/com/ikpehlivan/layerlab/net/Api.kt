package com.ikpehlivan.layerlab.net

import android.content.Context
import okhttp3.CertificatePinner
import okhttp3.Dns
import okhttp3.OkHttpClient
import java.net.InetAddress
import java.util.concurrent.TimeUnit

object Api {
    const val HOST = "layerlab.local"
    const val PORT = 8443

    /**
     * L1: OkHttp CertificatePinner (SPKI sha256)
     * L2/L3: PinInterceptor (el yapimi, native destekli L3)
     * Tum seviyeler: network_security_config yalnizca lab CA'ya guvenir.
     */
    fun client(ctx: Context, level: Int, labIp: String): OkHttpClient {
        val pin = ctx.assets.open("pin.txt").bufferedReader().readText().trim()
        val b = OkHttpClient.Builder()
            .callTimeout(10, TimeUnit.SECONDS)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> =
                    if (hostname == HOST) listOf(InetAddress.getByName(labIp)) else Dns.SYSTEM.lookup(hostname)
            })
        if (level == 1) {
            b.certificatePinner(CertificatePinner.Builder().add(HOST, "sha256/$pin").build())
        } else {
            b.addNetworkInterceptor(PinInterceptor(level, pin))
        }
        return b.build()
    }
}

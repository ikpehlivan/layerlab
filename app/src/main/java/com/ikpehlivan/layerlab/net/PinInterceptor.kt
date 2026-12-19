package com.ikpehlivan.layerlab.net

import android.util.Base64
import com.ikpehlivan.layerlab.guard.Native
import okhttp3.Interceptor
import okhttp3.Response
import java.io.IOException
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * El yapimi pin kontrolu (network interceptor, handshake sonrasi).
 * CertificatePinner / TrustManager yamalari bunu atlatmaz: yaprak sertifikanin SPKI hash'i burada karsilastirilir.
 * L3'te karsilastirma native katmanda yapilir.
 */
class PinInterceptor(private val level: Int, private val pinB64: String) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val hs = chain.connection()?.handshake() ?: throw IOException("no handshake")
        val leaf = hs.peerCertificates.first() as X509Certificate
        val spki = leaf.publicKey.encoded
        val ok = if (level >= 3) {
            Native.verifyPin(spki, pinB64)
        } else {
            Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(spki), Base64.NO_WRAP) == pinB64
        }
        if (!ok) throw SSLPeerUnverifiedException("pin mismatch")
        return chain.proceed(chain.request())
    }
}

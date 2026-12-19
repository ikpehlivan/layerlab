package com.ikpehlivan.layerlab.guard

/**
 * L3 native katman (libguard.so). JNI fonksiyonlari ihrac edilmis semboldur.
 * - probe():      native probe maskesi (sadece gosterim icin)
 * - verifyPin():  SPKI sha256 -> base64 -> beklenen pin
 * - attestKey():  native taramayi TEKRAR calistirip anahtar uretir; JNI donus degerini yamamak yetmez
 */
object Native {
    @JvmStatic external fun probe(): Int
    @JvmStatic external fun verifyPin(spki: ByteArray, expectedB64: String): Boolean
    @JvmStatic external fun attestKey(javaMask: Int): ByteArray
}

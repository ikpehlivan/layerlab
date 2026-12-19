// 01_generic_universal.js
// "Internetten bulunan evrensel script" mantigi: SSL + root + emulator maskeleme.
// Beklenti: L1'de calisir, L2'de pin interceptor ve Frida tripwire yuzunden, L3'te native katman yuzunden basarisiz olur.
//
// Calistirma (L1):
//   frida -U -f com.ikpehlivan.layerlab.l1 -l frida/01_generic_universal.js
//
Java.perform(function () {
  const log = (m) => console.log("[generic] " + m);

  // ---------- SSL: Conscrypt TrustManagerImpl
  try {
    const TMI = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TMI.verifyChain.implementation = function (untrusted, anchors, host) {
      log("TrustManagerImpl.verifyChain -> " + host);
      return untrusted;
    };
  } catch (e) { log("TrustManagerImpl yok: " + e); }

  // ---------- SSL: OkHttp3 CertificatePinner (4.x: check, check$okhttp)
  try {
    const CP = Java.use("okhttp3.CertificatePinner");
    CP.check.overload("java.lang.String", "java.util.List").implementation = function (host) {
      log("CertificatePinner.check(List) -> " + host);
    };
    try {
      CP.check.overload("java.lang.String", "[Ljava.security.cert.Certificate;").implementation = function (host) {
        log("CertificatePinner.check(array) -> " + host);
      };
    } catch (_) {}
    try {
      CP["check$okhttp"].implementation = function (host) {
        log("CertificatePinner.check$okhttp -> " + host);
      };
    } catch (_) {}
  } catch (e) { log("CertificatePinner yok: " + e); }

  // ---------- SSL: SSLContext.init -> TrustAll
  try {
    const X509TM = Java.use("javax.net.ssl.X509TrustManager");
    const SSLContext = Java.use("javax.net.ssl.SSLContext");
    const TrustAll = Java.registerClass({
      name: "dev.lab.TrustAll",
      implements: [X509TM],
      methods: {
        checkClientTrusted: function (c, a) {},
        checkServerTrusted: function (c, a) {},
        getAcceptedIssuers: function () { return []; },
      },
    });
    SSLContext.init.overload("[Ljavax.net.ssl.KeyManager;", "[Ljavax.net.ssl.TrustManager;", "java.security.SecureRandom")
      .implementation = function (km, tm, sr) {
        log("SSLContext.init -> TrustAll");
        return this.init(km, [TrustAll.$new()], sr);
      };
  } catch (e) { log("SSLContext hook basarisiz: " + e); }

  // ---------- Root / emulator maskeleme (yuzeysel)
  try {
    const File = Java.use("java.io.File");
    const bad = /(\/su|\/busybox|\/magisk|\/\.magisk|qemu_pipe|goldfish_pipe|qemu_trace|qemud)$/;
    File.exists.implementation = function () {
      const p = this.getAbsolutePath();
      if (bad.test(p)) { log("File.exists maskelendi: " + p); return false; }
      return this.exists();
    };
    const Build = Java.use("android.os.Build");
    Build.TAGS.value = "release-keys";
    Build.FINGERPRINT.value = "google/oriole/oriole:13/TQ3A.230805.001/10316531:user/release-keys";
    Build.MODEL.value = "Pixel 6";
    Build.HARDWARE.value = "oriole";
    Build.MANUFACTURER.value = "Google";
    Build.BRAND.value = "google";
  } catch (e) { log("root/emulator maskeleme basarisiz: " + e); }

  // ---------- Klasik "olmeyi engelle": killProcess / exit no-op
  try {
    const Process = Java.use("android.os.Process");
    Process.killProcess.implementation = function (pid) { log("Process.killProcess engellendi"); };
    const System = Java.use("java.lang.System");
    System.exit.implementation = function (code) { log("System.exit(" + code + ") engellendi"); };
  } catch (e) { log("kill hook basarisiz: " + e); }

  log("hazir");
});

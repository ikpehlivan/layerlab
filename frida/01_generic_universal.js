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

  // ---------- SSL: Network Security Config (android.security.net.config.*)
  // OkHttp'nin zincir temizleyicisi (AndroidCertificateChainCleaner) platform TrustManager'ini (NSC) cagirir;
  // verifyChain bu yolda hic cagrilmaz, o yuzden NSC katmaninda da maskelemek gerekir.
  try {
    const NSTM = Java.use("android.security.net.config.NetworkSecurityTrustManager");
    const Arrays = Java.use("java.util.Arrays");
    NSTM.checkServerTrusted.overloads.forEach(function (o) {
      o.implementation = function () {
        log("NetworkSecurityTrustManager.checkServerTrusted bypass");
        if (o.returnType.className === "java.util.List") return Arrays.asList(arguments[0]);
      };
    });
  } catch (e) { log("NetworkSecurityTrustManager hook yok: " + e); }

  // ---------- Uygulama (OkHttp) sinif hook'lari: GECIKMELI kurulur + deoptimize.
  // Gozlem (Genymotion Android 10 x86, speed-profile derleme): spawn aninda veya sonradan kurulan uygulama/OkHttp hook'lari
  // tetiklenmedi, cunku ART derlenmis/JIT'lenmis kodda hook'lanan metodu atlayabiliyor. Java.deoptimizeEverything() ile
  // kod yorumlayiciya dusurulunce hook'lar tetiklendi. Uygulama sinifi hook'lari bu yuzden uygulama ayaga kalktiktan sonra kurulur.
  function installAppHooks() { Java.perform(function () {
    const app = Java.use("android.app.ActivityThread").currentApplication();
    if (app === null) { setTimeout(installAppHooks, 300); return; }
    try { Java.deoptimizeEverything(); log("deoptimizeEverything ok"); } catch (e) { log("deoptimize basarisiz: " + e); }
  // ---------- SSL: OkHttp3 CertificatePinner (4.x: check, check$okhttp)
  // Her overload ayri try icinde: R8 bazi overload'lari kaldirir/inline eder (ornegin check(String,List)).
  let CP = null;
  try { CP = Java.use("okhttp3.CertificatePinner"); } catch (e) { log("CertificatePinner yok: " + e); }
  if (CP) {
    try {
      CP.check.overload("java.lang.String", "java.util.List").implementation = function (host) {
        log("CertificatePinner.check(List) -> " + host);
      };
    } catch (_) {}
    try {
      CP.check.overload("java.lang.String", "[Ljava.security.cert.Certificate;").implementation = function (host) {
        log("CertificatePinner.check(array) -> " + host);
      };
    } catch (_) {}
    try {
      CP["check$okhttp"].implementation = function (host) {
        log("CertificatePinner.check$okhttp -> " + host);
      };
    } catch (e) { log("check$okhttp hook yok: " + e); }
  }

  // ---------- SSL: OkHttpClient.Builder.certificatePinner -> bos pinner
  // check$okhttp hook'u R8/ART yuzunden bazi build'lerde tetiklenmiyor; pinner'i kurulum aninda bos olanla degistirmek daha saglam.
  try {
    const B = Java.use("okhttp3.OkHttpClient$Builder");
    const CPc = Java.use("okhttp3.CertificatePinner");
    B.certificatePinner.implementation = function (p) {
      log("OkHttpClient.Builder.certificatePinner -> DEFAULT (bos pinner)");
      return this.certificatePinner(CPc.DEFAULT.value);
    };
  } catch (e) { log("Builder.certificatePinner hook yok: " + e); }

    log("uygulama hook'lari kuruldu (gecikmeli)");
  }); }
  setTimeout(installAppHooks, 800);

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

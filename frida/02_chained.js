// 02_chained.js : LayerLab zincirleme bypass (L1, L2, L3)
//
// Sira onemli:
//   0) Frida'yi gizle: frida-server'i 27042 disinda bir portta calistir, SPAWN et (uygulama kodu calismadan once yuklen)
//   1) Application.onCreate'ten ONCE app sinif hook'larini kur (Instrumentation.callApplicationOnCreate)
//   2) Probe seviyesinde mudahale: verdict'i degil, probe maskelerini 0 yap (attestation maskelerden turetilir)
//   3) Pin katmani: TrustManager + CertificatePinner (L1) / PinInterceptor (L2) / native verifyPin (L3)
//   4) L3: native katman raw syscall() ile okur -> libc'deki "syscall" export'unu araya girerek filtrele
//
// Calistirma ornegi (frida-server -l 127.0.0.1:6655, adb forward tcp:6655 tcp:6655):
//   frida -H 127.0.0.1:6655 -f com.ikpehlivan.layerlab.l1 -l frida/02_chained.js
//   python3 tools/resolve.py mapping.txt frida/02_chained.js > /tmp/chained_l2.js   # L2/L3 (R8 isimleri)
//   frida -H 127.0.0.1:6655 -f com.ikpehlivan.layerlab.l2 -l /tmp/chained_l2.js
//
// MODE:
//   "probe"   : probe fonksiyonlarini 0 dondur -> attestation dogru, gercek flag
//   "verdict" : sadece Guards.allow/die yamali -> uygulama acilir ama sunucu DECOY doner (demo icin)
const CFG = { LEVEL: 1, MODE: "probe" };

/*__NAMES__*/
const NAMES = (typeof NAMES_GEN !== "undefined") ? NAMES_GEN : {};

const DEFAULT_CLS = {
  Guards: "com.ikpehlivan.layerlab.guard.Guards",
  RootGuard: "com.ikpehlivan.layerlab.guard.RootGuard",
  EmulatorGuard: "com.ikpehlivan.layerlab.guard.EmulatorGuard",
  FridaGuard: "com.ikpehlivan.layerlab.guard.FridaGuard",
  TamperGuard: "com.ikpehlivan.layerlab.guard.TamperGuard",
  PinInterceptor: "com.ikpehlivan.layerlab.net.PinInterceptor",
};

const log = (m) => console.log("[chain] " + m);

// Sinif + metot adini (varsa R8 mapping'inden) cozer; arg sayisina gore overload secer
function patch(key, method, argc, impl) {
  const n = NAMES[key];
  const clsName = n ? n.cls : DEFAULT_CLS[key];
  const mName = n && n.m && n.m[method] ? n.m[method] : method;
  const C = Java.use(clsName);
  let hit = 0;
  C[mName].overloads.forEach(function (o) {
    if (o.argumentTypes.length === argc) { o.implementation = impl; hit++; }
  });
  log((hit ? "hook " : "BULUNAMADI ") + key + "." + method + "/" + argc + " (" + clsName + "." + mName + ")");
}

// ------------------------------------------------------------------ Java: SSL trust (L1 + L2 + L3 ortak)
function hookSslTrust() {
  try {
    const TMI = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TMI.verifyChain.implementation = function (untrusted) { return untrusted; };
    log("hook TrustManagerImpl.verifyChain");
  } catch (e) { log("TrustManagerImpl: " + e); }

  if (CFG.LEVEL === 1) {
    const CP = Java.use("okhttp3.CertificatePinner");
    CP.check.overload("java.lang.String", "java.util.List").implementation = function () {};
    try { CP["check$okhttp"].implementation = function () {}; } catch (_) {}
    log("hook CertificatePinner (L1 pin)");
  }
}

// ------------------------------------------------------------------ Java: app katmani
function hookApp() {
  if (CFG.MODE === "verdict") {
    // Demo: sadece karari yamala. Uygulama acilir, attestation yine bozuk kalir.
    patch("Guards", "allow", 1, function (r) { return true; });
    patch("Guards", "die", 1, function (s) { log("die(" + s + ") yutuldu"); });
    hookSslTrust();
    if (CFG.LEVEL >= 2) patch("PinInterceptor", "intercept", 1, function (chain) { return chain.proceed(chain.request()); });
    return;
  }

  // probe seviyesinde mudahale (attestation maskelerden turedigi icin dogru anahtar uretilir)
  patch("RootGuard", "probe", 2, function (ctx, level) { return 0; });
  patch("EmulatorGuard", "probe", 1, function (level) { return 0; });
  if (CFG.LEVEL >= 2) {
    patch("FridaGuard", "probe", 0, function () { return 0; });
    patch("TamperGuard", "probe", 1, function (ctx) { return 0; });
    patch("PinInterceptor", "intercept", 1, function (chain) { return chain.proceed(chain.request()); });
  }
  hookSslTrust();

  if (CFG.LEVEL >= 3) {
    // Native pin dogrulamasi: Java'dan gorunen JNI metodunu yamala
    const Native = Java.use("com.ikpehlivan.layerlab.guard.Native");
    Native.verifyPin.implementation = function (spki, exp) { return true; };
    log("hook Native.verifyPin");
    // Native.probe / attestKey: DOKUNMA. attestKey taramayi kendi icinde tekrarlar; asil is syscall filtresinde.
  }
}

// ------------------------------------------------------------------ Native: raw syscall filtresi (L3)
const KEEP = [];
function str(s) { const p = Memory.allocUtf8String(s); KEEP.push(p); return p; }

function hookNative() {
  const NR = Process.arch === "arm64"
    ? { openat: 56, faccessat: 48, faccessat2: 439 }
    : { openat: 257, faccessat: 269, faccessat2: 439 };
  const DEVNULL = str("/dev/null");
  const NOPE = str("/nonexistent/layerlab");
  const BAD_OPEN = [/^\/proc\/self\/maps$/, /^\/proc\/self\/mounts$/, /^\/proc\/\d+\/maps$/, /^\/proc\/self\/task\/\d+\/comm$/];
  const BAD_ACCESS = /(\/su|\/magisk|\/\.magisk|qemu_pipe|goldfish_pipe|qemu_trace|qemud)$/;

  const sys = Module.getExportByName("libc.so", "syscall");
  Interceptor.attach(sys, {
    onEnter(args) {
      const nr = args[0].toInt32();
      if (nr === NR.openat) {
        const p = args[2].readCString();
        if (p && BAD_OPEN.some((r) => r.test(p))) args[2] = DEVNULL;
      } else if (nr === NR.faccessat || nr === NR.faccessat2) {
        const p = args[2].readCString();
        if (p && BAD_ACCESS.test(p)) args[2] = NOPE;
      }
    },
  });
  log("hook libc!syscall (openat/faccessat filtresi)");
}

// ------------------------------------------------------------------ baslangic
if (CFG.LEVEL >= 3) hookNative(); // syscall export'u zaten yuklu: libguard.so beklemeye gerek yok

Java.perform(function () {
  // Application.onCreate'ten once: app classloader hazir, Guards.boot henuz calismadi
  const Instr = Java.use("android.app.Instrumentation");
  Instr.callApplicationOnCreate.implementation = function (app) {
    log("callApplicationOnCreate: hook'lar kuruluyor");
    try { hookApp(); } catch (e) { log("hookApp hata: " + e); }
    return this.callApplicationOnCreate(app);
  };
  log("hazir (LEVEL=" + CFG.LEVEL + ", MODE=" + CFG.MODE + ")");
});

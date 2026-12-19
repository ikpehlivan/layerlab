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


// PinInterceptor.intercept'i "pin kontrolu olmadan proceed" ile degistirir.
// L2/L3'te OkHttp de R8 ile yeniden adlandirildigi icin chain.proceed(...) adi sabit yazilamaz:
// Chain arayuzunu reflection ile bulur (tek parametreli metot = proceed, Request donduren parametresiz metot = request).
function patchIntercept() {
  const n = NAMES.PinInterceptor;
  const clsName = n ? n.cls : DEFAULT_CLS.PinInterceptor;
  const mName = n && n.m && n.m.intercept ? n.m.intercept : "intercept";
  let hit = 0;
  Java.use(clsName)[mName].overloads.forEach(function (o) {
    if (o.argumentTypes.length !== 1) return;
    const chainCls = o.argumentTypes[0].className;
    o.implementation = function (chain) {
      // Not: obfuscated sinifta chain.getClass() dogrudan calismaz; Object'e cast et
      const k = Java.cast(chain, Java.use("java.lang.Object")).getClass();
      const ms = k.getMethods();
      let proceed = null;
      for (let i = 0; i < ms.length; i++) {
        // Object'ten gelenleri ele: tek parametreli ve Response donduren (proceed)
        if (ms[i].getDeclaringClass().getName() !== "java.lang.Object" && ms[i].getParameterTypes().length === 1) proceed = ms[i];
      }
      const reqType = proceed.getParameterTypes()[0];
      // R8 Chain.request() metodunu kaldirabilir: Request nesnesi impl sinifinda bir alandir
      let req = null;
      for (let c = k; c !== null && req === null; c = c.getSuperclass()) {
        const fs = c.getDeclaredFields();
        for (let i = 0; i < fs.length; i++) {
          if (fs[i].getType().equals(reqType)) { fs[i].setAccessible(true); req = fs[i].get(chain); break; }
        }
      }
      return proceed.invoke(chain, Java.array("java.lang.Object", [req]));
    };
    hit++;
  });
  log((hit ? "hook " : "BULUNAMADI ") + "PinInterceptor.intercept (" + clsName + "." + mName + ")");
}

// ------------------------------------------------------------------ Java: SSL trust (L1 + L2 + L3 ortak)
function hookSslTrust() {
  try {
    const TMI = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TMI.verifyChain.implementation = function (untrusted) { return untrusted; };
    log("hook TrustManagerImpl.verifyChain");
  } catch (e) { log("TrustManagerImpl: " + e); }

  // OkHttp zincir temizleyicisi platform TrustManager'ini (Network Security Config) cagirir; verifyChain o yolda cagrilmaz
  try {
    const NSTM = Java.use("android.security.net.config.NetworkSecurityTrustManager");
    const Arrays = Java.use("java.util.Arrays");
    NSTM.checkServerTrusted.overloads.forEach(function (o) {
      o.implementation = function () {
        if (o.returnType.className === "java.util.List") return Arrays.asList(arguments[0]);
      };
    });
    log("hook NetworkSecurityTrustManager.checkServerTrusted");
  } catch (e) { log("NetworkSecurityTrustManager: " + e); }

  if (CFG.LEVEL === 1) {
    const CP = Java.use("okhttp3.CertificatePinner");
    // R8 bazi overload'lari kaldirir (ornegin check(String,List)); her biri ayri denenir
    try { CP.check.overload("java.lang.String", "java.util.List").implementation = function () {}; } catch (_) {}
    try { CP["check$okhttp"].implementation = function () {}; } catch (_) {}
    log("hook CertificatePinner (L1 pin)");
  }
}

// ------------------------------------------------------------------ Java: app katmani
function hookApp() {
  // ART derlenmis/JIT'lenmis kodda hook'lanan metodu atlayabiliyor (bkz. README Troubleshooting); yorumlayiciya dusur
  try { Java.deoptimizeEverything(); log("deoptimizeEverything"); } catch (e) { log("deoptimize basarisiz: " + e); }
  if (CFG.MODE === "verdict") {
    // Demo: sadece karari yamala. Uygulama acilir, attestation yine bozuk kalir.
    patch("Guards", "allow", 1, function (r) { return true; });
    patch("Guards", "die", 1, function (s) { log("die(" + s + ") yutuldu"); });
    hookSslTrust();
    if (CFG.LEVEL >= 2) patchIntercept();
    return;
  }

  // probe seviyesinde mudahale (attestation maskelerden turedigi icin dogru anahtar uretilir)
  patch("RootGuard", "probe", 2, function (ctx, level) { return 0; });
  patch("EmulatorGuard", "probe", 1, function (level) { return 0; });
  if (CFG.LEVEL >= 2) {
    patch("FridaGuard", "probe", 0, function () { return 0; });
    patch("TamperGuard", "probe", 1, function (ctx) { return 0; });
    patchIntercept();
  }
  hookSslTrust();

  if (CFG.LEVEL >= 3) {
    // Native pin dogrulamasi: Java'dan gorunen JNI metodunu yamala
    const Native = Java.use("com.ikpehlivan.layerlab.guard.Native");
    Native.verifyPin.implementation = function (spki, exp) { return true; };
    log("hook Native.verifyPin");
    // Sadece gozlem: native probe maskesini logla (donus degerini DEGISTIRME). Bitler: README "PROBE BITS" tablosu
    const origProbe = Native.probe.overloads[0];
    origProbe.implementation = function () {
      const r = origProbe.call(this);
      log("native probe mask=0x" + (r >>> 0).toString(16));
      return r;
    };
    // Native.probe / attestKey: DOKUNMA. attestKey taramayi kendi icinde tekrarlar; asil is syscall filtresinde.
  }
}

// ------------------------------------------------------------------ Native: raw syscall filtresi (L3)
const KEEP = [];
function str(s) { const p = Memory.allocUtf8String(s); KEEP.push(p); return p; }

function hookNative() {
  // Mimariye gore syscall numaralari: arm64 / x64 / ia32 (32-bit x86, Genymotion x86 imajlari) farkli
  const NRS = {
    arm64: { openat: 56, faccessat: 48, faccessat2: 439 },
    x64: { openat: 257, faccessat: 269, faccessat2: 439 },
    ia32: { openat: 295, faccessat: 307, faccessat2: 439 },
    arm: { openat: 322, faccessat: 334, faccessat2: 439 },
  };
  const NR = NRS[Process.arch];
  if (!NR) { log("bilinmeyen mimari: " + Process.arch); return; }
  const DEVNULL = str("/dev/null");
  const NOPE = str("/nonexistent/layerlab");
  const BAD_OPEN = [/^\/proc\/self\/maps$/, /^\/proc\/self\/mounts$/, /^\/proc\/\d+\/maps$/, /^\/proc\/self\/task\/\d+\/comm$/];
  const BAD_ACCESS = /(\/su|\/magisk|\/\.magisk|qemu_pipe|goldfish_pipe|qemu_trace|qemud)$/;

  // Frida 17'de statik Module.getExportByName kaldirildi; eskisiyle de calissin
  const libc = Process.getModuleByName("libc.so");
  const sys = libc.getExportByName ? libc.getExportByName("syscall") : Module.getExportByName("libc.so", "syscall");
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

  // bit5 (qemu prop) syscall ile degil libc __system_property_get ile okunur -> ayri filtre gerekir
  const getprop = libc.getExportByName ? libc.getExportByName("__system_property_get") : Module.getExportByName("libc.so", "__system_property_get");
  const BAD_PROPS = ["ro.kernel.qemu"];
  Interceptor.attach(getprop, {
    onEnter(args) { this.name = args[0].readCString(); this.val = args[1]; },
    onLeave(ret) {
      if (BAD_PROPS.indexOf(this.name) !== -1 && ret.toInt32() > 0) { this.val.writeU8(0); ret.replace(ptr(0)); }
    },
  });
  log("hook libc!__system_property_get (ro.kernel.qemu filtresi)");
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

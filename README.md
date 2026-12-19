<p align="center">
  <img src="assets/banner.svg" alt="LayerLab: layered defenses, layered bypasses" width="100%">
</p>

<p align="center">
  <img alt="levels" src="https://img.shields.io/badge/LEVELS-L1%20%7C%20L2%20%7C%20L3-E5322D?style=flat-square&labelColor=0A0A0A">
  <img alt="platform" src="https://img.shields.io/badge/PLATFORM-ANDROID-F2F2F2?style=flat-square&labelColor=0A0A0A">
  <img alt="tooling" src="https://img.shields.io/badge/TOOLING-FRIDA-E5322D?style=flat-square&labelColor=0A0A0A">
  <img alt="license" src="https://img.shields.io/badge/LICENSE-MIT-F2F2F2?style=flat-square&labelColor=0A0A0A">
</p>

**LayerLab** is an Android lab app that is **deliberately layered**, not deliberately vulnerable.
It shows why one universal Frida script is not enough, and why a bypass has to be done in the right order and at the probe level, not at the verdict.

> 🟥 **Status (verified 2026-12-19):** built and run end to end on a rooted Genymotion Android 10 **x86 (32-bit)** device with Frida 17.32.1.
> L1/L2/L3 build with AGP 8.5.2 / Gradle 8.7 / NDK 26.1 / CMake 3.22.1 without source changes except the ones listed in [Verified fixes](#-verified-fixes).
> Generic script: works on L1 only. Chained script: real flag on L1, L2 and L3. Verdict-only patch: DECOY flag on L2 and L3.
> Tested against the real lab server and against a second server with a different CA and pin (a stand-in for an intercepting proxy). Not tested on a physical ARM device or with a real Burp instance.

> ⬛ **Scope:** a lab for your own device and your own server. Do not point these techniques at apps or services you do not have permission to test.

---

## 🟥 LEVELS

| Level | Pinning | Detection | Hardening |
|---|---|---|---|
| **L1** | OkHttp `CertificatePinner` | root, emulator | no obfuscation, generic scripts work |
| **L2** | custom `PinInterceptor` (post-handshake SPKI check) | + Frida (port, maps, threads, fds), tamper | R8 obfuscation, early kill in `Application.onCreate` |
| **L3** | native pin check (JNI) | + native root, emulator and Frida scan | raw `syscall()`, watchdog thread, native attestation key |

## ⬛ PROBE BITS

| Guard | 1 | 2 | 4 | 8 | 16 | 32 |
|---|---|---|---|---|---|---|
| root | su file | test-keys | root app | props | su exec | rw /system |
| emulator | fingerprint | hardware | model | vendor | qemu files | qemu prop |
| frida | port | maps | threads | fds | | |
| tamper | debuggable | debugger | signature | | | |
| native (L3) | su file | magisk mount | frida maps | frida thread | qemu dev | qemu prop |

## ⬜ CORE IDEA: VERDICT VS PROBE

Every guard returns a **bitmask** (0 means clean). `Guards.allow()` only looks at the masks and decides.
The `X-Attest` header sent to the server is an HMAC whose key is **derived from the masks**.

```diff
- patch Guards.allow()   ->  UI opens, server returns a DECOY flag
+ zero the probes        ->  key is correct, server returns the REAL flag
```

On L3 the key is built in native code, which rescans at the moment of use. Patching the JNI return value is not enough, the syscall level has to be filtered.

---

## 🟥 SETUP

Requirements: Android Studio (with NDK and CMake 3.22.1), Python 3, OpenSSL, `adb`, `frida-tools`, Burp Suite (optional).

```bash
# 1) Generate the lab CA, the layerlab.local certificate and the SPKI pin
#    (writes server/certs/, app/src/main/res/raw/lab_ca.pem, app/src/main/assets/pin.txt)
./server/gen_cert.sh

# 2) Start the lab server (https://layerlab.local:8443)
python3 server/server.py

# 3) Build: open the project in Android Studio, or generate a wrapper first
gradle wrapper
./gradlew assembleL1Release assembleL2Release assembleL3Release
```

The generated keys and certificates are intentionally **not** committed. Everyone generates their own.

On an emulator the default server IP in the app (`10.0.2.2`) works. On a real device, type your computer's IP in the app.

**Burp:** the app uses the host name `layerlab.local`. Add a hostname resolution override for it pointing to `127.0.0.1`, listen on 8443, and install Burp's CA on the device.

**Frida on a custom port** (the default 27042 is probed by L2 and L3):

```bash
adb push frida-server /data/local/tmp/ && adb shell chmod +x /data/local/tmp/frida-server
adb shell "su -c '/data/local/tmp/frida-server -l 127.0.0.1:6655 &'"
adb forward tcp:6655 tcp:6655
```

## ⬛ DEMOS

**Demo 1: the generic script works on L1 only**

```bash
frida -H 127.0.0.1:6655 -f com.ikpehlivan.layerlab.l1 -l frida/01_generic_universal.js
```

**Demo 2: the chained bypass**

```bash
# L1 has no obfuscation, no mapping needed
python3 tools/resolve.py - frida/02_chained.js 1 probe > /tmp/c1.js

# L2 and L3: resolve R8 names from the build's mapping.txt
python3 tools/resolve.py app/build/outputs/mapping/l2Release/mapping.txt frida/02_chained.js 2 probe > /tmp/c2.js
python3 tools/resolve.py app/build/outputs/mapping/l3Release/mapping.txt frida/02_chained.js 3 probe > /tmp/c3.js

frida -H 127.0.0.1:6655 -f com.ikpehlivan.layerlab.l3 -l /tmp/c3.js
```

**Demo 3: patching only the verdict gives the decoy flag**

```bash
python3 tools/resolve.py app/build/outputs/mapping/l2Release/mapping.txt frida/02_chained.js 2 verdict > /tmp/c2v.js
```

**Tamper demo:** set `expectedSig=<signing cert sha256>` in `gradle.properties`, rebuild, re-sign the APK with another key. Tamper bit 4 lights up.

## ⬜ THE CHAIN, IN ORDER

| Step | Move | Why |
|---|---|---|
| 1 | Hide Frida: custom port, spawn mode | the tripwire fires first otherwise |
| 2 | Hook early: `Instrumentation.callApplicationOnCreate` | `onCreate` kills the process before late hooks exist |
| 3 | Zero the probes, not the verdict | the attestation key comes from the masks |
| 4 | Trust chain: pin layers and the proxy CA | traffic has to reach the proxy |
| 5 | L3 only: filter the raw `syscall()` | maps, mounts, thread names, su and qemu paths |

---

## 🟥 VERIFIED FIXES

Found by running everything on a device (they were not visible from reading the code):

| # | Problem | Fix |
|---|---|---|
| 1 | `INSTALL_FAILED_NO_MATCHING_ABIS` on Genymotion x86 images (32-bit x86) | `x86` added to `abiFilters` |
| 2 | `server/gen_cert.sh` not executable after the GitHub upload; no `.gitignore` although the README says keys are ignored | `chmod +x`, `.gitignore` added |
| 3 | Generic script: `CertificatePinner.check(String, List)` is removed by R8, the whole `try` block died with `TypeError` | every overload hooked in its own `try` |
| 4 | Hooks on app and OkHttp classes never fired (ART runs compiled code that skips the hook) | `Java.deoptimizeEverything()` before installing app-class hooks |
| 5 | Generic script bypassed `verifyChain` only; OkHttp's chain cleaner goes through `NetworkSecurityTrustManager` (the config trusts only the lab CA) | hook `NetworkSecurityTrustManager.checkServerTrusted` |
| 6 | Chained script: `chain.proceed(...)` does not exist on L2/L3 (OkHttp is renamed too) and R8 removed `Chain.request()` | `patchIntercept()` finds `proceed` and the `Request` field with reflection |
| 7 | Chained script: native probe stayed `0x20` on L3 (qemu prop is read with `__system_property_get`, not `syscall()`) | hook `__system_property_get` for `ro.kernel.qemu` |
| 8 | Chained script: syscall numbers were x86_64 numbers on a 32-bit x86 device | numbers per `Process.arch` (arm64, x64, ia32, arm) |
| 9 | Frida 17 removed the static `Module.getExportByName` | `Process.getModuleByName(...).getExportByName(...)` with fallback |

Known leftover: Frida prints `TypeError: cannot read property 'address' of undefined` once during `deoptimizeEverything()` on this device. Hooks work afterwards, cause not investigated.

## 🟥 TROUBLESHOOTING

| Symptom | Likely cause | Fix |
|---|---|---|
| App closes at launch | Frida port or thread tripwire | custom port, spawn mode |
| UI opens, DECOY flag | verdict patched, probes not | zero the probes |
| Hook not found | R8 renamed the method | `resolve.py` with the matching `mapping.txt` |
| L3 closes at once | native probe mask is not 0 (for example `0x20`, qemu prop, read with `__system_property_get`) | syscall filter plus a `__system_property_get` filter; log `Native.probe` to see the mask |
| L3 dies after a moment | the watchdog rescans maps and thread names every 1.5 s (not measured on a device) | syscall filter, check syscall numbers for the CPU architecture |
| Nothing in Burp | hostname override or CA | `layerlab.local` to `127.0.0.1`, CA on the device |
| Hook installed but never fires | ART compiled code skips the hook | `Java.deoptimizeEverything()` (already in both scripts) |
| `INSTALL_FAILED_NO_MATCHING_ABIS` | device ABI not in `abiFilters` | check `getprop ro.product.cpu.abi`; x86, x86_64 and arm64-v8a are built |
| On a remote device `10.0.2.2` is unreachable | server runs on another host | `adb reverse tcp:8443 tcp:8443` and type `127.0.0.1` in the app |

## ⬛ REPOSITORY LAYOUT

```
app/       Android app (Kotlin + C++/JNI), three flavors: l1, l2, l3
server/    lab HTTPS server and certificate generator
frida/     01 generic script, 02 chained script
tools/     resolve.py (R8 mapping to Frida names)
assets/    README banner
```

## ⬜ KNOWN LIMITS

- The Frida scripts were not run against a real device while writing this repo. Verify hook points on your device.
- `faccessat2` handling and R8 name resolution can differ between AGP versions.
- The lab derives its attestation key on the client. Real products that verify attestation on the server are a different problem.

---

## LICENSE

MIT, see [LICENSE](LICENSE).

## AUTHOR

Ilteris Kaan Pehlivan: [Medium @ikpehlivan](https://medium.com/@ikpehlivan), HackerOne `ilterispehlivan`.

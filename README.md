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

> 🟥 **Status:** the server, the Frida scripts, the mapping resolver and the native crypto and key logic were tested on a host machine.
> The Kotlin, Gradle and NDK build was written without an Android SDK at hand and may need small fixes on the first build. Issues and PRs are welcome.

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
frida -U -f com.ikpehlivan.layerlab.l1 -l frida/01_generic_universal.js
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

## 🟥 TROUBLESHOOTING

| Symptom | Likely cause | Fix |
|---|---|---|
| App closes at launch | Frida port or thread tripwire | custom port, spawn mode |
| UI opens, DECOY flag | verdict patched, probes not | zero the probes |
| Hook not found | R8 renamed the method | `resolve.py` with the matching `mapping.txt` |
| Dies after about 1.5 s on L3 | watchdog saw maps or threads | syscall filter, check syscall numbers for the CPU architecture |
| Nothing in Burp | hostname override or CA | `layerlab.local` to `127.0.0.1`, CA on the device |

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

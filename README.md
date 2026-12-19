# LayerLab

**Layered Defenses, Layered Bypasses: chaining Frida against Android SSL pinning, root and emulator detection.**

LayerLab is an Android lab app that is **deliberately layered**, not deliberately vulnerable.
It shows why one universal Frida script is not enough, and why a bypass has to be done in the right order and at the probe level, not at the verdict.

> **Status:** the server, the Frida scripts, the mapping resolver and the native crypto/key logic were tested on a host machine.
> The Kotlin, Gradle and NDK build was written without an Android SDK at hand and may need small fixes on the first build. Issues and PRs are welcome.

> **Scope:** a lab for your own device and your own server. Do not point these techniques at apps or services you do not have permission to test.

## Levels

| Level | Pinning | Detection | Hardening |
|---|---|---|---|
| **L1** | OkHttp `CertificatePinner` | root, emulator | no obfuscation, generic scripts work |
| **L2** | custom `PinInterceptor` (post-handshake SPKI check) | + Frida (port, maps, threads, fds), tamper | R8 obfuscation, early kill in `Application.onCreate` |
| **L3** | native pin check (JNI) | + native root, emulator and Frida scan | raw `syscall()`, watchdog thread, native attestation key |

## Probe bits

| Guard | 1 | 2 | 4 | 8 | 16 | 32 |
|---|---|---|---|---|---|---|
| root | su file | test-keys | root app | props | su exec | rw /system |
| emulator | fingerprint | hardware | model | vendor | qemu files | qemu prop |
| frida | port | maps | threads | fds | | |
| tamper | debuggable | debugger | signature | | | |
| native (L3) | su file | magisk mount | frida maps | frida thread | qemu dev | qemu prop |

## Core idea: verdict vs probe

Every guard returns a **bitmask** (0 means clean). `Guards.allow()` only looks at the masks and decides.
The `X-Attest` header sent to the server is an HMAC whose key is **derived from the masks**.

- Patch `Guards.allow`: the UI opens, the server returns a **DECOY** flag.
- Zero the probes: the key is correct, the server returns the **real flag**.
- On L3 the key is built in native code, which rescans at the moment of use. Patching the JNI return value is not enough, the syscall level has to be filtered.

## Setup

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

### Burp

The app uses the host name `layerlab.local`. In Burp, add a hostname resolution override for `layerlab.local` pointing to `127.0.0.1`, listen on 8443, and install Burp's CA on the device.

### Frida (custom port)

```bash
adb push frida-server /data/local/tmp/ && adb shell chmod +x /data/local/tmp/frida-server
adb shell "su -c '/data/local/tmp/frida-server -l 127.0.0.1:6655 &'"
adb forward tcp:6655 tcp:6655
```

The default port 27042 is not used, because L2 and L3 probe it.

## Demos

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

## The chain, in order

1. Hide Frida: custom port, spawn mode.
2. Hook early: `Instrumentation.callApplicationOnCreate`, before the app's own checks.
3. Zero the probes, not the verdict.
4. Trust chain: pin layers and the proxy CA.
5. L3 only: filter the raw `syscall()` for maps, mounts, thread names and su/qemu paths.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| App closes at launch | Frida port or thread tripwire | custom port, spawn mode |
| UI opens, DECOY flag | verdict patched, probes not | zero the probes |
| Hook not found | R8 renamed the method | `resolve.py` with the matching `mapping.txt` |
| Dies after ~1.5 s on L3 | watchdog saw maps or threads | syscall filter, check syscall numbers for the CPU architecture |
| Nothing in Burp | hostname override or CA | `layerlab.local` to `127.0.0.1`, CA on the device |

## Repository layout

```
app/       Android app (Kotlin + C++/JNI), three flavors: l1, l2, l3
server/    lab HTTPS server and certificate generator
frida/     01 generic script, 02 chained script
tools/     resolve.py (R8 mapping to Frida names)
```

## Known limits

- The Frida scripts were not run against a real device while writing this repo. Verify hook points on your device.
- `faccessat2` handling and R8 name resolution can differ between AGP versions.
- The lab derives its attestation key on the client. Real products that verify attestation on the server are a different problem.

## License

MIT, see [LICENSE](LICENSE).

## Author

Ilteris Kaan Pehlivan, [@ikpehlivan](https://medium.com/@ikpehlivan) on Medium, `ilterispehlivan` on HackerOne.

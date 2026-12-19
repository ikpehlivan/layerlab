// LayerLab L3 native katmani.
// Tasarim ilkeleri:
//  - Dosya/syscall erisimleri libc open()/access() yerine syscall() ile yapilir (basit libc hook'larini atlatir)
//  - Ic fonksiyonlar static + -fvisibility=hidden: release build'de sembol yok, hook icin offset gerekir
//  - Sadece JNI export'lari gorunur: probe, verifyPin, attestKey
//  - attestKey taramayi TEKRAR calistirir: JNI donus degerini yamamak attestation'i duzeltmez
#include <jni.h>

#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

// ---------------------------------------------------------------- SHA-256
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::string msg(reinterpret_cast<const char*>(data), len);
    msg.push_back(static_cast<char>(0x80));
    while (msg.size() % 64 != 56) msg.push_back(0);
    uint64_t bits = static_cast<uint64_t>(len) * 8;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<char>((bits >> (i * 8)) & 0xff));

    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            const uint8_t* p = reinterpret_cast<const uint8_t*>(msg.data()) + off + i * 4;
            w[i] = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = uint8_t(h[i] >> 24);
        out[i * 4 + 1] = uint8_t(h[i] >> 16);
        out[i * 4 + 2] = uint8_t(h[i] >> 8);
        out[i * 4 + 3] = uint8_t(h[i]);
    }
}

static std::string b64(const uint8_t* d, size_t n) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string o;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = uint32_t(d[i]) << 16;
        if (i + 1 < n) v |= uint32_t(d[i + 1]) << 8;
        if (i + 2 < n) v |= uint32_t(d[i + 2]);
        o.push_back(T[(v >> 18) & 63]);
        o.push_back(T[(v >> 12) & 63]);
        o.push_back(i + 1 < n ? T[(v >> 6) & 63] : '=');
        o.push_back(i + 2 < n ? T[v & 63] : '=');
    }
    return o;
}

// ---------------------------------------------------------------- tuz (strings ile gorunmesin diye XOR 0x5A)
static std::string salt() {
    static const uint8_t S[] = {0x36, 0x3b, 0x38, 0x77, 0x29, 0x3b, 0x36, 0x2e, 0x77,
                                0x6d, 0x3c, 0x69, 0x3b, 0x63, 0x6b, 0x39, 0x68};
    std::string s;
    for (uint8_t c : S) s.push_back(static_cast<char>(c ^ 0x5A));
    return s;
}

// ---------------------------------------------------------------- raw syscall yardimcilari
static long sc_open(const char* p) { return syscall(__NR_openat, AT_FDCWD, p, O_RDONLY | O_CLOEXEC, 0); }
static bool sc_exists(const char* p) { return syscall(__NR_faccessat, AT_FDCWD, p, F_OK) == 0; }

static std::string slurp(const char* path, size_t cap = 4u << 20) {
    long fd = sc_open(path);
    if (fd < 0) return std::string();
    std::string s;
    char buf[4096];
    for (;;) {
        long n = syscall(__NR_read, static_cast<int>(fd), buf, sizeof(buf));
        if (n <= 0) break;
        s.append(buf, static_cast<size_t>(n));
        if (s.size() > cap) break;
    }
    syscall(__NR_close, static_cast<int>(fd));
    return s;
}

static std::string lower(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}

static bool contains_any(const std::string& hay, const char* const* needles) {
    for (const char* const* n = needles; *n; ++n)
        if (hay.find(*n) != std::string::npos) return true;
    return false;
}

// ---------------------------------------------------------------- probe'lar
// bit0 su dosyasi | bit1 magisk mount | bit2 frida maps | bit3 frida thread | bit4 qemu dev | bit5 qemu prop
static bool threads_hit() {
    static const char* const needles[] = {"gum-js-loop", "gmain", "gdbus", "pool-frida", nullptr};
    DIR* d = opendir("/proc/self/task");
    if (!d) return false;
    bool hit = false;
    while (dirent* e = readdir(d)) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        std::string p = std::string("/proc/self/task/") + e->d_name + "/comm";
        if (contains_any(slurp(p.c_str(), 256), needles)) { hit = true; break; }
    }
    closedir(d);
    return hit;
}

static uint32_t scan_native() {
    static const char* const su[] = {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su",
                                     "/vendor/bin/su", "/data/local/xbin/su", "/data/local/bin/su",
                                     "/data/local/su", nullptr};
    static const char* const mount_needles[] = {"magisk", "/sbin/.magisk", "ksu", nullptr};
    static const char* const map_needles[] = {"frida", "gum-js", "linjector", "gadget", nullptr};

    uint32_t m = 0;
    for (const char* const* p = su; *p; ++p)
        if (sc_exists(*p)) { m |= 1; break; }
    if (contains_any(lower(slurp("/proc/self/mounts")), mount_needles)) m |= 2;
    if (contains_any(lower(slurp("/proc/self/maps")), map_needles)) m |= 4;
    if (threads_hit()) m |= 8;
    if (sc_exists("/dev/qemu_pipe") || sc_exists("/dev/goldfish_pipe")) m |= 16;
#ifdef __ANDROID__
    char v[PROP_VALUE_MAX] = {0};
    if (__system_property_get("ro.kernel.qemu", v) > 0 && v[0] == '1') m |= 32;
#endif
    return m;
}

// ---------------------------------------------------------------- anahtar turetme (sunucu ile ayni formul)
static void l3_key(uint32_t java_mask, uint32_t native_mask, uint8_t out[32]) {
    std::string s = "layerlab|L3|" + std::to_string(java_mask) + "|" + std::to_string(native_mask) + "|" + salt();
    sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size(), out);
}

#ifndef LAB_TEST
// ---------------------------------------------------------------- watchdog
static void* watchdog(void*) {
    for (;;) {
        uint32_t m = scan_native();
        if (m & (4 | 8)) syscall(__NR_exit_group, 10);  // frida: sert cikis
        usleep(1500 * 1000);
    }
    return nullptr;
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    if (scan_native() & (4 | 8)) syscall(__NR_exit_group, 10);
    pthread_t t;
    if (pthread_create(&t, nullptr, watchdog, nullptr) == 0) pthread_detach(t);
    return JNI_VERSION_1_6;
}

// ---------------------------------------------------------------- JNI
extern "C" JNIEXPORT jint JNICALL Java_com_ikpehlivan_layerlab_guard_Native_probe(JNIEnv*, jclass) {
    return static_cast<jint>(scan_native());
}

extern "C" JNIEXPORT jboolean JNICALL Java_com_ikpehlivan_layerlab_guard_Native_verifyPin(
    JNIEnv* env, jclass, jbyteArray spki, jstring expected) {
    jsize n = env->GetArrayLength(spki);
    std::string buf(static_cast<size_t>(n), '\0');
    env->GetByteArrayRegion(spki, 0, n, reinterpret_cast<jbyte*>(&buf[0]));
    uint8_t h[32];
    sha256(reinterpret_cast<const uint8_t*>(buf.data()), buf.size(), h);
    std::string got = b64(h, 32);
    const char* exp = env->GetStringUTFChars(expected, nullptr);
    bool ok = exp != nullptr && got == exp;
    if (exp) env->ReleaseStringUTFChars(expected, exp);
    return ok ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jbyteArray JNICALL Java_com_ikpehlivan_layerlab_guard_Native_attestKey(
    JNIEnv* env, jclass, jint java_mask) {
    uint8_t key[32];
    l3_key(static_cast<uint32_t>(java_mask), scan_native(), key);  // tarama burada tekrar kosar
    jbyteArray out = env->NewByteArray(32);
    env->SetByteArrayRegion(out, 0, 32, reinterpret_cast<jbyte*>(key));
    return out;
}
#endif

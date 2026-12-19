#!/usr/bin/env python3
"""LayerLab lab sunucusu: HTTPS + attestation dogrulama.

Istemci her istekte X-Attest = HMAC-SHA256(key, nonce) gonderir.
key, probe maskelerinin hepsi 0 (temiz cihaz) iken turetilen anahtardir.
Dogru ise gercek flag, degilse decoy doner. Terminalde sonucu gosterir.
"""
import hashlib
import hmac
import http.server
import json
import os
import ssl
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SALT = b"lab-salt-7f3a91c2"
FLAGS = {
    1: "LAYERLAB{l1_java_pin_and_basic_checks_down}",
    2: "LAYERLAB{l2_custom_pin_and_frida_tripwire_down}",
    3: "LAYERLAB{l3_native_syscalls_and_attestation_down}",
}
RED, WHITE, DIM, RST = "\033[91m", "\033[97m", "\033[90m", "\033[0m"


def expected_key(level: int) -> bytes:
    if level >= 3:
        return hashlib.sha256(b"layerlab|L3|0|0|" + SALT).digest()
    return hashlib.sha256(b"layerlab|0|0|0|0|0").digest()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        parts = [p for p in u.path.split("/") if p]
        if parts == ["health"]:
            return self._send(200, {"ok": True})
        if len(parts) == 2 and parts[0] in ("l1", "l2", "l3") and parts[1] == "flag":
            level = int(parts[0][1])
            nonce = (q.get("nonce") or [""])[0]
            got = self.headers.get("X-Attest", "")
            want = hmac.new(expected_key(level), nonce.encode(), hashlib.sha256).hexdigest()
            ok = bool(nonce) and hmac.compare_digest(got, want)
            tag = f"{RED}ATTEST OK  {RST}" if ok else f"{DIM}ATTEST FAIL{RST}"
            print(f"{WHITE}[L{level}]{RST} {tag} {DIM}{self.client_address[0]} nonce={nonce[:8]}{RST}", flush=True)
            if ok:
                return self._send(200, {"flag": FLAGS[level], "attested": True})
            return self._send(200, {"flag": "DECOY{nice_try_the_checks_still_see_you}", "attested": False})
        self._send(404, {"error": "not found"})


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8443
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(HERE, "certs", "server.crt"), os.path.join(HERE, "certs", "server.key"))
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"{RED}LAYERLAB server{RST} {WHITE}https://layerlab.local:{port}{RST}  (Ctrl+C ile cik)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

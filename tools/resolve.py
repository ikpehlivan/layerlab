#!/usr/bin/env python3
"""R8 mapping.txt -> Frida sablonuna isimleri ve seviye/mod ayarini isler.

Kullanim:
  python3 tools/resolve.py <mapping.txt|-> <sablon.js> [LEVEL] [MODE]  > cikti.js

Ornekler:
  python3 tools/resolve.py app/build/outputs/mapping/l2Release/mapping.txt frida/02_chained.js 2 probe > /tmp/chained_l2.js
  python3 tools/resolve.py app/build/outputs/mapping/l3Release/mapping.txt frida/02_chained.js 3 probe > /tmp/chained_l3.js
  python3 tools/resolve.py - frida/02_chained.js 1 verdict > /tmp/chained_l1_verdict.js   # L1: obfuscation yok, mapping gerekmez
"""
import json
import re
import sys

ORIGINAL = {
    "Guards": "com.ikpehlivan.layerlab.guard.Guards",
    "RootGuard": "com.ikpehlivan.layerlab.guard.RootGuard",
    "EmulatorGuard": "com.ikpehlivan.layerlab.guard.EmulatorGuard",
    "FridaGuard": "com.ikpehlivan.layerlab.guard.FridaGuard",
    "TamperGuard": "com.ikpehlivan.layerlab.guard.TamperGuard",
    "PinInterceptor": "com.ikpehlivan.layerlab.net.PinInterceptor",
}
WANT = {
    "Guards": ["allow", "die"],
    "RootGuard": ["probe"],
    "EmulatorGuard": ["probe"],
    "FridaGuard": ["probe"],
    "TamperGuard": ["probe"],
    "PinInterceptor": ["intercept"],
}

CLS_RE = re.compile(r"^(\S+) -> (\S+):$")
MEM_RE = re.compile(r"^\s+(?:\d+:\d+:)?\S+ (\w+)\(([^)]*)\)(?::\d+(?::\d+)?)? -> (\w+)$")
CFG_RE = re.compile(r'const CFG = \{ LEVEL: \d+, MODE: "\w+" \};')


def parse(path):
    by_orig = {}
    cur = None
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#") or not line.strip():
                continue
            m = CLS_RE.match(line)
            if m:
                cur = by_orig.setdefault(m.group(1), {"cls": m.group(2), "m": {}})
                continue
            m = MEM_RE.match(line)
            if m and cur is not None:
                cur["m"].setdefault(m.group(1), m.group(3))
    return by_orig


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    mapping_path, template = sys.argv[1], sys.argv[2]
    level = sys.argv[3] if len(sys.argv) > 3 else None
    mode = sys.argv[4] if len(sys.argv) > 4 else None

    names = {}
    if mapping_path != "-":
        mapping = parse(mapping_path)
        for key, orig in ORIGINAL.items():
            e = mapping.get(orig)
            if not e:
                sys.stderr.write(f"[!] {orig} mapping'de yok\n")
                continue
            names[key] = {"cls": e["cls"], "m": {mn: e["m"].get(mn, mn) for mn in WANT[key]}}

    with open(template, encoding="utf-8") as f:
        src = f.read()
    if level or mode:
        cur = CFG_RE.search(src)
        if not cur:
            sys.exit("[!] sablonda CFG satiri bulunamadi")
        lv = level or re.search(r"LEVEL: (\d+)", cur.group(0)).group(1)
        md = mode or re.search(r'MODE: "(\w+)"', cur.group(0)).group(1)
        src = src.replace(cur.group(0), f'const CFG = {{ LEVEL: {lv}, MODE: "{md}" }};')
    block = "const NAMES_GEN = " + json.dumps(names, indent=2) + ";" if names else ""
    sys.stdout.write(src.replace("/*__NAMES__*/", block))


if __name__ == "__main__":
    main()

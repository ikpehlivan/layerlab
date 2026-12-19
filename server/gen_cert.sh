#!/usr/bin/env bash
# LayerLab lab sertifikalari: lab CA + layerlab.local sunucu sertifikasi.
# Cikti: server/certs/*, app/src/main/res/raw/lab_ca.pem, app/src/main/assets/pin.txt
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
mkdir -p certs && cd certs

if [ ! -f ca.key ]; then
  openssl genrsa -out ca.key 2048 2>/dev/null
  openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
    -subj "/CN=LayerLab Lab CA" -out ca.crt
fi

if [ ! -f server.key ]; then
  openssl genrsa -out server.key 2048 2>/dev/null
  openssl req -new -key server.key -subj "/CN=layerlab.local" -out server.csr
  printf "subjectAltName=DNS:layerlab.local\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" > ext.cnf
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 825 -sha256 -extfile ext.cnf 2>/dev/null
fi

# SPKI sha256 pin (OkHttp "sha256/<base64>" formati ile ayni)
PIN=$(openssl x509 -in server.crt -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl enc -base64)

mkdir -p "$ROOT/app/src/main/res/raw" "$ROOT/app/src/main/assets"
cp ca.crt "$ROOT/app/src/main/res/raw/lab_ca.pem"
printf "%s" "$PIN" > "$ROOT/app/src/main/assets/pin.txt"

echo "[+] CA   -> app/src/main/res/raw/lab_ca.pem"
echo "[+] pin  -> sha256/$PIN"

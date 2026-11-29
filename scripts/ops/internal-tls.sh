#!/bin/sh
# Internal CA and certificates for proxy-to-node TLS (docs/00 D34, docs/04 3):
#   node.crt/node.key  every web/api copy (server authentication, DNS name blueid-node; Caddy sends that name as SNI)
#   caddy.crt/caddy.key the front proxy (client authentication)
#   ca.crt              trusted by both sides; ca.key stays offline (only needed to issue again)
# Usage: sh scripts/ops/internal-tls.sh <out-dir> [days, default 825]
# Rotation: issue new node/proxy certificates with the same CA and restart the copies one at a time (docs/03).
set -eu
out="${1:?usage: internal-tls.sh <out-dir> [days]}"
days="${2:-825}"
mkdir -p "$out"
cd "$out"
umask 077

if [ ! -f ca.key ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  MSYS_NO_PATHCONV=1 openssl req -new -x509 -key ca.key -sha256 -days 3650 -subj "/CN=BlueID internal CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
fi

issue() { # name subject extendedKeyUsage [subjectAltName]
  openssl ecparam -name prime256v1 -genkey -noout -out "$1.ec"
  openssl pkcs8 -topk8 -nocrypt -in "$1.ec" -out "$1.key"
  rm -f "$1.ec"
  MSYS_NO_PATHCONV=1 openssl req -new -key "$1.key" -subj "$2" -out "$1.csr"
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=$3"
    if [ -n "${4:-}" ]; then echo "subjectAltName=$4"; fi
  } > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days "$days" -extfile "$1.ext" -out "$1.crt"
  rm -f "$1.csr" "$1.ext"
}

issue node "/CN=blueid-node" serverAuth "DNS:blueid-node"
issue caddy "/CN=blueid-proxy" clientAuth
rm -f ca.srl
# Certificates are public; node.key is read by the blueid user of the image (group 10001), caddy.key by Caddy (root).
chmod 644 ca.crt node.crt caddy.crt
chmod 600 ca.key caddy.key
chmod 640 node.key
if [ "$(id -u)" = 0 ]; then chgrp 10001 node.key; else echo "as root: chgrp 10001 $out/node.key (the image's blueid group)"; fi
echo "written to $out: ca.crt node.crt node.key caddy.crt caddy.key (keep ca.key offline)"

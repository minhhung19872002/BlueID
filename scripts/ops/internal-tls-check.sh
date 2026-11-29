#!/bin/sh
# Real check of proxy-to-node TLS (docs/00 D34) on a running compose project started with deploy/docker-compose.internal-tls.yml.
# From a container on the project's network, for each web/api copy:
#   plain HTTP on 8080           -> connection refused (HTTP listens on 127.0.0.1 inside the copy only)
#   HTTPS 8443, no client cert   -> TLS handshake refused
#   HTTPS 8443, other CA's cert  -> TLS handshake refused (same CA name, other key)
#   HTTPS 8443, proxy cert       -> /health 200, node certificate checked against the internal CA and the name blueid-node
# Usage: sh scripts/ops/internal-tls-check.sh <compose-project> <tls-dir>
set -u
project="${1:?usage: internal-tls-check.sh <compose-project> <tls-dir>}"
dir="${2:?tls dir}"
network="${project}_default"
image=curlimages/curl:8.17.0
fail=0
docker pull -q "$image" >/dev/null

# The other CA lives next to the TLS files: Docker must be able to mount it.
other="$dir/.other-ca"
rm -rf "$other"
mkdir -p "$other"
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=BlueID internal CA" \
  -days 2 -keyout "$other/ca.key" -out "$other/ca.crt" 2>/dev/null
MSYS_NO_PATHCONV=1 openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=blueid-proxy" \
  -keyout "$other/c.key" -out "$other/c.csr" 2>/dev/null
printf 'extendedKeyUsage=clientAuth\n' > "$other/c.ext"
openssl x509 -req -in "$other/c.csr" -CA "$other/ca.crt" -CAkey "$other/ca.key" -CAcreateserial -days 2 -extfile "$other/c.ext" \
  -out "$other/c.crt" 2>/dev/null
rm -f "$other/ca.key" "$other/c.csr" "$other/c.ext" "$other/ca.srl"
chmod 644 "$other"/* "$dir/caddy.key" 2>/dev/null

# Prints "<http status> <curl exit code>".
run() {
  MSYS_NO_PATHCONV=1 docker run --rm --network "$network" -v "$dir:/tls:ro" "$image" -s -o /dev/null -w '%{http_code}' \
    --max-time 5 "$@"
  echo " $?"
}

# check <label> <accepted curl exit codes> <result of run>: 0 = answered 200, 7 = connection refused, 35/56 = handshake refused.
check() {
  status=${3%% *}
  code=${3##* }
  case " $2 " in
    *" $code "*)
      if [ "$code" != 0 ] || [ "$status" = 200 ]; then echo "PASS $1 (curl $code, http $status)"; return; fi ;;
  esac
  echo "FAIL $1 (curl $code, http $status; expected curl $2)"
  fail=1
}

for node in web-a web-b api-a api-b; do
  ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$network\").IPAddress}}" "${project}-${node}-1")
  pin="--resolve blueid-node:8443:$ip"
  check "$node plain http 8080" "7" "$(run "http://$ip:8080/health")"
  check "$node https without client certificate" "35 56" "$(run $pin --cacert /tls/ca.crt https://blueid-node:8443/health)"
  check "$node https with another CA's certificate" "35 56" \
    "$(run $pin --cacert /tls/ca.crt --cert /tls/.other-ca/c.crt --key /tls/.other-ca/c.key https://blueid-node:8443/health)"
  check "$node https with the proxy certificate" "0" \
    "$(run $pin --cacert /tls/ca.crt --cert /tls/caddy.crt --key /tls/caddy.key https://blueid-node:8443/health)"
done
chmod 600 "$dir/caddy.key" 2>/dev/null
rm -rf "$other"
exit $fail

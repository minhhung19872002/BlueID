#!/bin/sh
# OpenID conformance suite in CI (PROMPT 7 and 10: Basic OP, Config OP, Form Post OP, RP-Initiated Logout, Back-Channel Logout).
# Linux runner with Docker, .NET SDK and Python 3. Starts only what the suite needs from the dev compose (PostgreSQL, Valkey, Caddy,
# the suite and its MongoDB), runs BlueID.Web on the host, then scripts/conformance/run.sh; fails when any plan fails.
# Hosts file must map id.blue.test and localhost.emobix.co.uk to 127.0.0.1 (the workflow does it).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
out="$root/tests/interop/out"
mkdir -p "$out"

docker compose -p blueid-dev -f deploy/docker-compose.dev.yml --env-file deploy/.env.dev up -d \
  postgres valkey caddy conformance-mongo conformance-server conformance-nginx

[ -d .cache/conformance-suite ] || git clone --quiet --depth 1 --branch release-v5.3.4 https://gitlab.com/openid/conformance-suite.git .cache/conformance-suite
[ -x .cache/venv/bin/python ] || { python3 -m venv .cache/venv && .cache/venv/bin/pip install --quiet httpx pyparsing; }

dotnet build src/BlueID.Web -c Release --nologo -v q
BID_RUN_CONFIGURATION=Release sh scripts/dev-run.sh web > "$out/web.log" 2>&1 &
web=$!
trap 'kill $web 2>/dev/null || true' EXIT

wait_for() { # url seconds
  i=0
  until curl -ksf -o /dev/null "$1"; do
    i=$((i + 2))
    [ "$i" -ge "$2" ] && { echo "not ready: $1" >&2; tail -50 "$out/web.log" >&2; exit 1; }
    sleep 2
  done
}
wait_for http://127.0.0.1:5090/health/ready 300
wait_for https://id.blue.test:54443/.well-known/openid-configuration 120
wait_for https://localhost.emobix.co.uk:8443/ 300

sh scripts/conformance/run.sh

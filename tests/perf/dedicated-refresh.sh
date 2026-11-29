#!/bin/sh
# Token refresh measurement on a dedicated machine (PROMPT 7: >= 500 refreshes per second on one 8-core / 16 GB machine,
# docs/06 P12-08). Two machines: BlueID runs alone on the measured one, k6 runs on another, so the load generator does not
# take the CPU being measured.
#
#   On the BlueID machine (repository checked out, Docker, Python 3):
#     sh tests/perf/dedicated-refresh.sh server <env-file>
#       env-file: like .cache/trial.env — BID_HOST, BID_HTTPS_PORT, BID_SEED_SAMPLE_DATA=true, BID_SEED_USER_PASSWORD, ...
#       Starts the production compose on an empty database (project blueid-perf), writes 100 refresh chains of a public
#       application to tests/perf/out/tokens-public.json, then records CPU per container for 4 minutes (tests/perf/out/cpu.txt).
#     Copy tests/perf/out/tokens-public.json to the k6 machine, into the same path, and start "load" there within 4 minutes.
#
#   On the k6 machine (repository checked out, Docker):
#     sh tests/perf/dedicated-refresh.sh load https://<BID_HOST>:<BID_HTTPS_PORT> [<address of the BlueID machine>]
#       The address is needed when BID_HOST has no DNS entry the k6 machine can resolve.
#
#   Afterwards, on the BlueID machine: sh tests/perf/dedicated-refresh.sh down <env-file>
# A chain is spent by one run (refresh tokens rotate, a reused one revokes its chain): run "server" again before another "load".
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$ROOT/tests/perf/out"
PROJECT=blueid-perf
mkdir -p "$OUT"
PY=python3
python3 -c "" 2>/dev/null || PY=python

compose() { f=$1; shift; docker compose -p "$PROJECT" -f "$ROOT/deploy/docker-compose.yml" --env-file "$f" "$@"; }
value() { grep "^$2=" "$1" | tail -1 | cut -d= -f2-; }

case "${1:-}" in
server)
  ENV_FILE=$2
  echo "machine: $(nproc) logical CPUs, $(free -g 2>/dev/null | awk '/Mem:/ {print $2 " GB"}')"
  echo "other containers running (should be none): $(docker ps --format '{{.Names}}' | grep -vc "^$PROJECT-" || true)"
  compose "$ENV_FILE" down -v >/dev/null 2>&1 || true
  compose "$ENV_FILE" up -d
  for i in $(seq 1 120); do
    n=$(docker ps --filter "name=$PROJECT" --filter "health=healthy" -q | wc -l)
    [ "$n" -ge 5 ] && break
    sleep 5
  done
  docker ps --filter "name=$PROJECT" --format '{{.Names}}\t{{.Status}}'
  # Caddy answers to BID_HOST only: this machine must resolve it (DNS, or a hosts line "127.0.0.1 <BID_HOST>").
  PERF_BASE="https://$(value "$ENV_FILE" BID_HOST):$(value "$ENV_FILE" BID_HTTPS_PORT)" PERF_PASSWORD="$(value "$ENV_FILE" BID_SEED_USER_PASSWORD)" \
    PYTHONIOENCODING=utf-8 "$PY" "$ROOT/tests/perf/prepare.py" public
  echo "copy $OUT/tokens-public.json to the k6 machine and start 'load' now; recording CPU for 4 minutes"
  : > "$OUT/cpu.txt"
  for i in $(seq 1 48); do
    { date -u +%H:%M:%S; docker stats --no-stream --format '{{.Name}} {{.CPUPerc}}'; } >> "$OUT/cpu.txt"
    sleep 5
  done
  echo "CPU per container: $OUT/cpu.txt"
  ;;
load)
  BASE=$2
  HOST_IP=${3:-}
  HOST_NAME=$(echo "$BASE" | sed -E 's#^https?://([^:/]+).*#\1#')
  MSYS_NO_PATHCONV=1 docker run --rm -e PUBLIC=1 -e BASE="$BASE" -e HOST_IP="$HOST_IP" -e HOST_NAME="$HOST_NAME" \
    -v "$ROOT/tests/perf:/perf" grafana/k6:1.4.2 run /perf/refresh.js
  ;;
down)
  compose "$2" down -v
  ;;
*)
  sed -n 2,22p "$0"
  exit 2
  ;;
esac

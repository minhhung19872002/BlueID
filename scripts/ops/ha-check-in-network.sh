#!/bin/sh
# scripts/ha-check.py from a container on the compose project's network (Caddy reached directly, no host port forwarding), while
# this shell stops and starts web-a and api-a on ha-check's schedule. Compare with a host-side ha-check run to tell a BlueID/Caddy
# problem from one of the host's port forwarding (docs/08 OBS-003).
# Usage: sh scripts/ops/ha-check-in-network.sh <compose-project> <user> <password>
set -u
project="${1:?usage: ha-check-in-network.sh <compose-project> <user> <password>}"
user="${2:?user}"
password="${3:?password}"
root=$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))
work=$(mktemp -d "$root/.cache/ha-in-network.XXXXXX" 2>/dev/null || { mkdir -p "$root/.cache" && mktemp -d "$root/.cache/ha-in-network.XXXXXX"; })
mkdir -p "$work/bin"
# Inside the container "docker stop/start" does nothing: the real stops happen here, on the same schedule.
printf '#!/bin/sh\necho container-side-noop\n' > "$work/bin/docker"
chmod +x "$work/bin/docker"
cat > "$work/run.py" <<'EOF'
import runpy, socket, sys
name, address = sys.argv.pop(1).split("=", 1)
real = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: real(address if host == name else host, *a, **k)
sys.argv[0] = "/repo/scripts/ha-check.py"
runpy.run_path("/repo/scripts/ha-check.py", run_name="__main__")
EOF
caddy_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${project}_default\").IPAddress}}" "${project}-caddy-1")
MSYS_NO_PATHCONV=1 docker run --rm --network "${project}_default" -e PATH=/w/bin:/usr/local/bin:/usr/bin:/bin -v "$work:/w:ro" -v "$root:/repo:ro" \
  python:3.12-alpine python /w/run.py "localhost=$caddy_ip" https://localhost:443 "$project" "$user" "$password" > "$work/out" 2>&1 &
load=$!
sleep 13; docker stop "${project}-web-a-1" >/dev/null; echo "$(date +%T) stopped web-a"
sleep 12; docker start "${project}-web-a-1" >/dev/null; echo "$(date +%T) started web-a"
sleep 9; docker stop "${project}-api-a-1" >/dev/null; echo "$(date +%T) stopped api-a"
sleep 12; docker start "${project}-api-a-1" >/dev/null; echo "$(date +%T) started api-a"
wait $load
grep -v container-side-noop "$work/out"
status=1
grep -q '^PASS' "$work/out" && status=0
rm -rf "$work"
exit $status

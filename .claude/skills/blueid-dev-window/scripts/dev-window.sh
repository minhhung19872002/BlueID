#!/bin/sh
# Open or close a BlueID dev window for another product session (BlueMail, BlueDrive, BlueAdmin ...).
# Usage (from the repository root, Git Bash):
#   sh .claude/skills/blueid-dev-window/scripts/dev-window.sh start   # RAM check, web then api, wait for /health/ready
#   sh .claude/skills/blueid-dev-window/scripts/dev-window.sh stop    # stop only BlueID.Web / BlueID.Api host processes
#   sh .claude/skills/blueid-dev-window/scripts/dev-window.sh status
# Never touches Docker stacks (BlueID's or anyone else's).
set -u
min_free_gb=${MIN_FREE_GB:-4}

free_gb() {
  powershell -NoProfile -Command "[math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory/1MB,1)" | tr -d '\r'
}

code_of() {
  curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/health/ready"
}

wait_ready() {
  i=0
  while [ $i -lt 100 ]; do
    [ "$(code_of "$1")" = 200 ] && return 0
    i=$((i + 1))
    sleep 3
  done
  return 1
}

case "${1:-}" in
  start)
    free=$(free_gb)
    echo "free RAM: ${free} GB"
    if ! awk -v f="$free" -v m="$min_free_gb" 'BEGIN { exit !(f >= m) }'; then
      echo "refused: less than ${min_free_gb} GB free" >&2
      exit 3
    fi
    mkdir -p .cache
    # Web first (it migrates and seeds); two dotnet runs at once lock shared obj/ files.
    if [ "$(code_of 5090)" != 200 ]; then
      (nohup sh scripts/dev-run.sh web > .cache/dev-web.log 2>&1 &)
      wait_ready 5090 || { echo "web did not become ready, see .cache/dev-web.log" >&2; exit 1; }
    fi
    echo "web 200"
    if [ "$(code_of 5091)" != 200 ]; then
      (nohup sh scripts/dev-run.sh api > .cache/dev-api.log 2>&1 &)
      wait_ready 5091 || { echo "api did not become ready, see .cache/dev-api.log" >&2; exit 1; }
    fi
    echo "api 200"
    ;;
  stop)
    powershell -NoProfile -Command "Get-CimInstance Win32_Process | ? CommandLine -match 'BlueID\.(Web|Api)' | % { Stop-Process -Id \$_.ProcessId -Force }"
    sleep 2
    echo "web $(code_of 5090) api $(code_of 5091) (000 = stopped)"
    ;;
  status)
    echo "web $(code_of 5090) api $(code_of 5091) free RAM $(free_gb) GB"
    ;;
  *)
    echo "usage: $0 start|stop|status" >&2
    exit 2
    ;;
esac

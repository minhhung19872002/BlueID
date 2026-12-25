#!/bin/bash
# Entry point of the blueid/server image: starts the requested process.
set -eu
case "${1:-}" in
  # web copies serve HTTP and leave background work to the worker (BID_ROLE, docs/00 D30); set BID_ROLE=all to run both.
  web) cd /app/web && export BID_ROLE="${BID_ROLE:-web}" && exec dotnet BlueID.Web.dll ;;
  worker) cd /app/web && export BID_ROLE=worker && exec dotnet BlueID.Web.dll ;;
  api) cd /app/api && exec dotnet BlueID.Api.dll ;;
  healthcheck)
    # /health of the process in this container (no curl in the image: bash /dev/tcp).
    exec 3<>/dev/tcp/127.0.0.1/8080 || exit 1
    printf 'GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3
    head -n 1 <&3 | grep -q ' 200 ' ;;
  # One more platform operator, inside a running container (docs/04 section 7): docker compose exec web-a blueid add-operator <name> "<display name>"
  add-operator) cd /app/web && export BID_ROLE=web && exec dotnet BlueID.Web.dll "$@" ;;
  *) echo "usage: blueid web|api|worker|add-operator" >&2; exit 2 ;;
esac

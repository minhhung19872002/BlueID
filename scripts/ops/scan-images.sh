#!/bin/sh
# Known vulnerabilities in the images a production install runs (docs/00 D152): the third-party ones named in deploy/docker-compose.yml and,
# when given, the BlueID image. Fails on a CRITICAL one that a newer package fixes; HIGH ones are printed for a person to judge.
# Usage: sh scripts/ops/scan-images.sh [blueid-image]
set -u
cd "$(dirname "$0")/../.."
trivy=aquasec/trivy@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c # 0.76.1
images=$(sed -n 's/^ *image: *\([a-z][^ $]*\)$/\1/p' deploy/docker-compose.yml | sort -u)
[ -n "$images" ] || { echo "no images found in deploy/docker-compose.yml"; exit 2; }
fail=0
for image in $images "$@"; do
  skip=""
  # gosu in the PostgreSQL image only switches the user at start: it opens no connection, so holes in its Go library do not matter.
  case "$image" in postgres:*) skip="--skip-files usr/local/bin/gosu" ;; esac
  for level in HIGH CRITICAL; do
    code=0; [ "$level" = CRITICAL ] && code=3
    # shellcheck disable=SC2086
    MSYS_NO_PATHCONV=1 docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v blueid-trivy-cache:/root/.cache "$trivy" image \
      --db-repository ghcr.io/aquasecurity/trivy-db:2 --java-db-repository ghcr.io/aquasecurity/trivy-java-db:1 --quiet \
      --scanners vuln --ignore-unfixed --severity "$level" --exit-code "$code" $skip "$image"
    result=$?
    if [ "$result" = 0 ]; then echo "ok   $image: $level done"; else echo "FAIL $image: $level (exit $result)"; fail=1; fi
  done
done
exit $fail

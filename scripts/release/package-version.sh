#!/bin/sh
# Package version for a release tag (docs/00 D35): tag vMAJOR.MINOR.PATCH, where MAJOR.MINOR must be the contract version at the
# top of docs/05-hop-dong-tich-hop.md; PATCH counts package-only fixes within that contract version.
# Usage: sh scripts/release/package-version.sh v1.16.0   -> prints 1.16.0, or fails with the reason.
set -eu
tag="${1:?usage: package-version.sh <tag, e.g. v1.16.0>}"
version="${tag#v}"
if ! echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "tag $tag is not vMAJOR.MINOR.PATCH" >&2
  exit 1
fi
here=$(dirname "$0")
contract=$(sed -n 's/^\*\*Phiên bản hợp đồng: \([0-9][0-9]*\.[0-9][0-9]*\)\*\*.*/\1/p' "$here/../../docs/05-hop-dong-tich-hop.md" | head -n 1)
if [ -z "$contract" ]; then
  echo "contract version not found at the top of docs/05-hop-dong-tich-hop.md" >&2
  exit 1
fi
case "$version" in
  "$contract".*) echo "$version" ;;
  *) echo "tag $tag does not follow contract version $contract (expected v$contract.<patch>)" >&2; exit 1 ;;
esac

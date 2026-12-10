#!/usr/bin/env bash
# Generates deterministic golden vectors from ../amcore-hiro-go WITHOUT modifying that repo:
# goldens/go/<pkg>/*_test.go are injected via `go test -overlay` and write JSON to goldens/out/.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
AMCORE=${AMCORE:-$(cd "$HERE/../.." && pwd)/amcore-hiro-go}

if go version >/dev/null 2>&1; then
  GO_CMD=(go)
elif command -v mise >/dev/null 2>&1; then
  GO_CMD=(mise exec go@latest -- go)
else
  echo "error: go not found in PATH and mise unavailable" >&2
  exit 1
fi

export GOLDEN_OUT="$HERE/out"
mkdir -p "$GOLDEN_OUT"

OVERLAY=$(mktemp /tmp/amcore-hiro-ts-goldens.XXXXXX.json)
trap 'rm -f "$OVERLAY"' EXIT

pkgs=()
{
  echo '{"Replace":{'
  first=1
  while IFS= read -r f; do
    rel=${f#"$HERE/go/"}
    [[ $first -eq 1 ]] || echo ','
    first=0
    printf '"%s":"%s"' "$AMCORE/$rel" "$f"
    pkgs+=("./$(dirname "$rel")")
  done < <(find "$HERE/go" -name '*_test.go' | sort)
  echo '}}'
} > "$OVERLAY"

mapfile -t upkgs < <(printf '%s\n' "${pkgs[@]}" | sort -u)
if [[ $# -gt 0 ]]; then
  upkgs=("$@")
fi

cd "$AMCORE"
CGO_ENABLED=0 "${GO_CMD[@]}" test -overlay "$OVERLAY" -count=1 -run '^TestGolden' "${upkgs[@]}"
ls -la "$GOLDEN_OUT"

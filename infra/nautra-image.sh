#!/bin/sh
set -eu

: "${TARGET:?set TARGET, the image name to push}"
: "${NAUTRA_TOML:?set NAUTRA_TOML}"
: "${REGISTRY_USER:?set REGISTRY_USER}"
: "${REGISTRY_PASSWORD:?set REGISTRY_PASSWORD}"
NAUTRA="${NAUTRA:-nautra}"

cd "$(dirname "$0")/.."

version="$("$NAUTRA" --version | awk '{print $2}')"
case "$version" in
  0.[0-6].*|0.7.[01]) echo "nautra $version is too old: 0.7.2 or newer builds an image for a platform and pushes it to Artifact Registry" >&2; exit 1 ;;
esac

base="$(sed -n 's/^FROM[[:space:]]*//p' worker/Dockerfile | head -1)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
cp api/dist/pqc-litmus-probe.wasm "$work/"
{ cat "$NAUTRA_TOML"; printf '\n[build]\nfrom = "%s"\n' "$base"; } > "$work/nautra.toml"

digest="$(SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}" "$NAUTRA" build --platform linux/amd64 -q -t "$TARGET" "$work/nautra.toml")"
NAUTRA_USERNAME="$REGISTRY_USER" NAUTRA_PASSWORD="$REGISTRY_PASSWORD" "$NAUTRA" push -q "$TARGET" >&2
echo "${TARGET%:*}@${digest}"

#!/bin/sh
set -eu

: "${TARGET:?set TARGET, the image name to push}"
: "${NAUTRA_TOML:?set NAUTRA_TOML}"
: "${REGISTRY_USER:?set REGISTRY_USER}"
: "${REGISTRY_PASSWORD:?set REGISTRY_PASSWORD}"
NAUTRA="${NAUTRA:-nautra}"
CRANE=gcr.io/go-containerregistry/crane@sha256:73527aa7a2a87503a7a3b7139f826ee6daf15a87c3344ea05228a38fbaa0883f

cd "$(dirname "$0")/.."

version="$("$NAUTRA" --version | awk '{print $2}')"
case "$version" in
  0.[0-5].*|0.6.[01]) echo "nautra $version is too old: 0.6.2 or newer sends an empty upload request as registries ask" >&2; exit 1 ;;
esac

base="$(sed -n 's/^FROM[[:space:]]*//p' worker/Dockerfile | head -1)"
registry="${TARGET%%/*}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
mkdir -p "$work/in" "$work/auth"
chmod 700 "$work/auth"

python3 - "$work/in/layer.tar" api/dist/pqc-litmus-probe.wasm "$NAUTRA_TOML" <<'EOF'
import io, sys, tarfile
out, wasm, toml = sys.argv[1:]
with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as t:
    d = tarfile.TarInfo("app"); d.type = tarfile.DIRTYPE; d.mode = 0o755; t.addfile(d)
    for src, name in [(wasm, "app/pqc-litmus-probe.wasm"), (toml, "app/nautra.toml")]:
        data = open(src, "rb").read()
        i = tarfile.TarInfo(name); i.size = len(data); i.mode = 0o644; t.addfile(i, io.BytesIO(data))
EOF

REGISTRY="$registry" python3 - "$work/auth/config.json" <<'EOF'
import base64, json, os, sys
pair = f"{os.environ['REGISTRY_USER']}:{os.environ['REGISTRY_PASSWORD']}".encode()
with open(sys.argv[1], "w") as f:
    json.dump({"auths": {os.environ["REGISTRY"]: {"auth": base64.b64encode(pair).decode()}}}, f)
EOF
chmod 600 "$work/auth/config.json"

crane() {
  "$NAUTRA" run --linux -q \
    --allow-net ghcr.io:443 --allow-net pkg-containers.githubusercontent.com:443 \
    --allow-net "$registry:443" ${EXTRA_NET:+--allow-net "$EXTRA_NET"} \
    -v "$work/in:/in:ro" -v "$work/auth:/auth:ro" -e DOCKER_CONFIG=/auth \
    "$CRANE" "$@"
}

crane append --platform linux/amd64 -b "$base" -f /in/layer.tar -t "$TARGET" >&2
crane mutate --cmd run,-f,/app/nautra.toml --exposed-ports 8080 "$TARGET" | tail -1

#!/bin/sh
# Builds the Almide wasm and deploys the Worker and its container to Cloudflare.
# Needs: almide, Node.js, and Docker running.
# Authentication: `wrangler login`, or the environment variable CLOUDFLARE_API_TOKEN.
#
# Environment variables (all optional):
#   ALLOWED_ORIGINS  the origins of the pages that may call the API, separated by commas
#   API_HOSTNAME     a custom domain for the API (for example pqc-litmus.example.com):
#                    a subdomain of a domain on Cloudflare. wrangler makes the DNS record.
#                    Not passed when called from terraform (main.tf manages it as a resource).
set -eu

cd "$(dirname "$0")/.."

echo "== Building the Almide wasm"
mkdir -p api/dist
almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm

echo "== Deploying the Worker and its container"
cd worker
npm ci --no-audit --no-fund
set --
if [ -n "${ALLOWED_ORIGINS:-}" ]; then
  set -- "$@" --var "ALLOWED_ORIGINS:${ALLOWED_ORIGINS}"
fi
if [ -n "${API_HOSTNAME:-}" ]; then
  set -- "$@" --domain "${API_HOSTNAME}"
fi
if [ "${BUILDER:-docker}" = nautra ]; then
  echo "== Building and pushing the container image with Nautra"
  credentials="$(npx wrangler containers registries credentials registry.cloudflare.com --push --pull --expiration-minutes 15 --json)"
  field() { printf '%s' "$credentials" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s.slice(s.indexOf("{")));process.stdout.write(String(j[process.argv[1]]))})' "$1"; }
  image="$(TARGET="registry.cloudflare.com/$(field account_id)/pqc-litmus-api-checker-base:nautra-$(date +%Y%m%d%H%M%S)" \
    NAUTRA_TOML=worker/nautra.toml REGISTRY_USER="$(field username)" REGISTRY_PASSWORD="$(field password)" \
    sh ../infra/nautra-image.sh)"
  config=wrangler.nautra.json
  trap 'rm -f "$config"' EXIT INT TERM
  IMAGE="$image" node -e '
    const fs = require("fs");
    const text = fs.readFileSync("wrangler.jsonc", "utf8").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
    const config = JSON.parse(text);
    delete config.$schema;
    config.containers[0].images = { base: { image: process.env.IMAGE } };
    fs.writeFileSync(process.argv[1], JSON.stringify(config, null, 2));
  ' "$config"
  set -- -c "$config" "$@"
fi
npx wrangler deploy "$@"

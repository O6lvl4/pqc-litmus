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
npx wrangler deploy "$@"

#!/bin/sh
# Almide の wasm をビルドして、Worker とコンテナを Cloudflare にデプロイする。
# 要るもの: almide、Node.js、動いている Docker。
# 認証は wrangler login か、環境変数 CLOUDFLARE_API_TOKEN。
# リポジトリの一番上で実行する（terraform からは main.tf がそうしている）。
set -eu

cd "$(dirname "$0")/.."

echo "== Almide の wasm をビルドする"
mkdir -p api/dist
almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm

echo "== Worker とコンテナをデプロイする"
cd worker
npm ci --no-audit --no-fund
if [ -n "${ALLOWED_ORIGINS:-}" ]; then
  npx wrangler deploy --var "ALLOWED_ORIGINS:${ALLOWED_ORIGINS}"
else
  npx wrangler deploy
fi

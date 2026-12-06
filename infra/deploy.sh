#!/bin/sh
# Almide の wasm をビルドして、Worker とコンテナを Cloudflare にデプロイする。
# 要るもの: almide、Node.js、動いている Docker。
# 認証は wrangler login か、環境変数 CLOUDFLARE_API_TOKEN。
#
# 環境変数（どれも省ける）:
#   ALLOWED_ORIGINS  API を呼んでよいページのオリジン。カンマ区切り
#   API_HOSTNAME     API に付ける独自ドメイン（例: pqc-litmus.example.com）。
#                    Cloudflare に置いたドメインのサブドメインを書く。DNS のレコードは wrangler が作る。
#                    terraform から呼ぶときは渡さない（main.tf がリソースとして管理する）。
set -eu

cd "$(dirname "$0")/.."

echo "== Almide の wasm をビルドする"
mkdir -p api/dist
almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm

echo "== Worker とコンテナをデプロイする"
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

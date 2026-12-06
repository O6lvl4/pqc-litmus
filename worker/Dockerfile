# Nautra（Wasm のコンテナエンジン）の公式イメージに、Almide で書いた確認のプログラムを載せる。
# ビルドの起点はリポジトリの一番上（wrangler.jsonc の build_context で指定している）。
# 先に api/dist/pqc-litmus-probe.wasm をビルドしておく（infra/deploy.sh がする）。
FROM ghcr.io/aid-on/nautra:0.1.0@sha256:ecff37e0c265eb54fc22d502d7b135d90f024969c6f7abe0e7a0fe933f1162bc

COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm /app/pqc-litmus-probe.wasm

# コンテナは待っているだけで、確認のたびに Worker がコマンドを 1 つ実行する。
# 実行するのは `nautra run --allow-net '*:443' /app/pqc-litmus-probe.wasm <サイトの名前>`。
ENTRYPOINT ["sleep", "infinity"]

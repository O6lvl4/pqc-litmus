# The probe written in Almide, on the official image of Nautra (a container engine for Wasm).
# The build starts from the top of the repository (build_context in wrangler.jsonc).
# api/dist/pqc-litmus-probe.wasm has to be built first; infra/deploy.sh does that.
FROM ghcr.io/aid-on/nautra:0.1.0@sha256:ecff37e0c265eb54fc22d502d7b135d90f024969c6f7abe0e7a0fe933f1162bc

COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm /app/pqc-litmus-probe.wasm

# The container only waits; for each check the Worker runs one command in it:
# `nautra run --allow-net '*:443' --memory 32m --timeout 30s /app/pqc-litmus-probe.wasm <site>`.
ENTRYPOINT ["sleep", "infinity"]

# The probe written in Almide, on the official image of Nautra (a container engine for Wasm).
# The build starts from the top of the repository (build_context in wrangler.jsonc).
# api/dist/pqc-litmus-probe.wasm has to be built first; infra/deploy.sh does that.
FROM ghcr.io/aid-on/nautra:0.2.0@sha256:4ef5e4e18ac81fa7b1662ccfcca36752689ff63b4c3d71a413fed0bf5dcb5000

COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm /app/pqc-litmus-probe.wasm

# The container only waits; for each check the Worker runs one command in it:
# `nautra run --allow-net public:443 --memory 32m --timeout 30s /app/pqc-litmus-probe.wasm <site>`.
ENTRYPOINT ["sleep", "infinity"]

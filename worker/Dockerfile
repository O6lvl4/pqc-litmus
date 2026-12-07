# The probe written in Almide, on the official image of Nautra (a container engine for Wasm).
# The build starts from the top of the repository (build_context in wrangler.jsonc).
# api/dist/pqc-litmus-probe.wasm has to be built first; infra/deploy.sh does that.
FROM ghcr.io/aid-on/nautra:0.3.0@sha256:799099cf42080df54a01abf0d3180f42b3824b7e475a835711d27145d4f8345a

COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm worker/nautra.toml /app/

# The image's entrypoint is `nautra`. It listens on port 8080 and runs the probe once for each
# POST the Worker sends; what the probe is allowed is in nautra.toml.
EXPOSE 8080
CMD ["run", "-f", "/app/nautra.toml"]

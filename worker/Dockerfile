# The probe written in Almide, on the official image of Nautra (a container engine for Wasm).
# The build starts from the top of the repository (build_context in wrangler.jsonc).
# api/dist/pqc-litmus-probe.wasm has to be built first; infra/deploy.sh does that.
FROM ghcr.io/aid-on/nautra:0.2.0@sha256:4ef5e4e18ac81fa7b1662ccfcca36752689ff63b4c3d71a413fed0bf5dcb5000

COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm worker/nautra.toml /app/

# The image's entrypoint is `nautra`. It listens on port 8080 and runs the probe once for each
# POST the Worker sends; what the probe is allowed is in nautra.toml.
EXPOSE 8080
CMD ["run", "-f", "/app/nautra.toml"]

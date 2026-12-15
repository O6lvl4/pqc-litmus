# The probe written in Almide, on the official image of Nautra (a container engine for Wasm).
# The build starts from the top of the repository (build_context in wrangler.jsonc).
# api/dist/pqc-litmus-probe.wasm has to be built first; infra/deploy.sh does that.
FROM ghcr.io/aid-on/nautra:0.7.1@sha256:6cc2b61a6c26eecbc96529706c8c69b3f815048663ed3e6541a3c4b8dc8b74f3

ARG NAUTRA_TOML=worker/nautra.toml
COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm /app/
COPY --chown=nautra:nautra ${NAUTRA_TOML} /app/nautra.toml

# The image's entrypoint is `nautra`. It listens on port 8080 and runs the probe once for each
# POST the Worker sends; what the probe is allowed is in nautra.toml.
EXPOSE 8080
CMD ["run", "-f", "/app/nautra.toml"]

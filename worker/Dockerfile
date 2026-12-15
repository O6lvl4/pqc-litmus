# The probe written in Almide, on the official image of Nautra (a container engine for Wasm).
# The build starts from the top of the repository (build_context in wrangler.jsonc).
# api/dist/pqc-litmus-probe.wasm has to be built first; infra/deploy.sh does that.
FROM ghcr.io/aid-on/nautra:0.7.2@sha256:b06f1d69938a8b93c6144e523e4409b95604b949dd7b5b49f274528799457e02

ARG NAUTRA_TOML=worker/nautra.toml
COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm /app/
COPY --chown=nautra:nautra ${NAUTRA_TOML} /app/nautra.toml

# The image's entrypoint is `nautra`. It listens on port 8080 and runs the probe once for each
# POST the Worker sends; what the probe is allowed is in nautra.toml.
EXPOSE 8080
CMD ["run", "-f", "/app/nautra.toml"]

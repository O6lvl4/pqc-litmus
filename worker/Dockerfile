# The probe written in Almide, on the official image of Nautra (a container engine for Wasm).
# The build starts from the top of the repository (build_context in wrangler.jsonc).
# api/dist/pqc-litmus-probe.wasm has to be built first; infra/deploy.sh does that.
FROM ghcr.io/aid-on/nautra:0.6.2@sha256:987de745922429012ca94ad0aba5f0d5b51d64346075a836fc1096030a8aa63c

ARG NAUTRA_TOML=worker/nautra.toml
COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm /app/
COPY --chown=nautra:nautra ${NAUTRA_TOML} /app/nautra.toml

# The image's entrypoint is `nautra`. It listens on port 8080 and runs the probe once for each
# POST the Worker sends; what the probe is allowed is in nautra.toml.
EXPOSE 8080
CMD ["run", "-f", "/app/nautra.toml"]

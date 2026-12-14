# The probe written in Almide, on the official image of Nautra (a container engine for Wasm).
# The build starts from the top of the repository (build_context in wrangler.jsonc).
# api/dist/pqc-litmus-probe.wasm has to be built first; infra/deploy.sh does that.
FROM ghcr.io/aid-on/nautra:0.7.0@sha256:5e0d22ccd4116fbd152cc3f98c4c2f6e4328157a09255a8dc581ffb048705af6

ARG NAUTRA_TOML=worker/nautra.toml
COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm /app/
COPY --chown=nautra:nautra ${NAUTRA_TOML} /app/nautra.toml

# The image's entrypoint is `nautra`. It listens on port 8080 and runs the probe once for each
# POST the Worker sends; what the probe is allowed is in nautra.toml.
EXPOSE 8080
CMD ["run", "-f", "/app/nautra.toml"]

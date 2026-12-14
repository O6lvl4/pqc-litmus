FROM ghcr.io/aid-on/nautra:0.6.1@sha256:c8b7ad4494dea5ed937fbd366da49875d7e420e5a896809e4062325587692eaf

COPY --chown=nautra:nautra api/dist/pqc-litmus-probe.wasm cloudrun/nautra.toml /app/

EXPOSE 8080
CMD ["run", "-f", "/app/nautra.toml"]

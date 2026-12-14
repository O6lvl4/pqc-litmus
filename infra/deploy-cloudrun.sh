#!/bin/sh
set -eu

: "${GCP_PROJECT:?set GCP_PROJECT}"
REGION="${GCP_REGION:-asia-northeast1}"
SERVICE=pqc-litmus-probe
REPO=pqc-litmus
SECRET=pqc-litmus-probe-token
RUNNER="pqc-litmus-probe@${GCP_PROJECT}.iam.gserviceaccount.com"
IMAGE="${REGION}-docker.pkg.dev/${GCP_PROJECT}/${REPO}/probe:$(date +%Y%m%d%H%M%S)"
gc() { gcloud --project "$GCP_PROJECT" "$@"; }

cd "$(dirname "$0")/.."

echo "== Building the Almide wasm"
mkdir -p api/dist
almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm

echo "== Preparing the project"
gc services enable run.googleapis.com artifactregistry.googleapis.com secretmanager.googleapis.com
gc artifacts repositories describe "$REPO" --location "$REGION" >/dev/null 2>&1 ||
  gc artifacts repositories create "$REPO" --location "$REGION" --repository-format docker
gc iam service-accounts describe "$RUNNER" >/dev/null 2>&1 ||
  gc iam service-accounts create pqc-litmus-probe --display-name "pqc-litmus probe (Cloud Run)"
if ! gc secrets describe "$SECRET" >/dev/null 2>&1; then
  openssl rand -hex 32 | tr -d '\n' | gc secrets create "$SECRET" --data-file=-
fi
gc secrets add-iam-policy-binding "$SECRET" --member "serviceAccount:${RUNNER}" \
  --role roles/secretmanager.secretAccessor >/dev/null

echo "== Building and pushing the image (${BUILDER:-docker})"
if [ "${BUILDER:-docker}" = nautra ]; then
  DEPLOYED="$(TARGET="$IMAGE" NAUTRA_TOML=cloudrun/nautra.toml REGISTRY_USER=oauth2accesstoken \
    REGISTRY_PASSWORD="$(gcloud auth print-access-token)" sh infra/nautra-image.sh)"
else
  gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet >/dev/null
  docker buildx build --platform linux/amd64 -f worker/Dockerfile --build-arg NAUTRA_TOML=cloudrun/nautra.toml -t "$IMAGE" --push .
  DEPLOYED="$IMAGE"
fi

echo "== Deploying to Cloud Run"
gc run deploy "$SERVICE" --region "$REGION" --image "$DEPLOYED" \
  --service-account "$RUNNER" --set-secrets "PROBE_TOKEN=${SECRET}:latest" \
  --allow-unauthenticated --port 8080 --cpu 1 --memory 512Mi \
  --concurrency 8 --min-instances 0 --max-instances 2 --timeout 60

gc run services update-traffic "$SERVICE" --region "$REGION" --to-latest >/dev/null

URL="$(gc run services describe "$SERVICE" --region "$REGION" --format 'value(status.url)')"
echo "== Giving the Worker the address and the token"
cd worker
printf '%s' "$URL" | npx wrangler secret put OUTSIDE_PROBE_URL
gc secrets versions access latest --secret "$SECRET" | npx wrangler secret put OUTSIDE_PROBE_TOKEN
echo "$URL"

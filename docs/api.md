# The API that checks a site from its address alone

English · [日本語](api.ja.md) · [中文](api.zh.md)

So that the check page can check a site from its address alone, the repository includes an API that runs on Cloudflare.

| Where | Contents |
| --- | --- |
| `api/` | The check program. Written in [Almide](https://github.com/almide/almide) and built to wasm |
| `worker/` | The Cloudflare Worker and the container definition |
| `infra/` | The Terraform configuration |

## How it works

```mermaid
flowchart LR
  page["Check page<br>GitHub Pages"] -->|"Site address"| worker["Worker<br>Input check, rate limit"]
  worker -->|"One request per check"| nautra["Nautra inside a container<br>Outbound: public addresses, port 443 only"]
  nautra --> probe["Almide wasm<br>Reads the first exchange of TLS"]
  probe -->|"TCP 443"| site["The site to check"]
  worker -->|"DNS queries"| doh["Public DNS<br>cloudflare-dns.com"]
  worker -->|"List of signing keys"| site
```

- It does no cryptographic computation. When it speaks TLS 1.2 to a server, the server returns the certificate chain in plaintext. When it offers "X25519MLKEM768 only for key exchange" in TLS 1.3, a server that supports it returns the same number. It only reads these two replies, so it does not use OpenSSL. A server that accepts TLS 1.3 only sends its certificate encrypted, so the API cannot read it and the page says so; the command can check such a server.
- A container is used because a Worker's TCP sockets cannot connect to Cloudflare's IP ranges. To check a site behind Cloudflare, the connection has to be made directly from a container.
- Inside the container, [Nautra](https://github.com/Aid-On/nautra) listens on a port and runs the wasm once for each request the Worker sends it, from nothing each time. Nautra restricts outbound connections to port 443 of public addresses on the internet (`net = ["public:443"]` in `worker/nautra.toml`: this machine, private networks and the cloud's metadata address are refused), and memory is limited to 32 MiB. The program itself also resolves the name, and connects to the resolved addresses only when all of them are public addresses on the internet.
- Some servers do not answer connections from Cloudflare's containers, while they answer the same probe run elsewhere (seen on an Xserver shared server). When the container has not settled a check within 5 seconds, or reports the site unreached, the Worker also asks a second copy of the probe on Cloud Run in Tokyo: the same Nautra image, the same wasm and the same grants, behind a bearer token (`cloudrun/nautra.toml`, built from `worker/Dockerfile`). The first settled answer is returned, and `checked_from` in it says which one (`cloudflare` or `cloud-run-tokyo`).
- What is visible in DNS (the DNSSEC signature algorithm, CAA, the servers that receive mail, and the HTTP/3 advertisement) is checked by the Worker, which queries a public DNS service (`worker/src/dns.js`). It uses `cloudflare-dns.com` and does not connect to the target site.
- For the list of signing keys, the Worker fetches and reads the site's `/.well-known/openid-configuration` and `/.well-known/jwks.json` (`worker/src/keys.js`). If the former gives the location of the key list (`jwks_uri`), the Worker reads that too. It does not fetch any other page. It does not follow replies that send it somewhere else (redirects), and it returns only the key types.
- The Worker checks that the input has the form of a site name. Each IP address is limited to 20 requests per minute, and the result for the same site is reused for 10 minutes. It keeps no request logs.

## Deploying

You need Almide 0.70, Node.js, a running Docker, and a paid Cloudflare Workers plan. This is because containers are a feature of the paid plan.

```
$ export CLOUDFLARE_API_TOKEN=<token>
$ cd infra
$ terraform init
$ terraform apply -var account_id=<account ID>
```

The Cloudflare Terraform provider (as of v5.30.0) has no resource for uploading a container image. For that reason, the wasm build and `wrangler deploy` are run by calling `infra/deploy.sh` from Terraform. If you attach a custom domain (`-var hostname=... -var zone_id=...`), it is managed with Terraform resources.

You can also deploy with `sh infra/deploy.sh` alone, without Terraform. In that case, the authentication from `wrangler login` can be used as it is. Pass the custom domain in an environment variable.

```
$ API_HOSTNAME=pqc-litmus.example.com sh infra/deploy.sh
```

Once a custom domain is attached, the workers.dev address is no longer used.

After deploying, write the URL that is printed into `API_URL` in `web/src/config.ts`. To call the API from another page, add that page's origin to `allowed_origins`.

The probe on Cloud Run is deployed with `GCP_PROJECT=<project> sh infra/deploy-cloudrun.sh`. It makes the service, its token in Secret Manager, and gives the Worker the secrets `OUTSIDE_PROBE_URL` and `OUTSIDE_PROBE_TOKEN`. Without those two secrets the Worker uses the container alone.

Both scripts build the image with Docker unless `BUILDER=nautra` is set. Then nothing of Docker is used: Nautra 0.6.2 or newer runs crane (`nautra run --linux`) to put the wasm and `nautra.toml` on top of the Nautra image named in `worker/Dockerfile`, and pushes the result to the Cloudflare registry or Artifact Registry (`infra/nautra-image.sh`). Python 3 is needed to pack the layer.

## Running it locally

```
$ almide build api/src/main.almd --target wasm -o api/dist/pqc-litmus-probe.wasm
$ nautra run --allow-net public:443 api/dist/pqc-litmus-probe.wasm example.com   # Nautra 0.2.0 or newer
$ cd worker && npm ci && npx wrangler dev
$ curl 'http://127.0.0.1:8787/check?host=example.com'
```

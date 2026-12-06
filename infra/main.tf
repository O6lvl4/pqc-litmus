# Puts the pqc-litmus API on Cloudflare.
#
# Cloudflare's Terraform provider (as of v5.30.0) has no resource that uploads a container image.
# The documented way to ship a Worker with a container is `wrangler deploy`, so that one step is
# deploy.sh, called from terraform_data. A custom domain is a Terraform resource.

terraform {
  required_version = ">= 1.6"

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

# Authentication comes from the environment variable CLOUDFLARE_API_TOKEN.
provider "cloudflare" {}

locals {
  root = abspath("${path.module}/..")

  # A change in any of these files deploys again.
  sources = concat(
    sort(tolist(fileset(local.root, "api/src/**"))),
    sort(tolist(fileset(local.root, "worker/src/**"))),
    [
      "worker/wrangler.jsonc",
      "worker/Dockerfile",
      "worker/package-lock.json",
      "infra/deploy.sh",
    ],
  )
  source_hash = sha256(join("\n", [for f in local.sources : "${f} ${filesha256("${local.root}/${f}")}"]))
}

# Builds the Almide wasm and deploys the Worker and its container with wrangler.
resource "terraform_data" "deploy" {
  triggers_replace = [local.source_hash, var.allowed_origins]

  # The values a destroy needs have to be kept here.
  input = {
    root       = local.root
    account_id = var.account_id
  }

  provisioner "local-exec" {
    working_dir = local.root
    command     = "sh infra/deploy.sh"
    environment = {
      CLOUDFLARE_ACCOUNT_ID = var.account_id
      ALLOWED_ORIGINS       = var.allowed_origins
    }
  }

  provisioner "local-exec" {
    when        = destroy
    working_dir = "${self.input.root}/worker"
    command     = "npx wrangler delete --force"
    environment = {
      CLOUDFLARE_ACCOUNT_ID = self.input.account_id
    }
  }
}

# Made only for a custom domain (when hostname is given).
# Without one, the API answers at the workers.dev address wrangler prints.
resource "cloudflare_workers_custom_domain" "api" {
  count = var.hostname == "" ? 0 : 1

  account_id = var.account_id
  zone_id    = var.zone_id
  hostname   = var.hostname
  service    = "pqc-litmus-api"

  depends_on = [terraform_data.deploy]
}

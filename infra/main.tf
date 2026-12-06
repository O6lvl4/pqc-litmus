# pqc-litmus の API を Cloudflare に出す。
#
# Cloudflare の Terraform プロバイダー（v5.30.0 の時点）には、コンテナのイメージを載せるリソースがない。
# コンテナ付きの Worker を出す公式の手順は wrangler deploy なので、その部分だけは
# terraform_data から deploy.sh を呼んでいる。独自ドメインは Terraform のリソースで管理する。

terraform {
  required_version = ">= 1.6"

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

# 認証は環境変数 CLOUDFLARE_API_TOKEN で渡す。
provider "cloudflare" {}

locals {
  root = abspath("${path.module}/..")

  # ここに並べたファイルのどれかが変わったら、デプロイし直す。
  sources = concat(
    sort(tolist(fileset(local.root, "api/src/**"))),
    [
      "worker/src/index.js",
      "worker/wrangler.jsonc",
      "worker/Dockerfile",
      "worker/package-lock.json",
      "infra/deploy.sh",
    ],
  )
  source_hash = sha256(join("\n", [for f in local.sources : "${f} ${filesha256("${local.root}/${f}")}"]))
}

# Almide の wasm をビルドし、Worker とコンテナを wrangler でデプロイする。
resource "terraform_data" "deploy" {
  triggers_replace = [local.source_hash, var.allowed_origins]

  # destroy のときに使う値は、ここに入れておく必要がある。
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

# 独自ドメインで出すとき（hostname を渡したとき）だけ作る。
# 渡さなければ、wrangler が出力する workers.dev のアドレスで動く。
resource "cloudflare_workers_custom_domain" "api" {
  count = var.hostname == "" ? 0 : 1

  account_id = var.account_id
  zone_id    = var.zone_id
  hostname   = var.hostname
  service    = "pqc-litmus-api"

  depends_on = [terraform_data.deploy]
}

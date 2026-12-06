variable "account_id" {
  description = "デプロイ先の Cloudflare アカウントの ID"
  type        = string
}

variable "allowed_origins" {
  description = "API を呼んでよいページのオリジン。カンマ区切りで並べる"
  type        = string
  default     = "https://o6lvl4.github.io"
}

variable "hostname" {
  description = "API に付ける独自ドメイン（例: pqc-litmus.example.com）。空なら workers.dev のアドレスで動く"
  type        = string
  default     = ""
}

variable "zone_id" {
  description = "hostname のドメインが入っている Cloudflare のゾーンの ID。hostname を渡すときに要る"
  type        = string
  default     = null
}

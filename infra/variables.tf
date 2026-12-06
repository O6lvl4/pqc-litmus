variable "account_id" {
  description = "The ID of the Cloudflare account to deploy to"
  type        = string
}

variable "allowed_origins" {
  description = "The origins of the pages that may call the API, separated by commas"
  type        = string
  default     = "https://o6lvl4.github.io"
}

variable "hostname" {
  description = "A custom domain for the API (for example pqc-litmus.example.com). Empty: the API answers at its workers.dev address"
  type        = string
  default     = ""
}

variable "zone_id" {
  description = "The ID of the Cloudflare zone that holds hostname's domain. Needed when hostname is given"
  type        = string
  default     = null
}

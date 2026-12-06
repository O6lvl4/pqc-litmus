output "api_url" {
  description = "ページの docs/config.js に書く API の URL"
  value       = var.hostname == "" ? "wrangler deploy の出力にある https://pqc-litmus-api.<サブドメイン>.workers.dev" : "https://${var.hostname}"
}

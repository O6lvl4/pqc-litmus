output "api_url" {
  description = "The URL of the API, to write in web/src/config.ts (API_URL)"
  value       = var.hostname == "" ? "https://pqc-litmus-api.<subdomain>.workers.dev, as printed by wrangler deploy" : "https://${var.hostname}"
}

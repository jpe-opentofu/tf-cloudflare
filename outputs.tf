output "tunnel_ids" {
  description = "Cloudflare tunnel identifiers keyed by tunnel name."
  value       = { for key, tunnel in cloudflare_zero_trust_tunnel_cloudflared.this : key => tunnel.id }
}

output "route_hostnames" {
  description = "Published route hostnames keyed by route name."
  value       = local.route_hostnames
}

output "access_application_aud" {
  description = "Access application audience tags keyed by service-auth route."
  value       = { for key, application in cloudflare_zero_trust_access_application.this : key => application.aud }
}

output "service_tokens" {
  description = "Service-token credentials keyed by route and token name."
  value = {
    for key, token in cloudflare_zero_trust_access_service_token.this :
    key => {
      client_id     = token.client_id
      client_secret = token.client_secret
    }
  }
  sensitive = true
}

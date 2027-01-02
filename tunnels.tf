locals {
  route_hostnames = {
    for route_key, route in var.routes :
    route_key => "${route.subdomain}.${data.cloudflare_zone.this.name}"
  }
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "this" {
  for_each = var.tunnels

  account_id = data.cloudflare_zone.this.account.id
  name       = each.value.name
  config_src = "cloudflare"
}

data "cloudflare_zero_trust_tunnel_cloudflared_token" "this" {
  for_each = var.tunnels

  account_id = data.cloudflare_zone.this.account.id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.this[each.key].id
}

resource "vault_kv_secret_v2" "tunnel_token" {
  for_each = var.tunnels

  mount                = var.secret_mount
  name                 = each.value.secret_path
  data_json_wo         = jsonencode({ TUNNEL_TOKEN = data.cloudflare_zero_trust_tunnel_cloudflared_token.this[each.key].token })
  data_json_wo_version = 1
  disable_read         = true
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "this" {
  for_each = var.tunnels

  account_id = data.cloudflare_zone.this.account.id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.this[each.key].id
  source     = "cloudflare"

  config = {
    ingress = concat(
      [
        for route_key, route in var.routes : {
          hostname = local.route_hostnames[route_key]
          service  = route.origin_service
          path     = route.access == "none" ? "^(${join("|", var.api_allowed_paths)})$" : route.path_regex
          origin_request = route.access == "service_auth" || route.origin_no_tls_verify ? {
            access = route.access == "service_auth" ? {
              required  = true
              team_name = var.access_team_name
              aud_tag   = [cloudflare_zero_trust_access_application.this[route_key].aud]
            } : null
            no_tls_verify = route.origin_no_tls_verify ? true : null
          } : null
        }
        if route.tunnel == each.key
      ],
      [{ service = "http_status:404" }]
    )
  }
}

resource "cloudflare_dns_record" "route" {
  for_each   = var.routes
  depends_on = [cloudflare_ruleset.key_only_firewall]

  zone_id = data.cloudflare_zone.this.id
  name    = local.route_hostnames[each.key]
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.this[each.value.tunnel].id}.cfargotunnel.com"
  proxied = true
  ttl     = 1
}

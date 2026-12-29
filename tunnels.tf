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
        for route_key in sort([
          for key, route in var.routes : key
          if route.tunnel == each.key
          ]) : merge(
          {
            hostname = local.route_hostnames[route_key]
            service  = var.routes[route_key].origin_service
          },
          var.routes[route_key].access == "none" ? {
            path = "^(${join("|", sort(tolist(var.api_allowed_paths)))})$"
            } : {
            path = var.routes[route_key].path_regex
          },
          var.routes[route_key].access == "service_auth" || var.routes[route_key].origin_no_tls_verify ? {
            origin_request = merge(
              var.routes[route_key].access == "service_auth" ? {
                access = {
                  required  = true
                  team_name = var.access_team_name
                  aud_tag   = [cloudflare_zero_trust_access_application.this[route_key].aud]
                }
              } : {},
              var.routes[route_key].origin_no_tls_verify ? {
                no_tls_verify = true
              } : {}
            )
          } : {}
        )
      ],
      [{ service = "http_status:404" }]
    )
  }
}

resource "cloudflare_dns_record" "route" {
  for_each = var.routes

  zone_id = data.cloudflare_zone.this.id
  name    = local.route_hostnames[each.key]
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.this[each.value.tunnel].id}.cfargotunnel.com"
  proxied = true
  ttl     = 1

  depends_on = [cloudflare_ruleset.key_only_firewall]
}

locals {
  service_token_pairs = {
    for pair in flatten([
      for route_key, route in var.routes : [
        for token_name in route.service_tokens : {
          key        = "${route_key}/${token_name}"
          route_key  = route_key
          token_name = token_name
        }
      ]
      if route.access == "service_auth"
    ]) : pair.key => pair
  }
}

resource "cloudflare_zero_trust_access_service_token" "this" {
  for_each = local.service_token_pairs

  account_id = data.cloudflare_zone.this.account.id
  name       = each.value.token_name
  duration   = var.service_token_duration
}

resource "cloudflare_zero_trust_access_policy" "this" {
  for_each = {
    for route_key, route in var.routes : route_key => route
    if route.access == "service_auth"
  }

  account_id = data.cloudflare_zone.this.account.id
  name       = "${each.key}-service-auth"
  decision   = "non_identity"

  include = [
    for token_key, pair in local.service_token_pairs : {
      service_token = {
        token_id = cloudflare_zero_trust_access_service_token.this[token_key].id
      }
    }
    if pair.route_key == each.key
  ]
}

resource "cloudflare_zero_trust_access_application" "this" {
  for_each = {
    for route_key, route in var.routes : route_key => route
    if route.access == "service_auth"
  }

  account_id = data.cloudflare_zone.this.account.id
  name       = "${each.key}-service-auth"
  domain     = local.route_hostnames[each.key]
  type       = "self_hosted"

  policies = [{
    id         = cloudflare_zero_trust_access_policy.this[each.key].id
    precedence = 1
  }]
}

locals {
  service_token_pairs = {
    for pair in flatten([
      for route_key, route in var.routes : [
        for token_name in route.service_tokens : {
          route_key  = route_key
          token_name = token_name
        }
      ]
      if route.access == "service_auth"
    ]) : "${pair.route_key}/${pair.token_name}" => pair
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
    for token_name in each.value.service_tokens : {
      service_token = {
        token_id = cloudflare_zero_trust_access_service_token.this["${each.key}/${token_name}"].id
      }
    }
  ]
}

resource "cloudflare_zero_trust_access_application" "this" {
  for_each = cloudflare_zero_trust_access_policy.this

  account_id = data.cloudflare_zone.this.account.id
  name       = each.value.name
  domain     = local.route_hostnames[each.key]
  type       = "self_hosted"

  policies = [{
    id         = each.value.id
    precedence = 1
  }]
}

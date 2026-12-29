locals {
  key_only_hostnames = sort([
    for route_key, route in var.routes : lower(local.route_hostnames[route_key])
    if route.access == "none"
  ])
  # http.host is the client's Host header, which may add a trailing dot or a
  # port to the name. The full name as prefix covers these and no other route.
  key_only_host_match = "(${join(" or ", [
    for hostname in local.key_only_hostnames : "starts_with(lower(http.host), ${jsonencode(hostname)})"
  ])})"
  allowed_path_set          = "{${join(" ", [for path in sort(tolist(var.api_allowed_paths)) : jsonencode(path)])}}"
  kill_switch_exempt_clause = length(var.kill_switch_exempt_ips) == 0 ? "" : " and not ip.src in {${join(" ", sort(tolist(var.kill_switch_exempt_ips)))}}"
  kill_switch_expression    = "${local.key_only_host_match}${local.kill_switch_exempt_clause}"
}

resource "cloudflare_ruleset" "key_only_firewall" {
  count = length(local.key_only_hostnames) > 0 ? 1 : 0

  zone_id = data.cloudflare_zone.this.id
  name    = "Key-only published application firewall"
  kind    = "zone"
  phase   = "http_request_firewall_custom"

  rules = [
    {
      action      = "block"
      description = "Key-only route kill switch"
      enabled     = var.kill_switch_enabled
      expression  = local.kill_switch_expression
    },
    {
      action      = "block"
      description = "Restrict key-only route paths"
      enabled     = true
      expression  = "${local.key_only_host_match} and not http.request.uri.path in ${local.allowed_path_set}"
    },
    {
      action      = "block"
      description = "Require a bearer authorization header"
      enabled     = true
      expression  = "${local.key_only_host_match} and (not has_key(http.request.headers, \"authorization\") or not all(starts_with(http.request.headers[\"authorization\"][*], \"Bearer \")))"
    }
  ]
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id = data.cloudflare_zone.this.id
  name    = "Published application path rate limit"
  kind    = "zone"
  phase   = "http_ratelimit"

  rules = [{
    action      = "block"
    description = "Limit requests for the configured path prefix"
    enabled     = true
    expression  = "starts_with(http.request.uri.path, ${jsonencode(var.rate_limit_path_prefix)})"

    ratelimit = {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 10
      requests_per_period = var.rate_limit_requests_per_10s
      mitigation_timeout  = 10
    }
  }]
}

resource "cloudflare_zone_setting" "min_tls_version" {
  zone_id    = data.cloudflare_zone.this.id
  setting_id = "min_tls_version"
  value      = var.min_tls_version
}

resource "cloudflare_zone_setting" "tls_1_3" {
  zone_id    = data.cloudflare_zone.this.id
  setting_id = "tls_1_3"
  value      = "on"
}

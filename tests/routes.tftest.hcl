mock_provider "cloudflare" {
  mock_data "cloudflare_zone" {
    defaults = {
      id      = "00000000000000000000000000000002"
      name    = "example.com"
      account = { id = "00000000000000000000000000000001", name = "example" }
    }
  }

  # What an applied zone lists: every run fails if a check reports one of these.
  mock_data "cloudflare_rulesets" {
    defaults = {
      rulesets = [
        {
          id           = "00000000000000000000000000000052"
          name         = "Published application path rate limit"
          kind         = "zone"
          phase        = "http_ratelimit"
          description  = null
          last_updated = null
          version      = null
        },
        {
          id           = "00000000000000000000000000000053"
          name         = "Cloudflare Managed Ruleset"
          kind         = "managed"
          phase        = "http_request_firewall_managed"
          description  = null
          last_updated = null
          version      = null
        },
      ]
    }
  }

  mock_data "cloudflare_zero_trust_tunnel_cloudflareds" {
    defaults = {
      result = [{
        id                = "00000000000000000000000000000072"
        name              = "example-tunnel-first"
        account_tag       = null
        config_src        = null
        connections       = []
        conns_active_at   = null
        conns_inactive_at = null
        created_at        = null
        deleted_at        = null
        metadata          = null
        remote_config     = null
        status            = null
        tun_type          = null
      }]
    }
  }

  mock_resource "cloudflare_zero_trust_tunnel_cloudflared" {
    defaults = {
      id = "00000000000000000000000000000011"
    }
  }

  mock_resource "cloudflare_zero_trust_access_service_token" {
    defaults = {
      id            = "00000000000000000000000000000021"
      client_id     = "example-client-id"
      client_secret = "example-client-secret"
    }
  }

  mock_resource "cloudflare_zero_trust_access_policy" {
    defaults = {
      id = "00000000000000000000000000000031"
    }
  }

  mock_resource "cloudflare_zero_trust_access_application" {
    defaults = {
      id  = "00000000000000000000000000000041"
      aud = "example-audience"
    }
  }
}

mock_provider "vault" {}

variables {
  zone_name             = "example.com"
  access_team_name      = "example-team"
  secret_mount          = "secret"
  api_token_secret_path = "example/api"
  tunnels = {
    first = {
      name        = "example-tunnel-first"
      secret_path = "example/first"
    }
    second = {
      name        = "example-tunnel-second"
      secret_path = "example/second"
    }
  }
  routes = {
    public = {
      subdomain      = "public"
      tunnel         = "first"
      origin_service = "http://origin.example.com"
      access         = "none"
    }
    protected = {
      subdomain      = "protected"
      tunnel         = "second"
      origin_service = "http://origin.example.com"
      access         = "service_auth"
      path_regex     = "^/private$"
      service_tokens = ["example-device"]
    }
  }
}

run "api_token_secret_path_rejects_empty" {
  command = plan

  variables {
    api_token_secret_path = ""
  }

  expect_failures = [var.api_token_secret_path]
}

run "unmanaged_zone_objects_are_reported" {
  command = plan

  override_data {
    target = data.cloudflare_rulesets.zone
    values = {
      rulesets = [{
        id           = "00000000000000000000000000000051"
        name         = "Other"
        kind         = "zone"
        phase        = "http_request_origin"
        description  = null
        last_updated = null
        version      = null
      }]
    }
  }
  override_data {
    target = data.cloudflare_workers_routes.zone
    values = { result = [{ id = "00000000000000000000000000000061", pattern = "example.com/*", script = null }] }
  }
  override_data {
    target = data.cloudflare_zero_trust_tunnel_cloudflareds.account
    values = {
      result = [{
        id                = "00000000000000000000000000000071"
        name              = "other-tunnel"
        account_tag       = null
        config_src        = null
        connections       = []
        conns_active_at   = null
        conns_inactive_at = null
        created_at        = null
        deleted_at        = null
        metadata          = null
        remote_config     = null
        status            = null
        tun_type          = null
      }]
    }
  }
  override_data {
    target = data.cloudflare_bot_management.zone
    values = { fight_mode = true }
  }

  expect_failures = [
    check.no_unmanaged_rulesets,
    check.no_workers_routes,
    check.no_unmanaged_tunnels,
    check.bot_fight_mode_off,
  ]
}

run "service_auth_requires_tokens" {
  command = plan

  variables {
    routes = {
      protected = {
        subdomain      = "protected"
        tunnel         = "second"
        origin_service = "http://origin.example.com"
        access         = "service_auth"
        path_regex     = "^/private$"
      }
    }
  }

  expect_failures = [var.routes]
}

run "service_auth_requires_team_name" {
  command = plan

  variables {
    access_team_name = null
  }

  expect_failures = [var.access_team_name]
}

run "key_only_routes_need_no_team_name" {
  command = plan

  variables {
    access_team_name = null
    routes = {
      public = {
        subdomain      = "public"
        tunnel         = "first"
        origin_service = "http://origin.example.com"
        access         = "none"
      }
    }
  }
}

run "route_requires_known_tunnel" {
  command = plan

  variables {
    routes = {
      public = {
        subdomain      = "public"
        tunnel         = "missing"
        origin_service = "http://origin.example.com"
        access         = "none"
      }
    }
  }

  expect_failures = [var.routes]
}

run "route_access_tiers_use_separate_tunnels" {
  command = plan

  variables {
    routes = {
      public = {
        subdomain      = "public"
        tunnel         = "first"
        origin_service = "http://origin.example.com"
        access         = "none"
      }
      protected = {
        subdomain      = "protected"
        tunnel         = "first"
        origin_service = "http://origin.example.com"
        access         = "service_auth"
        path_regex     = "^/private$"
        service_tokens = ["example-device"]
      }
    }
  }

  expect_failures = [var.routes]
}

run "subdomain_must_be_single_label" {
  command = plan

  variables {
    routes = {
      public = {
        subdomain      = "bad.example"
        tunnel         = "first"
        origin_service = "http://origin.example.com"
        access         = "none"
      }
    }
  }

  expect_failures = [var.routes]
}

run "ingress_configs_end_with_catch_all" {
  command = plan

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared_config.this["first"].config.ingress[length(cloudflare_zero_trust_tunnel_cloudflared_config.this["first"].config.ingress) - 1].service == "http_status:404"
    error_message = "The first tunnel config must end with the catch-all response."
  }

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared_config.this["second"].config.ingress[length(cloudflare_zero_trust_tunnel_cloudflared_config.this["second"].config.ingress) - 1].service == "http_status:404"
    error_message = "The second tunnel config must end with the catch-all response."
  }
}

run "key_only_ingress_uses_exact_path_allowlist" {
  command = plan

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared_config.this["first"].config.ingress[0].path == "^(/v1/chat/completions|/v1/completions|/v1/embeddings|/v1/models|/v1/responses)$"
    error_message = "The key-only tunnel ingress must match the exact allowed paths."
  }
}

run "service_auth_ingress_validates_access_at_origin" {
  command = plan

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared_config.this["second"].config.ingress[0].origin_request.access.required == true && cloudflare_zero_trust_tunnel_cloudflared_config.this["second"].config.ingress[0].origin_request.access.team_name == var.access_team_name
    error_message = "The service-auth tunnel ingress must require Access and use the configured team."
  }

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared_config.this["second"].config.ingress[0].origin_request.access.aud_tag == tolist([cloudflare_zero_trust_access_application.this["protected"].aud])
    error_message = "The service-auth tunnel ingress must validate the Access application's audience tag."
  }
}

run "firewall_scopes_to_key_only_host" {
  command = plan

  assert {
    condition     = length(cloudflare_ruleset.key_only_firewall[0].rules) == 3
    error_message = "The key-only firewall must contain three rules."
  }

  assert {
    condition     = cloudflare_ruleset.key_only_firewall[0].rules[0].enabled == true
    error_message = "The kill switch must be enabled by default."
  }

  assert {
    condition     = strcontains(cloudflare_ruleset.key_only_firewall[0].rules[1].expression, "public.example.com") && !strcontains(cloudflare_ruleset.key_only_firewall[0].rules[1].expression, "protected.example.com")
    error_message = "The path rule must match only the key-only hostname."
  }

  assert {
    condition     = strcontains(cloudflare_ruleset.key_only_firewall[0].rules[1].expression, "not http.request.uri.path in {") && strcontains(cloudflare_ruleset.key_only_firewall[0].rules[1].expression, "\"/v1/responses\"")
    error_message = "The path rule must block paths outside the API allowlist."
  }

  assert {
    condition     = strcontains(cloudflare_ruleset.key_only_firewall[0].rules[2].expression, "has_key(http.request.headers, \"authorization\")") && strcontains(cloudflare_ruleset.key_only_firewall[0].rules[2].expression, "\"Bearer \"")
    error_message = "The header rule must require a Bearer authorization header."
  }

  assert {
    condition     = cloudflare_ruleset.key_only_firewall[0].kind == "zone"
    error_message = "The key-only firewall ruleset must use the zone kind."
  }
}

run "rate_limit_counts_per_ip_and_colo" {
  command = plan

  assert {
    condition     = cloudflare_ruleset.rate_limit.kind == "zone"
    error_message = "The rate-limit ruleset must use the zone kind."
  }

  assert {
    condition     = cloudflare_ruleset.rate_limit.rules[0].expression == "starts_with(http.request.uri.path, \"/v1/\")"
    error_message = "The rate limit must match the configured path prefix."
  }

  assert {
    condition     = cloudflare_ruleset.rate_limit.rules[0].ratelimit.period == 10 && cloudflare_ruleset.rate_limit.rules[0].ratelimit.mitigation_timeout == 10
    error_message = "The rate limit must use a ten-second period and mitigation timeout."
  }

  assert {
    condition     = cloudflare_ruleset.rate_limit.rules[0].ratelimit.characteristics == tolist(["ip.src", "cf.colo.id"])
    error_message = "The rate limit must count per client IP and Cloudflare data centre."
  }
}

run "kill_switch_matches_only_lowercase_key_only_hosts" {
  command = plan

  variables {
    kill_switch_enabled = true
  }

  assert {
    condition     = cloudflare_ruleset.key_only_firewall[0].rules[0].enabled == true && cloudflare_ruleset.key_only_firewall[0].rules[0].expression == "(starts_with(lower(http.host), \"public.example.com\"))"
    error_message = "The enabled kill switch must match only the lowercased key-only hostname."
  }
}

run "kill_switch_exempts_addresses_and_keeps_other_rules_unchanged" {
  command = plan
  variables { kill_switch_exempt_ips = ["192.0.2.10", "198.51.100.0/24", "2001:db8::1"] }
  assert {
    condition     = cloudflare_ruleset.key_only_firewall[0].rules[0].expression == "(starts_with(lower(http.host), \"public.example.com\")) and not ip.src in {192.0.2.10 198.51.100.0/24 2001:db8::1}" && !strcontains(cloudflare_ruleset.key_only_firewall[0].rules[1].expression, "ip.src") && !strcontains(cloudflare_ruleset.key_only_firewall[0].rules[2].expression, "ip.src")
    error_message = "Only the kill-switch expression must include the sorted IP exemptions."
  }
}

run "every_key_only_rule_matches_all_spellings_of_the_host" {
  command = plan
  assert {
    condition = alltrue(flatten([
      for rule in cloudflare_ruleset.key_only_firewall[0].rules : [
        for host in ["public.example.com:8443", "public.example.com.", "public.example.com.:443", "PUBLIC.EXAMPLE.COM"] :
        startswith(lower(host), regex("^\\(starts_with\\(lower\\(http\\.host\\), \"([^\"]+)\"\\)\\)", rule.expression)[0])
      ]
    ]))
    error_message = "A port, a trailing dot or capital letters in the Host header must not bypass a key-only rule."
  }
}

run "kill_switch_stays_on_for_null" {
  command = plan
  variables { kill_switch_enabled = null }
  assert {
    condition     = cloudflare_ruleset.key_only_firewall[0].rules[0].enabled == true
    error_message = "A null value must keep the kill switch on."
  }
}

run "kill_switch_rejects_non_canonical_exemption" {
  command = plan
  variables { kill_switch_exempt_ips = ["198.51.100.42/24"] }
  expect_failures = [var.kill_switch_exempt_ips]
}

run "kill_switch_rejects_wide_ipv4_exemption" {
  command = plan
  variables { kill_switch_exempt_ips = ["0.0.0.0/1"] }
  expect_failures = [var.kill_switch_exempt_ips]
}

run "kill_switch_rejects_wide_ipv6_exemption" {
  command = plan
  variables { kill_switch_exempt_ips = ["2001:db8::/32"] }
  expect_failures = [var.kill_switch_exempt_ips]
}

run "key_only_route_rejects_path_regex" {
  command = plan

  variables {
    routes = {
      public = {
        subdomain      = "public"
        tunnel         = "first"
        origin_service = "http://origin.example.com"
        access         = "none"
        path_regex     = "^/v1/.*$"
      }
    }
  }

  expect_failures = [var.routes]
}

run "service_auth_route_requires_path_regex" {
  command = plan

  variables {
    routes = {
      protected = {
        subdomain      = "protected"
        tunnel         = "second"
        origin_service = "http://origin.example.com"
        access         = "service_auth"
        service_tokens = ["example-device"]
      }
    }
  }

  expect_failures = [var.routes]
}

run "api_allowed_paths_rejects_regex_metacharacters" {
  command = plan

  variables {
    api_allowed_paths = ["/v1/.*"]
  }

  expect_failures = [var.api_allowed_paths]
}

run "access_application_exists_only_for_service_auth" {
  command = plan

  assert {
    condition     = length(cloudflare_zero_trust_access_application.this) == 1
    error_message = "Only the service-auth route must create an Access application."
  }

  assert {
    condition     = contains(keys(cloudflare_zero_trust_access_application.this), "protected") && !contains(keys(cloudflare_zero_trust_access_application.this), "public")
    error_message = "The Access application must belong to the service-auth route."
  }
}

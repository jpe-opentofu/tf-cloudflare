mock_provider "cloudflare" {
  mock_data "cloudflare_zone" {
    defaults = {
      name = "example.com"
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
  account_id       = "00000000000000000000000000000001"
  zone_id          = "00000000000000000000000000000002"
  access_team_name = "example-team"
  secret_mount     = "secret"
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
    }
    protected = {
      subdomain      = "protected"
      tunnel         = "second"
      origin_service = "http://origin.example.com"
      access         = "service_auth"
      service_tokens = ["example-device"]
    }
  }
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
      }
    }
  }

  expect_failures = [var.routes]
}

run "route_requires_known_tunnel" {
  command = plan

  variables {
    routes = {
      public = {
        subdomain      = "public"
        tunnel         = "missing"
        origin_service = "http://origin.example.com"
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

  assert {
    condition     = try(cloudflare_zero_trust_tunnel_cloudflared_config.this["first"].config.ingress[0].origin_request.access, null) == null
    error_message = "The key-only route must not configure Access origin validation."
  }

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared_config.this["second"].config.ingress[0].origin_request.access.required
    error_message = "The service-auth route must require Access origin validation."
  }
}

run "firewall_scopes_to_key_only_host" {
  command = plan

  assert {
    condition     = length(cloudflare_ruleset.key_only_firewall[0].rules) == 3
    error_message = "The key-only firewall must contain three rules."
  }

  assert {
    condition     = cloudflare_ruleset.key_only_firewall[0].rules[0].enabled == false
    error_message = "The kill switch must be disabled by default."
  }

  assert {
    condition     = strcontains(cloudflare_ruleset.key_only_firewall[0].rules[1].expression, "public.example.com") && !strcontains(cloudflare_ruleset.key_only_firewall[0].rules[1].expression, "protected.example.com")
    error_message = "The path rule must match only the key-only hostname."
  }
}

run "rate_limit_counts_per_ip_and_colo" {
  command = plan

  assert {
    condition     = cloudflare_ruleset.rate_limit.rules[0].ratelimit.characteristics == tolist(["ip.src", "cf.colo.id"])
    error_message = "The rate limit must count per client IP and Cloudflare data centre."
  }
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

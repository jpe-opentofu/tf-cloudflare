# Objects outside this root that can change how a published route behaves. A failed
# check is a warning in every plan and apply and stops neither.
#
# The zone also lists Cloudflare's own managed rulesets. They act only through a
# ruleset of kind "zone", so the check looks at that kind.
check "no_unmanaged_rulesets" {
  data "cloudflare_rulesets" "zone" {
    zone_id = data.cloudflare_zone.this.id
  }

  assert {
    condition = alltrue([
      for ruleset in data.cloudflare_rulesets.zone.rulesets :
      contains(concat([cloudflare_ruleset.rate_limit.name], cloudflare_ruleset.key_only_firewall[*].name), ruleset.name)
      if ruleset.kind == "zone"
    ])
    error_message = "The zone has a ruleset that this root does not manage."
  }
}

check "no_workers_routes" {
  data "cloudflare_workers_routes" "zone" {
    zone_id = data.cloudflare_zone.this.id
  }

  assert {
    condition     = length(data.cloudflare_workers_routes.zone.result) == 0
    error_message = "The zone has a Workers route, which can answer a request before the tunnel does."
  }
}

check "no_unmanaged_tunnels" {
  data "cloudflare_zero_trust_tunnel_cloudflareds" "account" {
    account_id = data.cloudflare_zone.this.account.id
    is_deleted = false
  }

  assert {
    condition = alltrue([
      for tunnel in data.cloudflare_zero_trust_tunnel_cloudflareds.account.result :
      contains([for managed in var.tunnels : managed.name], tunnel.name)
    ])
    error_message = "The account has a tunnel that this root does not manage."
  }
}

check "bot_fight_mode_off" {
  data "cloudflare_bot_management" "zone" {
    zone_id = data.cloudflare_zone.this.id
  }

  assert {
    condition     = data.cloudflare_bot_management.zone.fight_mode == false
    error_message = "Bot Fight Mode is not reported as off; no rule can exempt API clients from it."
  }
}

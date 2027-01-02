# Cloudflare ingress state

## Purpose

This OpenTofu root manages one Cloudflare zone's published HTTP applications through Cloudflare Tunnels, DNS,
Zero Trust Access, zone firewall rules, rate limiting, and TLS settings.

## Inputs

The workspace supplies all required values; [variables.tf](variables.tf) describes each one. No input contains an environment-specific default.

## How routes map to resources

Each tunnel key creates a remotely managed tunnel, retrieves its connector token, writes the token to the configured Vault
KV v2 path, and creates a tunnel configuration. Routes are ordered by key inside each tunnel configuration, followed by a
catch-all HTTP 404 rule. Each route creates a proxied CNAME to its tunnel. Hostnames use the route subdomain and zone name
returned by Cloudflare.

## The two route kinds

A route sets `access` to `none` or `service_auth`; the input has no default. Key-only routes omit `path_regex`, while
service-auth routes provide it.

A key-only route has no Access application. The published HTTP application's own API key authenticates requests. The zone
firewall and tunnel ingress both enforce `api_allowed_paths`; tunnel ingress uses an anchored exact-match regex. Paths
start with `/` and contain only letters, digits, slashes, underscores, and hyphens. The firewall lowercases `http.host`
before host matching and requires a Bearer authorization header.

A service-auth route creates an Access application, a Service Auth policy, and one service token for each configured device
token name. Its tunnel ingress requires and validates the Access JWT at the origin.

Service tokens expire after `service_token_duration` (default `8760h`). Rotating a token is a change of the code:
set the provider's `client_secret_version` argument in `access.tf`, which has none today. The previous secret remains
valid until `previous_client_secret_expires_at`.

## Free-plan constraints

The firewall uses three custom rules when at least one key-only route exists, within the five-rule plan limit. Expressions use
no regular-expression operators. One zone rate-limit rule matches only the configured path prefix and uses a ten-second period.
The rate-limit counter is counted per client IP and Cloudflare data centre; some data centres in one location may share counters.

## Kill switch

Key-only routes are closed by default: the first firewall rule blocks every request to their hostnames. Addresses in
`kill_switch_exempt_ips` (for example `192.0.2.10` or `198.51.100.0/24`) pass that rule and still meet all others. Set
`kill_switch_enabled` to `false` to open the routes.

## Checks in every plan

`checks.tf` warns about objects that this root does not manage and that can change how a route behaves: zone rulesets,
Workers routes, tunnels in the account, and Bot Fight Mode. A warning stops neither a plan nor an apply. A login without
the matching read permission also shows as a warning.

## State sensitivity

The Cloudflare provider login is read from Vault at run time as an ephemeral value and is not stored in state.

Tunnel connector tokens are read through a data source and are therefore stored in state; treat state as a secret and
restrict access to workspace state. The `data_json_wo` write-only argument prevents a second copy in the Vault secret
resource, but does not remove the data-source result from state. Service-token client secrets are also stored in state
by the provider and are returned only through the sensitive `service_tokens` output. `data_json_wo_version` is
one number for all tunnels: increment it after a connector token was rotated, and every token is written again.

## Installation

The workspace name is tf-cloudflare. Configure TF_CLOUD_ORGANIZATION, TF_CLOUD_HOSTNAME, VAULT_ADDR, and VAULT_TOKEN in
the execution environment. Do not put credential values in configuration files.

## Usage

Plans and applies run in the workspace. `tofu init -backend=false` and `tofu test` run locally without any login.

## Adopting existing objects

Import IDs follow the provider resource documentation:

- Tunnel and tunnel configuration: account_id/tunnel_id
- DNS record: zone_id/record_id
- Access application: accounts/<account_id>/<app_id>
- Access policy: account_id/policy_id

Removing a tunnel configuration resets the remote configuration. To give up ownership without a reset, use a
[`removed` block](https://opentofu.org/docs/language/resources/syntax/#removing-resources) with `destroy = false`.

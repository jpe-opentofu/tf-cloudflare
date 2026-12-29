variable "zone_name" {
  description = "Domain name of the Cloudflare zone; its zone and account identifiers are looked up."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9-]+\\.)+[a-z]+$", var.zone_name))
    error_message = "The zone name must be a lowercase domain name such as example.com."
  }
}

variable "access_team_name" {
  description = "Cloudflare Zero Trust team name. Required as soon as a route uses service_auth."
  type        = string
  default     = null

  validation {
    condition = (
      try(length(trimspace(var.access_team_name)) > 0, false) ||
      alltrue([for route in values(var.routes) : route.access != "service_auth"])
    )
    error_message = "A service_auth route requires access_team_name."
  }
}

variable "tunnels" {
  description = "Remotely managed tunnels and their Vault KV v2 write paths."
  type = map(object({
    name        = string
    secret_path = string
  }))
}

variable "secret_mount" {
  description = "Vault KV v2 mount used for tunnel connector tokens."
  type        = string
}

variable "api_token_secret_path" {
  description = "Vault KV v2 path of the record that holds CLOUDFLARE_API_TOKEN."
  type        = string

  validation {
    condition     = length(trimspace(var.api_token_secret_path)) > 0
    error_message = "The Cloudflare API token secret path must not be empty or blank."
  }
}

variable "routes" {
  description = "Published HTTP applications routed through a tunnel."
  type = map(object({
    subdomain            = string
    tunnel               = string
    origin_service       = string
    path_regex           = optional(string)
    access               = string
    service_tokens       = optional(set(string), [])
    origin_no_tls_verify = optional(bool, false)
  }))

  validation {
    condition     = alltrue([for route in values(var.routes) : contains(keys(var.tunnels), route.tunnel)])
    error_message = "Every route must reference a key in tunnels."
  }

  validation {
    condition = length(setintersection(
      toset([for route in values(var.routes) : route.tunnel if route.access == "none"]),
      toset([for route in values(var.routes) : route.tunnel if route.access == "service_auth"])
    )) == 0
    error_message = "Key-only and service-auth routes must use separate tunnels."
  }

  validation {
    condition     = alltrue([for route in values(var.routes) : contains(["none", "service_auth"], route.access)])
    error_message = "Route access must be none or service_auth."
  }

  validation {
    condition = alltrue([
      for route in values(var.routes) :
      (route.access == "service_auth" && length(route.service_tokens) > 0) ||
      (route.access == "none" && length(route.service_tokens) == 0)
    ])
    error_message = "service_auth routes require service_tokens, and none routes must not define service_tokens."
  }

  validation {
    condition = alltrue([
      for route in values(var.routes) :
      (route.access == "none" && route.path_regex == null) ||
      (route.access == "service_auth" && route.path_regex != null)
    ])
    error_message = "Key-only routes have no path_regex, and service-auth routes have a path_regex."
  }

  validation {
    condition = alltrue([
      for route in values(var.routes) :
      length(route.subdomain) > 0 &&
      length(route.subdomain) <= 63 &&
      can(regex("^[A-Za-z0-9-]+$", route.subdomain)) &&
      !startswith(route.subdomain, "-") &&
      !endswith(route.subdomain, "-")
    ])
    error_message = "Each subdomain must be a single DNS label without dots or leading or trailing hyphens."
  }
}

variable "api_allowed_paths" {
  description = "Exact paths allowed on key-only routes."
  type        = set(string)
  default     = ["/v1/chat/completions", "/v1/responses", "/v1/completions", "/v1/embeddings", "/v1/models"]

  validation {
    condition = length(var.api_allowed_paths) > 0 && alltrue([
      for path in var.api_allowed_paths : can(regex("^/[A-Za-z0-9/_-]+$", path))
    ])
    error_message = "API allowed paths are non-empty, start with a slash, and contain only letters, digits, slashes, underscores, and hyphens."
  }
}

variable "service_token_duration" {
  description = "How long Cloudflare service tokens remain valid."
  type        = string
  default     = "8760h"
}

variable "rate_limit_path_prefix" {
  description = "Path prefix matched by the zone rate limit."
  type        = string
  default     = "/v1/"
}

variable "rate_limit_requests_per_10s" {
  description = "Requests allowed by the rate limit during each ten-second period."
  type        = number
  default     = 50
}

variable "kill_switch_enabled" {
  description = "Whether to block all key-only route traffic. Default is closed."
  type        = bool
  default     = true
  nullable    = false
}

variable "kill_switch_exempt_ips" {
  description = "Source IP addresses or CIDR ranges that pass the kill switch. All other rules still apply to them."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for cidr in [for ip in var.kill_switch_exempt_ips : strcontains(ip, "/") ? ip : "${ip}/${strcontains(ip, ":") ? 128 : 32}"] :
      try(cidrsubnet(cidr, 0, 0) == cidr && tonumber(split("/", cidr)[1]) >= (strcontains(cidr, ":") ? 56 : 24), false)
    ])
    error_message = "Exempt entries must be IP addresses or CIDR ranges in canonical form, no wider than /24 (IPv4) or /56 (IPv6)."
  }
}

variable "min_tls_version" {
  description = "Minimum TLS version for the zone."
  type        = string
  default     = "1.2"
}

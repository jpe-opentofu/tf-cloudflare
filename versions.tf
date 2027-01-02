terraform {
  required_version = ">= 1.11"

  cloud {
    workspaces {
      name = "tf-cloudflare"
    }
  }

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "= 5.30.0"
    }
    vault = {
      source  = "hashicorp/vault"
      version = "= 5.14.0"
    }
  }
}

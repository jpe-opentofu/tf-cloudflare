terraform {
  cloud {
    workspaces {
      name = "tf-cloudflare"
    }
  }
}

provider "vault" {
  skip_child_token = true
}

ephemeral "vault_kv_secret_v2" "cloudflare" {
  mount = var.secret_mount
  name  = var.api_token_secret_path
}

provider "cloudflare" {
  api_token = ephemeral.vault_kv_secret_v2.cloudflare.data.CLOUDFLARE_API_TOKEN
}

data "cloudflare_zone" "this" {
  filter = {
    name = var.zone_name
  }
}

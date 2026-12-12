terraform {
  cloud {
    workspaces {
      name = "tf-cloudflare"
    }
  }
}

provider "cloudflare" {}

provider "vault" {}

data "cloudflare_zone" "this" {
  zone_id = var.zone_id
}

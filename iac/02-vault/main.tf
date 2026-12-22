# Teaches Vault to create a new database user for the portal every hour.
# First, in another terminal:  kubectl port-forward -n vault svc/vault 8200:8200
# The portal chart must already be installed, because Vault connects to Postgres.
terraform {
  required_version = ">= 1.5"
  required_providers {
    vault = { source = "hashicorp/vault", version = "~> 4.5" }
  }
}

data "terraform_remote_state" "platform" {
  backend = "local"
  config  = { path = "${path.module}/../01-platform/terraform.tfstate" }
}

provider "vault" {
  address = "http://127.0.0.1:8200"
  token   = data.terraform_remote_state.platform.outputs.vault_root_token
}

resource "vault_mount" "database" {
  path = "database"
  type = "database"
}

resource "vault_database_secret_backend_connection" "postgres" {
  backend       = vault_mount.database.path
  name          = "portal"
  allowed_roles = ["portal-app"]
  postgresql {
    connection_url = "postgresql://{{username}}:{{password}}@postgres.portal.svc:5432/portal?sslmode=require"
    username       = "vault_admin"
    password       = data.terraform_remote_state.platform.outputs.vault_db_password
  }
}

resource "vault_database_secret_backend_role" "portal" {
  backend     = vault_mount.database.path
  name        = "portal-app"
  db_name     = vault_database_secret_backend_connection.postgres.name
  default_ttl = 3600
  max_ttl     = 7200
  creation_statements = [
    "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE portal_rw;",
  ]
  revocation_statements = ["DROP ROLE IF EXISTS \"{{name}}\";"]
}

resource "vault_policy" "portal" {
  name   = "portal"
  policy = <<-EOT
    path "database/creds/portal-app" { capabilities = ["read"] }
  EOT
}

# The portal pod proves who it is with its Kubernetes service account. No password.
resource "vault_auth_backend" "kubernetes" {
  type = "kubernetes"
}

resource "vault_kubernetes_auth_backend_config" "this" {
  backend         = vault_auth_backend.kubernetes.path
  kubernetes_host = "https://kubernetes.default.svc"
}

resource "vault_kubernetes_auth_backend_role" "portal" {
  backend                          = vault_auth_backend.kubernetes.path
  role_name                        = "portal"
  bound_service_account_names      = ["portal"]
  bound_service_account_namespaces = ["portal"]
  token_policies                   = [vault_policy.portal.name]
  token_ttl                        = 3600
}

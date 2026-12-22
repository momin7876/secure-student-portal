# Creates everything the portal needs in the cluster: namespaces, random secrets,
# certificates, Kyverno and Vault. Run:  terraform init && terraform apply
terraform {
  required_version = ">= 1.5"
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "~> 2.34" }
    helm       = { source = "hashicorp/helm", version = "~> 2.17" }
    random     = { source = "hashicorp/random", version = "~> 3.6" }
    tls        = { source = "hashicorp/tls", version = "~> 4.0" }
  }
}

variable "kube_context" {
  description = "Cluster to use. The default protects you from changing another cluster by mistake."
  type        = string
  default     = "minikube"
}

provider "kubernetes" {
  config_path    = "~/.kube/config"
  config_context = var.kube_context
}

provider "helm" {
  kubernetes {
    config_path    = "~/.kube/config"
    config_context = var.kube_context
  }
}

# ---- Namespaces ----
resource "kubernetes_namespace" "portal" {
  metadata {
    name = "portal"
    labels = {
      # Pod Security Standards, strictest level
      "pod-security.kubernetes.io/enforce" = "restricted"
      "pod-security.kubernetes.io/warn"    = "restricted"
    }
  }
}

resource "kubernetes_namespace" "policy_demo" {
  metadata { name = "policy-demo" } # no Pod Security here, so the demo shows Kyverno's message
}

# ---- Secrets: random, never typed by a person ----
locals {
  random_names = ["POSTGRES_PASSWORD", "PORTAL_DB_PASSWORD", "AUDIT_DB_PASSWORD", "VAULT_DB_PASSWORD",
  "REDIS_PASSWORD", "OIDC_CLIENT_SECRET", "KEYCLOAK_ADMIN_PASSWORD"]
  demo_users = ["STUDENT1", "STUDENT2", "FACULTY1", "ADMIN1"]
  # service => Unix names are not needed here: pods get read access through fsGroup
  services = ["portal", "audit", "postgres", "redis", "kafka", "keycloak"]
}

resource "random_password" "secret" {
  for_each = toset(local.random_names)
  length   = 40
  special  = false
}

resource "random_password" "demo" {
  for_each    = toset(local.demo_users)
  length      = 16
  special     = false
  min_upper   = 1
  min_numeric = 2
}

resource "random_bytes" "data_key" {
  length = 32 # AES-256
}

resource "random_password" "vault_root" {
  length  = 32
  special = false
}

resource "kubernetes_secret" "portal" {
  metadata {
    name      = "portal-secrets"
    namespace = kubernetes_namespace.portal.metadata[0].name
  }
  data = merge(
    { for name in local.random_names : name => random_password.secret[name].result },
    { for user in local.demo_users : "${user}_PASSWORD" => random_password.demo[user].result },
    { DATA_KEYS = "1:${random_bytes.data_key.base64}" },
  )
}

# ---- Certificates: one private CA, one certificate per service ----
resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem       = tls_private_key.ca.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 8760
  allowed_uses          = ["cert_signing", "crl_signing"]
  set_subject_key_id    = true
  subject { common_name = "Portal Lab CA" }
}

resource "tls_private_key" "service" {
  for_each    = toset(local.services)
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "service" {
  for_each        = toset(local.services)
  private_key_pem = tls_private_key.service[each.key].private_key_pem
  dns_names       = [each.key, "localhost", "${each.key}.portal.svc", "${each.key}.portal.svc.cluster.local"]
  ip_addresses    = ["127.0.0.1"]
  subject { common_name = each.key } # Kafka uses this name for its access rules
}

resource "tls_locally_signed_cert" "service" {
  for_each              = toset(local.services)
  cert_request_pem      = tls_cert_request.service[each.key].cert_request_pem
  ca_private_key_pem    = tls_private_key.ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem
  validity_period_hours = 2160
  allowed_uses          = ["digital_signature", "server_auth", "client_auth"]
}

resource "kubernetes_secret" "tls" {
  for_each = toset(local.services)
  metadata {
    name      = "tls-${each.key}"
    namespace = kubernetes_namespace.portal.metadata[0].name
  }
  data = {
    "ca.crt"  = tls_self_signed_cert.ca.cert_pem
    "tls.crt" = tls_locally_signed_cert.service[each.key].cert_pem
    "tls.key" = tls_private_key.service[each.key].private_key_pem_pkcs8
    "keystore.pem" = join("", [
      tls_private_key.service[each.key].private_key_pem_pkcs8,
      tls_locally_signed_cert.service[each.key].cert_pem,
      tls_self_signed_cert.ca.cert_pem,
    ])
  }
}

# ---- Kyverno (Policy-as-Code) ----
resource "helm_release" "kyverno" {
  name             = "kyverno"
  namespace        = "kyverno"
  create_namespace = true
  repository       = "https://kyverno.github.io/kyverno"
  chart            = "kyverno"
  version          = "3.3.4"
  timeout          = 600
}

# ---- Vault ----
# Dev mode: keeps data in memory and has no TLS. Fine for a lab, NOT for production.
resource "helm_release" "vault" {
  name             = "vault"
  namespace        = "vault"
  create_namespace = true
  repository       = "https://helm.releases.hashicorp.com"
  chart            = "vault"
  version          = "0.29.1"
  timeout          = 600

  set {
    name  = "server.dev.enabled"
    value = "true"
  }
  set {
    name  = "injector.enabled"
    value = "false"
  }
  set_sensitive {
    name  = "server.dev.devRootToken"
    value = random_password.vault_root.result
  }
}

output "demo_logins" {
  description = "Show with: terraform output -json demo_logins"
  sensitive   = true
  value       = { for user in local.demo_users : lower(user) => random_password.demo[user].result }
}

output "vault_root_token" {
  sensitive = true
  value     = random_password.vault_root.result
}

output "vault_db_password" {
  sensitive = true
  value     = random_password.secret["VAULT_DB_PASSWORD"].result
}

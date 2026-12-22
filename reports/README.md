# What was tested, and where

The files here are real output, produced on 23 December 2026 on a Linux build machine without Docker images or a Kubernetes cluster. **Replace or add to them with your own runs before submitting.**

| Part | Tested on the build machine | You still need to test |
|---|---|---|
| Portal | Yes: against real Keycloak 26, PostgreSQL and Redis, all with TLS 1.3 | In containers |
| Events to audit log | Yes: with a **simulated** Kafka, no TLS or access rules | Real Kafka with certificates and ACLs |
| Unit tests, Bandit, pip-audit, memory lab | Yes | - |
| Kubernetes files | Format check (kubeconform) and Kyverno rules | Real deployment |
| Compose, Prometheus, pipeline files | Syntax check | Real run |
| Terraform | Formatting and syntax only | `terraform init` and `apply` |
| Vault | The portal's code, with a stand-in server | Real Vault |
| Falco, Grafana, Loki, QRadar | No | Everything |
| CodeQL, SonarQube, Trivy, ZAP, kube-bench | No | Run them, save results here |

# Secure Student Records Portal

CYC386 Secure Software Design & Development, Final Lab Project, Fall 2026
**Amtul Momin (FA23-BCT-007)**. Individual project, so all roles (developer, analyst, DevSecOps, red/blue team) are mine.

A small portal for grades, with security built in at every stage: threat model, secure code, hardened containers, Kubernetes policies, Terraform, a CI pipeline, monitoring and AI alerts.

![Architecture](docs/diagrams/03-kubernetes-architecture.png)

## A. Run it with Docker Compose (start here)
```
python scripts/check_tools.py
python scripts/init_env.py
docker compose up -d --build
docker compose ps -a
```
The first start takes several minutes. Then open **https://localhost:8443**. The browser warns about the certificate because our own CA signed it: choose Advanced > Continue. Do the same once for https://localhost:8444. The logins are at the bottom of `.env`.

Test it:
```
pip install requests pytest
python scripts/live_checks.py
docker compose exec audit python verify_chain.py
```
Extras:
```
docker compose --profile monitoring up -d                # Grafana: http://localhost:3000 (admin, GRAFANA_PASSWORD)
docker compose --profile lab up -d --build binlab        # http://localhost:5001
```
Stop: `docker compose --profile monitoring --profile lab stop`. Stop and delete all data: use `down -v` instead of `stop`.

## B. Run it on Kubernetes
Stop Compose first, because both use ports 8443 and 8444 and a lot of memory.
```
minikube start --cni=calico --memory=6144 --cpus=4
cd iac/01-platform
terraform init
terraform apply
terraform output -json demo_logins
cd ../..

docker compose build portal audit
minikube image load student-portal:1.0.0
minikube image load student-audit:1.0.0

kubectl apply -f k8s/policies/policies.yaml
helm upgrade --install portal k8s/chart -n portal
kubectl get pods -n portal -w
```
When all pods are Running, open two terminals:
```
kubectl port-forward -n portal svc/portal 8443:8443
kubectl port-forward -n portal svc/keycloak 8444:8444
```
Then:
```
python scripts/live_checks.py --k8s
kubectl apply -f k8s/tests/bad-pod.yaml                  # Kyverno must refuse this
```

**Vault (1-hour database users):** in another terminal run `kubectl port-forward -n vault svc/vault 8200:8200`, then
```
cd iac/02-vault
terraform init
terraform apply
cd ../..
helm upgrade portal k8s/chart -n portal --set vaultAddr=http://vault.vault.svc:8200
```
**Falco:**
```
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco -n falco --create-namespace -f monitor/falco/values.yaml
kubectl logs -n falco -l app.kubernetes.io/name=falco -f
```
**CIS benchmark:**
```
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
kubectl logs job/kube-bench > reports/kube-bench.txt
```

## Folders
| Folder | Content |
|---|---|
| `docs` | SRD, threat model, architecture, framework mapping, demo runbook, report draft |
| `src` | `portal`, `audit` (with the AI model), `binlab`, `tests` |
| `docker`, `compose.yaml` | Dockerfiles and the local setup |
| `k8s` | Helm chart, Kyverno policies, test pods. `k8s/chart/files` is shared with Compose |
| `iac` | Terraform: `01-platform`, `02-vault` |
| `ci`, `.github` | Pipeline settings and the pipeline |
| `monitor` | Prometheus, Grafana, Loki, Falco, QRadar |
| `reports` | Test results |

## If something fails
| Problem | Try |
|---|---|
| A container restarts | `docker compose logs <name> --tail 50` |
| "exec format" or `\r` errors | Windows changed line endings. Unzip again, and do not edit `.sh` files in Notepad |
| Login page error right after start | Wait 30 seconds. Keycloak starts slowest |
| Port already in use | Stop the other program, or stop Compose before Kubernetes |
| Kafka or Keycloak killed | Give Docker 6 GB of memory or more |
| Pods pending in Minikube | `kubectl describe pod -n portal <name>` |

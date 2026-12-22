# Demo runbook (about 12 minutes)

**Before:** everything running 15 minutes early, logins from `.env` or `terraform output -json demo_logins` on paper, terminal font large, backup video ready.

| # | Red Team: attack | Blue Team: what to show | Say this |
|---|---|---|---|
| 1 | Log in as student1, open `/records/3` | 403 page | "The server checks the owner on every request, not just the menu." |
| 2 | `python scripts/live_checks.py` | 17 lines of PASS | "Each line is an attack and the defence that stops it. Forged tokens fail the signature check." |
| 3 | Log in as admin1 | Security events page shows those attacks, some marked high | "Portal to Kafka to the audit service. Clear rules first, then the AI model." |
| 4 | As database admin, edit one audit row | `verify_chain.py` prints TAMPERED | "Each row contains the hash of the one before." |
| 5 | Memory lab: 200 letters as the name | Vulnerable crashes, hardened refuses | "Same input. We fixed the code and turned on compiler protections." |
| 6 | `kubectl apply -f k8s/tests/bad-pod.yaml` | Kyverno refuses with 5 reasons | "Policy-as-Code: the cluster itself says no." |
| 7 | `kubectl exec -it -n portal deploy/portal -- sh` | Falco alert | "Even an allowed admin action is noticed." |
| 8 | - | Grafana, then the GitHub Actions page | "Every push is tested again." |

Run the whole demo on Kubernetes, because steps 6 and 7 need it. Then step 2 is `python scripts/live_checks.py --k8s`. The memory lab (step 5) and it can run together. If Kubernetes fails on the day, do steps 1 to 5 with Docker Compose and show the video for 6 and 7. Grafana (step 8) belongs to the Compose setup, so use screenshots or the video.

Commands for step 4 on Kubernetes:
```
kubectl exec -n portal deploy/audit -- python verify_chain.py
kubectl exec -n portal postgres-0 -- psql -U postgres -d portal -c "UPDATE audit_log SET username='nobody' WHERE id=3"
kubectl exec -n portal deploy/audit -- python verify_chain.py
```

Commands for step 4 with Docker Compose:
```
docker compose exec audit python verify_chain.py
docker compose exec postgres psql -U postgres -d portal -c "UPDATE audit_log SET username='nobody' WHERE id=3"
docker compose exec audit python verify_chain.py
```
The chain stays broken afterwards. To reset Compose: `docker compose down -v`, then start again.

## Questions you may be asked
1. **Why Keycloak and not your own login?** Login code is easy to get wrong. Keycloak is tested and gives lockout, OIDC and roles.
2. **Authentication or authorization?** Authentication is who you are (Keycloak). Authorization is what you may do (`need_role`, `visible_record`).
3. **Why is `alg: none` dangerous?** It tells the server not to check a signature. We accept only RS256.
4. **Why GCM mode?** It also detects changes. We bind each remark to its record id, so it cannot be copied to another record.
5. **How does key rotation work?** Add key 2 to `DATA_KEYS`. New data uses key 2, old data still opens with key 1, and `flask rotate-keys` re-encrypts it.
6. **Pod Security or Kyverno?** Pod Security has fixed levels. Kyverno lets us write our own rules, such as image versions and limits.
7. **How was the AI trained?** On synthetic data, because there is no real traffic. An Isolation Forest finds points that are easy to separate from normal ones. Real results would be weaker.
8. **What is Zero Trust here?** The internal network gives no rights. Each call needs a certificate, password or token.
9. **What is missing?** Two-factor login, production Vault, more than one copy of each service, and a live QRadar server unless you connect one.

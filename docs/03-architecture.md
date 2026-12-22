# Secure Architecture

![Architecture](diagrams/03-kubernetes-architecture.png)

## Services
| Service | Job | Main protection |
|---|---|---|
| portal | Web pages and API | Role and owner checks, TLS 1.3 |
| keycloak | Login, roles, tokens | Lockout, PKCE |
| redis | Sessions | TLS, password, encrypted values, nothing on disk |
| postgres | Records, history, audit log | Each service has its own limited user |
| kafka | Carries security events | Client certificates and ACLs |
| audit | Checks events, AI, stores, alerts | Can add log rows but not change them |

## Why Kafka?
The portal can record an event without waiting for the audit service. If the audit service stops, events wait in Kafka. A hacked portal can only *add* events. It cannot read or delete them.

## Zero Trust (NIST SP 800-207)
| Idea | In this project |
|---|---|
| Never trust the network | TLS inside the cluster, default-deny network policies |
| Check every request | `need_role` runs each time, token signature checked each time |
| Least privilege | Separate database users, Kafka ACLs, no service account tokens except the portal's |
| Assume a breach | Read-only containers, Falco, AI alerts, hash chain |

## Defence in depth: SQL injection as an example
1. Parameters stop it. 2. If that failed, the database user cannot delete anything. 3. Remarks are still encrypted. 4. The network blocks sending data out. 5. The event is logged and scored.

## Security models
- **Clark-Wilson (integrity):** grades change only through `update_record`, which writes the history in the same transaction. Admins cannot edit.
- **Bell-LaPadula (confidentiality), in part:** students cannot read records above their clearance ("no read up"). The "no write down" rule is not enforced.

## SABSA
| Layer | Question | Answer here |
|---|---|---|
| Contextual | What does the business need? | Correct grades, private data, proof of who changed what |
| Conceptual | What is the strategy? | Zero Trust and defence in depth |
| Logical | Which services? | Login, access control, encryption, audit |
| Physical | Which mechanisms? | OIDC, JWT, AES-256-GCM, TLS 1.3, hash chain |
| Component | Which products? | Keycloak, Redis, Kafka, Vault, Kyverno, Falco |
| Operational | How is it run? | Pipeline gates, Grafana, QRadar, key rotation |

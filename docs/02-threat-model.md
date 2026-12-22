# Threat Model

Method: STRIDE on the data flow diagram, risk = likelihood (1-5) x impact (1-5), with MITRE ATT&CK techniques.

Diagrams (open the `.drawio` files in draw.io):

![Context](diagrams/01-context-dfd.png)
![Level 1](diagrams/02-level1-dfd-threats.png)
![Attack tree](diagrams/04-attack-tree.png)

## Threats
| ID | Threat | STRIDE | ATT&CK | L | I | Risk before | Defence | Risk after |
|---|---|---|---|---|---|---|---|---|
| T1 | Guessing a password | Spoofing | T1110 | 4 | 4 | 16 High | Lockout, password policy, alert | 6 |
| T2 | Forged or changed token | Spoofing, Elevation | T1550.001 | 3 | 5 | 15 High | RS256 only, issuer, audience, expiry | 5 |
| T3 | Stolen session cookie | Spoofing | T1539 | 3 | 4 | 12 Medium | HttpOnly, Secure, short life, server logout | 6 |
| T4 | XSS or CSRF | Tampering, Elevation | T1190 | 3 | 4 | 12 Medium | Escaping, CSP, CSRF token | 4 |
| T5 | SQL injection | Tampering, Info disclosure | T1190 | 4 | 5 | 20 Critical | Parameters, least privilege user | 5 |
| T6 | Opening another student's record | Info disclosure | T1190 | 4 | 4 | 16 High | Owner check on every request | 4 |
| T7 | Changing grades without permission | Tampering | T1565 | 3 | 5 | 15 High | Roles, history in same transaction, AI alert | 5 |
| T8 | Reading or faking internal traffic | Tampering, Info disclosure | T1557 | 2 | 4 | 8 Medium | TLS 1.3, client certificates, Kafka ACLs | 4 |
| T9 | Deleting or editing the audit log | Repudiation | T1070 | 2 | 5 | 10 Medium | Insert-only user, hash chain | 5 |
| T10 | Flooding the portal | Denial of service | T1499 | 4 | 3 | 12 Medium | Rate limit, resource limits | 6 |
| T11 | Stolen database or secrets | Info disclosure | T1552 | 2 | 5 | 10 Medium | Field encryption, Vault, no secrets in Git | 5 |
| T12 | Breaking out of a container | Elevation | T1611 | 2 | 5 | 10 Medium | No root, no capabilities, Kyverno, Falco | 5 |
| T13 | Memory bug reached through the web | Tampering, Elevation | T1190 | 3 | 5 | 15 High | Bounds checks, compiler protections | 5 |
| T14 | Unsafe library or image | Tampering | T1195 | 3 | 4 | 12 Medium | pip-audit, Trivy, fixed versions | 6 |

## Risk matrix before defences
| Likelihood \ Impact | 3 | 4 | 5 |
|---|---|---|---|
| **4** | T10 | T1, T6 | **T5** |
| **3** | | T3, T4, T14 | T2, T7, T13 |
| **2** | | T8 | T9, T11, T12 |

Critical 20 or more, High 15-19, Medium 8-14, Low below 8.

## Risks that remain
- Faculty can still be tricked into giving away a password. Two-factor login would reduce this and is not built.
- Someone with full database admin rights could rebuild the whole hash chain. Sending events to QRadar gives a second copy.
- Vault runs in dev mode, and Kafka, Redis and Postgres have one copy each.

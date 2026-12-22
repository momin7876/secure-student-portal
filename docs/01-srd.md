# Security Requirements Document (SRD)

**System:** Student Records Portal. Students see their grades, faculty change them, admins watch security events.
**Standard:** OWASP ASVS 5.0, target Level 2, because the data is personal and grades must be correct.

## Assets and what matters most
| Asset | Confidentiality | Integrity | Availability |
|---|---|---|---|
| Grades | High | **Critical** | Medium |
| Faculty remarks | High | High | Low |
| Passwords, tokens, sessions | **Critical** | Critical | Medium |
| Audit log | Medium | **Critical** | Medium |

## Who may do what
| | Own record | All records | Change grades | Security events |
|---|---|---|---|---|
| Student | read | no | no | no |
| Faculty | - | read | yes | no |
| Admin | no | no | **no** | read |

Admins cannot change grades. This is separation of duties (Clark-Wilson).

## Requirements
| ID | Requirement | ASVS chapter | Threat | Where it is done | How it is checked |
|---|---|---|---|---|---|
| SR-01 | Log in through OpenID Connect with PKCE. The portal never sees passwords | V6, V10 | T1 | `app.py` login, `realm.json` | live check |
| SR-02 | Lock an account after 5 wrong passwords | V6 | T1 | `realm.json` | demo |
| SR-03 | Accept only RS256 tokens with the right issuer, audience and expiry | V9 | T2 | `tokens.py` | unit + live |
| SR-04 | Sessions: random id, encrypted, 30 minutes, deleted at logout | V7 | T3 | `sessions.py` | live check |
| SR-05 | Every request checks role and record owner | V8 | T6, T7 | `need_role`, `visible_record` | live check |
| SR-06 | All SQL uses parameters | V1 | T5 | `db.py` | live, CodeQL |
| SR-07 | Escape output, and set a strict Content Security Policy | V1, V3 | T4 | templates, `app.py` | live, ZAP |
| SR-08 | Every form needs a CSRF token | V3 | T4 | `app.py` start() | live check |
| SR-09 | Validate input against allowed values | V2 | T5 | `app.py`, `service.py` | unit + live |
| SR-10 | Limit request rate | V2, V4 | T10 | Flask-Limiter | live check |
| SR-11 | TLS 1.3 to users and between services | V12 | T8 | all services | live check |
| SR-12 | Encrypt remarks with AES-256-GCM, with key rotation | V11, V14 | T11 | `crypto.py` | unit test |
| SR-13 | No secrets in code. Short-lived database users | V13 | T11 | Terraform, Vault | review |
| SR-14 | Tamper-evident audit log | V16 | T9 | `service.py` | `verify_chain.py` |
| SR-15 | Containers: no root, no capabilities, limits | V13 | T12 | Dockerfiles, Kyverno | Kyverno, kube-bench |
| SR-16 | Native code checks length, format and range | V15 | T13 | `hardened.c` | `check.py` |
| SR-17 | The portal never fetches a URL given by a user (removes SSRF) | V1 | - | by design, plus egress policy | review |

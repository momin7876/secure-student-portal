# Framework Mapping

This shows which control supports which framework. It is a student self-assessment, not a certification.

| Control in this project | NIST CSF 2.0 | OWASP ASVS 5.0 | ISO/IEC 27001:2022 Annex A | CSA CCM v4 | CIS |
|---|---|---|---|---|---|
| Threat model and risk matrix | ID.RA | V15 | A.5.7, A.8.25 | GRC, TVM | - |
| Login, roles, owner checks | PR.AA | V6, V8, V10 | A.5.15, A.8.3, A.8.5 | IAM | K8s 5.1 |
| Token checks | PR.AA | V9 | A.8.5 | IAM | - |
| Encryption and key rotation | PR.DS | V11, V14 | A.8.24 | CEK, DSP | - |
| TLS 1.3 everywhere | PR.DS | V12 | A.8.20, A.8.24 | CEK, IVS | - |
| Secure coding, memory lab | PR.PS | V1, V2, V15 | A.8.28 | AIS | - |
| Pipeline and scanners | PR.PS, ID.RA | V15 | A.8.8, A.8.29 | TVM, CCC | - |
| Hardened containers | PR.PS | V13 | A.8.9 | IVS | Docker 4, 5 |
| Kyverno, Pod Security, network policies | PR.IR, PR.PS | V13 | A.8.9, A.8.22 | IVS | K8s 5.2, 5.3 |
| Terraform and Vault | PR.AA, PR.PS | V13 | A.5.17, A.8.9 | CEK, CCC | K8s 5.4 |
| Audit log, Grafana, Falco | DE.CM | V16 | A.8.15, A.8.16 | LOG | - |
| AI and QRadar rules | DE.AE, RS.MA | V16 | A.5.25, A.8.16 | LOG, SEF | - |
| Roles and policies written down | GV | - | A.5.1, A.5.2 | GRC | - |

**ISO/IEC 27034:** each requirement in the SRD acts as an Application Security Control: it has a purpose, a place in the code and a way to check it.

**MITRE ATT&CK:** see the threat table in `02-threat-model.md`.

## Accepted exceptions
| Rule | Exception | Reason | What limits the risk |
|---|---|---|---|
| Read-only filesystem | Kafka, Keycloak | They write to their own folders at start | No root, no capabilities, network policy |
| TLS everywhere | Vault | Dev mode has no TLS | Lab only, inside the cluster |
| OPA Gatekeeper | Not used | Kyverno does the same job | - |

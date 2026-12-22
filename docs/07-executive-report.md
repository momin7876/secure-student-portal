# Executive Report (draft - complete the parts marked TODO)

**Project:** Secure Student Records Portal | **Course:** CYC386, Fall 2026 | **By:** Amtul Momin, FA23-BCT-007

## Summary
The portal lets faculty record grades and students read them. The main risk is a grade being changed or read by the wrong person. We found 14 threats, built a defence for each, and tested the main ones by attacking the running system.

## Results
| Test | Result | Evidence |
|---|---|---|
| Live attack tests | 17 of 17 passed on the build machine. TODO: your own run | `reports/live_security_checks.md` |
| Unit tests | All passed | `reports/unit_tests.txt` |
| Bandit, pip-audit | See files | `reports/bandit.txt`, `reports/pip_audit.txt` |
| Kyverno | All pods pass, bad pod refused | `reports/kyverno.txt` |
| CodeQL, SonarQube, Trivy, ZAP | TODO: from GitHub Actions | |
| kube-bench | TODO | |
| Falco alert | TODO: screenshot | |

## NIST CSF 2.0 view
| Function | State |
|---|---|
| Govern | Roles and requirements written (SRD) |
| Identify | Threat model and risk matrix |
| Protect | Login, encryption, hardened containers, policies |
| Detect | Audit service, AI, Prometheus, Falco |
| Respond | Alerts and QRadar rules. No automatic response |
| Recover | Rebuild from code with Terraform and Helm. No database backup yet |

## Limitations
Single copy of each service, Vault in dev mode, synthetic AI training data, no two-factor login, Kafka checks events in the audit service instead of a Schema Registry, OPA not used (Kyverno instead). TODO: QRadar status.

## AI assistance
TODO: keep this honest and match your course rules. Claude (Anthropic) helped write and test the code, diagrams and documents. I deployed, reviewed and tested the system myself.

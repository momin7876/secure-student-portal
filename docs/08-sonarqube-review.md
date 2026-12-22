# SonarQube review

First scan (commit 44f3ffb): 40 issues. SonarQube counts 19 of them under two headings, so its page showed 28 security, 12 reliability and 19 maintainability. Security rating D. The full list is in `reports/sonar_before.csv`.

## Fixed (21)
| Finding | Count | Why it matters | Change |
|---|---|---|---|
| No storage request or limit | 14 | One container could fill the node's disk and stop the others | `ephemeral-storage` set for all 7 workloads |
| GitHub Action not fixed to a commit | 1 | A tag can be moved to malicious code (supply chain, T1195) | All actions use a full commit id |
| Packages without fixed versions, setup scripts allowed | 4 | A new or fake package version could run code in the pipeline | Fixed versions, ready-built packages only |
| Slow regular expression | 1 | Certain text could make it very slow | Replaced with two simple steps |
| Possible use of an empty value | 1 | SonarQube could not see that `abort` stops the function | Made explicit with `return` |

## Also changed (1)
World-writable folder for the ZAP report (`chmod 777`). The folder now belongs to the ZAP user only.

## Accepted, with reasons (18)
| Finding | Count | Reason |
|---|---|---|
| Problems in `k8s/tests/bad-pod.yaml` | 6 | Deliberate. This pod exists to be refused by Kyverno |
| "Credentials" in `init.sh` | 3 | False alarm. `:'portal_pw'` is a variable; the password comes from a Kubernetes secret |
| File path from the command line (`gen_certs.py`, `model.py`) | 4 | Only a developer runs these. No user input reaches them |
| CSRF "disabled" in the portal | 1 | False alarm. The portal has its own check in `start()`, tested in `live_checks.py` |
| CSRF and command argument in `binlab/web.py` | 2 | Deliberate lab. Local only, no login, no shell used |
| No certificate check in `live_checks.py` | 1 | The test tool talks only to localhost, with our own lab CA. Services do check certificates |
| `/dev/shm` in `gunicorn.conf.py` | 1 | Private to the container. gunicorn makes a random file name |

The C files are scanned by CodeQL, not by SonarQube in the pipeline.

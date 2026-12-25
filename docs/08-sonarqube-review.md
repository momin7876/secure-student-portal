# SonarQube review

First scan (commit 44f3ffb): 40 issues. SonarQube counts 19 of them under two headings, so its page showed 28 security, 12 reliability and 19 maintainability. Security rating D. The full list is in `reports/sonar_before.csv`.

After the fixes (commit 54570c3) 19 issues were left: 21 resolved, no new ones. See `reports/sonar_after.csv`.

## Resolved (21)
| Finding | Count | Why it matters | Change |
|---|---|---|---|
| No storage request or limit | 14 | One container could fill the node's disk and stop the others | `ephemeral-storage` set for all 7 workloads |
| GitHub Action not fixed to a commit | 1 | A tag can be moved to malicious code (supply chain, T1195) | All actions use a full commit id |
| Packages without fixed versions, setup scripts allowed | 3 | A new or fake package version could run code in the pipeline | Fixed versions, ready-built packages only |
| Slow regular expression | 1 | Certain text could make it very slow | Replaced with two simple steps |
| Possible use of an empty value | 1 | SonarQube could not see that `abort` stops the function | Made explicit with `return` |
| World-writable folder for the ZAP report | 1 | Other users could change the report | The folder belongs to the ZAP user only |

## Accepted, with reasons (19)
| Finding | Count | Reason |
|---|---|---|
| Problems in `k8s/tests/bad-pod.yaml` | 6 | Deliberate. This pod exists to be refused by Kyverno |
| "Credentials" in `init.sh` | 3 | False alarm. `:'portal_pw'` is a variable; the password comes from a Kubernetes secret |
| File path from the command line (`gen_certs.py`, `model.py`) | 4 | Only a developer runs these. No user input reaches them |
| CSRF "disabled" in the portal | 1 | False alarm. The portal has its own check in `start()`, tested in `live_checks.py` |
| CSRF and command argument in `binlab/web.py` | 2 | Deliberate lab. Local only, no login, no shell used |
| No certificate check in `live_checks.py` | 1 | The test tool talks only to localhost, with our own lab CA. Services do check certificates |
| `/dev/shm` in `gunicorn.conf.py` | 1 | Private to the container. gunicorn makes a random file name |
| Indirect packages not locked in the pipeline | 1 | Direct packages have fixed versions and pip-audit checks them on every run. A full lock file is future work |

## CodeQL
The C files are scanned by CodeQL, not by SonarQube in the pipeline. CodeQL did **not** report the bugs in `vulnerable.c`, probably because it trusts command-line input by default. AddressSanitizer found the stack overflow and UndefinedBehaviorSanitizer the integer overflow when the program ran. This shows why one scanner is not enough.

CodeQL reported one alert, log injection in `events.py`. It is a false alarm: `json.dumps` escapes line breaks.

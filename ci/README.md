# CI/CD

The pipeline file is `.github/workflows/devsecops.yml`. GitHub only runs workflows from that folder, so it cannot live here. This folder holds its settings.

| Gate | Tool | Fails the build when |
|---|---|---|
| Unit tests | pytest | any test fails |
| SAST | Bandit, CodeQL, SonarQube | Bandit finds medium or higher. CodeQL and SonarQube results appear on their own pages |
| Dependencies | pip-audit | a package has a known vulnerability |
| Containers | Trivy | an image has a fixable critical vulnerability |
| Live attack tests | `scripts/live_checks.py` | any defence does not work |
| DAST | OWASP ZAP | a rule in `zap-rules.tsv` marked FAIL is found |

**SonarQube Cloud:** log in at sonarcloud.io with GitHub, import the repository, turn off "Automatic Analysis", put the organization and project key in `sonar-project.properties`, and save the token in GitHub as the secret `SONAR_TOKEN`. Without the token this step is skipped.

**CodeQL** is free on public repositories.

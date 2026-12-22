# IBM QRadar

Status: the log format and sender are built and unit tested. The rules below have **not** been run on a QRadar server unless you do so and add screenshots.

## Connect
1. In QRadar: Admin > Log Sources > Add. Type **Universal LEEF**, protocol **Syslog**, identifier `portal`.
2. Docker Compose: add `QRADAR_HOST=<address>` to `.env`, and run `docker compose up -d audit`. The `backend` network has no way out, so also add `edge` to the audit service's networks.
3. Kubernetes: `helm upgrade ... --set qradarHost=<address>`, plus a network policy that lets `audit` reach TCP 514.
4. Falco: turn on `falcosidekick` in `monitor/falco/values.yaml`.

## Example event (LEEF 2.0)
```
<134>1 2026-12-26T09:00:00+00:00 portal audit - - - LEEF:2.0|COMSATS|StudentPortal|1.0|access|^|devTime=2026-12-26T09:00:00+00:00^usrName=student1^src=10.0.0.5^sev=5^action=denied^reason=record 3 belongs to someone else
```

## Rules (Offenses > Rules > Actions > New Event Rule)
| Name | Condition | Response | ATT&CK |
|---|---|---|---|
| Portal: guessing | 10 events with `action=denied` from the same source IP in 5 minutes | Offense, severity 7 | T1110 |
| Portal: record probing | 5 `access` events with `action=denied` from the same username in 5 minutes | Offense, severity 6 | T1190 |
| Portal: AI alert | `sev` is 8 or higher | Offense, severity 8 | T1078 |
| Portal: login then mass change | `login`, then more than 10 `grade_change` by the same username in 10 minutes | Offense, severity 9 | T1565 |
| Falco: shell in container | Falco rule name is "Shell in portal namespace" | Offense, severity 9 | T1609 |

## Search (AQL)
```sql
SELECT DATEFORMAT(devicetime,'HH:mm:ss') AS time, username, sourceip, "reason"
FROM events
WHERE LOGSOURCENAME(logsourceid) ILIKE '%portal%' AND "action" = 'denied'
ORDER BY devicetime DESC LAST 1 HOURS
```
`action` and `reason` must first be added as custom event properties.

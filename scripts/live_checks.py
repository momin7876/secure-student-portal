"""Security tests against YOUR running portal. Shows attack -> expected defence.

    pip install requests
    python scripts/live_checks.py            when running with Docker Compose
    python scripts/live_checks.py --k8s      when running on Kubernetes (port-forwards open)

It only talks to localhost, reads the demo passwords from .env, and writes
reports/live_security_checks.md. Wait one minute before running it again,
because it finishes by triggering the rate limit on purpose.
"""
import base64
import html
import json
import re
import socket
import subprocess
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
import urllib3

urllib3.disable_warnings()  # the lab certificate is signed by our own CA
ROOT = Path(__file__).resolve().parent.parent
WEB, KC = "https://localhost:8443", "https://localhost:8444/realms/portal"
if "--k8s" in sys.argv:
    logins = subprocess.run(["terraform", f"-chdir={ROOT / 'iac' / '01-platform'}", "output", "-json", "demo_logins"],
                            capture_output=True, text=True, check=True).stdout
    ENV = {f"{user.upper()}_PASSWORD": password for user, password in json.loads(logins).items()}
else:
    ENV = dict(line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines()
               if "=" in line and not line.startswith("#"))
results = []


def check(name, defence, passed, seen):
    results.append((name, defence, bool(passed), str(seen)))
    print(("PASS  " if passed else "FAIL  ") + f"{name}: {seen}")


def new():
    session = requests.Session()
    session.verify = False
    session.trust_env = False
    return session


def login(user):
    """The same steps a browser does: portal -> Keycloak form -> portal."""
    s = new()
    page = s.get(WEB + "/login")
    tag = next((t for t in re.findall(r"<form[^>]*>", page.text) if 'id="kc-form-login"' in t), "")
    form = re.search(r'action="([^"]+)"', tag)
    if not form:
        sys.exit(f"Login page not found (HTTP {page.status_code}). Wait one minute and try again.")
    done = s.post(html.unescape(form.group(1)),
                  data={"username": user, "password": ENV[f"{user.upper()}_PASSWORD"]})
    if done.status_code != 200 or user not in done.text:
        sys.exit(f"Login failed for {user}: HTTP {done.status_code}")
    return s


def api_token(user):
    reply = new().post(KC + "/protocol/openid-connect/token",
                       data={"grant_type": "password", "client_id": "api-tester", "username": user,
                             "password": ENV[f"{user.upper()}_PASSWORD"]})
    reply.raise_for_status()
    return reply.json()["access_token"]


def api(path, token=None):
    return new().get(WEB + path, headers={"Authorization": f"Bearer {token}"} if token else {})


def b64(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def csrf(page):
    return re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)


def tls_refused(version):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    try:
        with socket.create_connection(("localhost", 8443), 5) as raw, context.wrap_socket(raw):
            return False
    except (ssl.SSLError, ConnectionError):
        return True


def main():
    check("Connect with old TLS 1.2", "Only TLS 1.3 is allowed", tls_refused(ssl.TLSVersion.TLSv1_2)
          and not tls_refused(ssl.TLSVersion.TLSv1_3), "1.2 refused, 1.3 accepted")
    headers = new().get(WEB + "/").headers
    wanted = ["Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options"]
    check("Look for missing security headers", "Headers on every page", all(h in headers for h in wanted),
          f"{sum(h in headers for h in wanted)} of {len(wanted)} present")
    r = new().get(WEB + "/records", allow_redirects=False)
    check("Open records without login", "Redirect to login", r.status_code == 302 and "/login" in r.headers["Location"], r.status_code)

    r = api("/api/v1/records")
    check("Call API with no token", "401", r.status_code == 401, r.status_code)
    token = api_token("student1")
    r = api("/api/v1/records", token)
    own = r.json().get("records", [])
    check("Call API with a valid token (normal use)", "200, own records only",
          r.status_code == 200 and own and all(x["student_username"] == "student1" for x in own), f"{r.status_code}, {len(own)} own records")
    head, body, sig = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims["roles"] = ["faculty"]
    r = api("/api/v1/records", f"{head}.{b64(claims)}.{sig}")
    check("Change role to faculty inside the JWT", "Signature check fails, 401", r.status_code == 401, r.status_code)
    r = api("/api/v1/records", f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(claims)}.")
    check("Send unsigned JWT (alg none)", "Only RS256 accepted, 401", r.status_code == 401, r.status_code)
    r = api("/api/v1/records/3", token)
    check("Student opens another student's record (IDOR)", "Ownership check, 403", r.status_code == 403, r.status_code)
    r = new().get(WEB + "/api/v1/records", params={"q": "' OR '1'='1"}, headers={"Authorization": f"Bearer {token}"})
    check("SQL injection in search", "Parameterised query, no extra rows",
          r.status_code == 200 and r.json()["records"] == [], f"{r.status_code}, {len(r.json().get('records', []))} rows")

    student = login("student1")
    page = student.get(WEB + "/records/1")
    r = student.post(WEB + "/records/1", data={"csrf_token": csrf(page), "grade": "A", "remarks": "x"})
    check("Student changes own grade", "Role check, 403", r.status_code == 403, r.status_code)

    faculty = login("faculty1")
    page = faculty.get(WEB + "/records/1")
    r = faculty.post(WEB + "/records/1", data={"grade": "F", "remarks": "x"})
    check("Forged form without CSRF token", "400", r.status_code == 400, r.status_code)
    r = faculty.post(WEB + "/records/1", data={"csrf_token": csrf(page), "grade": "A+++", "remarks": "x"})
    check("Invalid grade value", "Allow-list validation, 400", r.status_code == 400, r.status_code)
    r = faculty.post(WEB + "/records/1", data={"csrf_token": csrf(page), "grade": "B+", "remarks": "<script>alert(1)</script>"})
    check("Stored XSS in remarks", "Shown as text, not run",
          r.status_code == 200 and "<script>alert" not in r.text and "&lt;script&gt;" in r.text, "escaped")
    r = faculty.post(WEB + "/records/1", data={"csrf_token": csrf(r), "grade": "B+", "remarks": "Good progress"})
    check("Faculty edits a record (normal use)", "Saved", r.status_code == 200 and "Good progress" in r.text, r.status_code)

    admin = login("admin1")
    page = admin.get(WEB + "/security")
    r = admin.post(WEB + "/records/1", data={"csrf_token": csrf(page), "grade": "A", "remarks": "x"})
    check("Admin changes a grade", "Separation of duties, 403", page.status_code == 200 and r.status_code == 403, r.status_code)

    cookie = faculty.cookies.get("__Host-session")
    faculty.post(WEB + "/logout", data={"csrf_token": csrf(faculty.get(WEB + "/records/1"))})
    old = new().get(WEB + "/records", headers={"Cookie": f"__Host-session={cookie}"}, allow_redirects=False)
    check("Reuse a stolen cookie after logout", "Session deleted on server, redirect to login", old.status_code == 302, old.status_code)

    s, codes = new(), []
    for _ in range(150):
        codes.append(s.get(WEB + "/api/v1/records").status_code)
        if codes[-1] == 429:
            break
    check("Flood the API", "Rate limit, 429", codes[-1] == 429, f"429 after {len(codes)} requests")

    passed = sum(r[2] for r in results)
    lines = ["# Live security checks", "", f"Run at {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC against {WEB}. "
             f"**{passed} of {len(results)} passed.**", "", "| Attack or action | Expected defence | Result | Seen |", "|---|---|---|---|"]
    lines += [f"| {n} | {d} | {'PASS' if p else 'FAIL'} | {seen} |" for n, d, p, seen in results]
    (ROOT / "reports" / "live_security_checks.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{passed} of {len(results)} passed. Report: reports/live_security_checks.md")
    sys.exit(passed != len(results))


main()

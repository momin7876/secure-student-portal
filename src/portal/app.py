"""Secure Student Records Portal.

Roles   student - reads only their own records
        faculty - reads all records and changes grades
        admin   - reads security events, but can NOT change grades (separation of duties)
"""
import hmac
import secrets
import ssl
import time
from functools import wraps

import redis
from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.flask_client import OAuth
from flask import (Flask, abort, g, jsonify, redirect, render_template, request,
                   session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from prometheus_client import Counter, Histogram

from config import Config
from crypto import FieldCipher
from db import Database
from events import EventSender
from sessions import RedisSessions
from tokens import InvalidToken, TokenVerifier

ROLES = ("student", "faculty", "admin")
GRADES = ("A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D+", "D", "F", "I")
REQUESTS = Counter("portal_requests_total", "Requests", ["method", "endpoint", "status"])
LATENCY = Histogram("portal_request_seconds", "Request time", ["endpoint"])
SECURITY = Counter("portal_security_events_total", "Security events", ["event_type", "outcome"])


def create_app(cfg=None):
    cfg = cfg or Config()
    app = Flask(__name__)
    app.secret_key = secrets.token_bytes(32)  # not used for sessions; those are in Redis
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    cipher = FieldCipher(cfg.data_keys)
    store = redis.Redis(host=cfg.redis_host, port=cfg.redis_port, password=cfg.redis_password,
                        ssl=True, ssl_ca_certs=cfg.ca_file, ssl_min_version=ssl.TLSVersion.TLSv1_3,
                        decode_responses=True, socket_timeout=5)
    app.session_interface = RedisSessions(store, cipher, cfg.session_ttl)
    database = Database(cfg, cipher)
    events = EventSender(cfg)
    verifier = TokenVerifier(cfg)
    app.extensions["portal"] = {"db": database, "events": events, "redis": store}

    limiter = Limiter(get_remote_address, app=app, default_limits=["120 per minute"],
                      storage_uri=f"rediss://:{cfg.redis_password}@{cfg.redis_host}:{cfg.redis_port}",
                      storage_options={"ssl_ca_certs": cfg.ca_file})

    oauth = OAuth(app)
    oauth.register(
        "keycloak", client_id=cfg.oidc_client_id, client_secret=cfg.oidc_client_secret,
        issuer=cfg.oidc_issuer,
        server_metadata_url=f"{cfg.oidc_internal}/.well-known/openid-configuration",
        client_kwargs={"scope": "openid profile", "code_challenge_method": "S256"})

    def record(event_type, outcome, detail="", username=None):
        user = username or (g.get("user") or {}).get("username")
        SECURITY.labels(event_type, outcome).inc()
        events.send(event_type, user, request.remote_addr, outcome, detail)

    # ---- who is asking? -------------------------------------------------
    def as_user(claims):
        roles = [r for r in claims.get("roles", []) if r in ROLES]
        return {"username": claims.get("preferred_username", ""), "roles": roles}

    def need_role(*allowed):
        """Zero Trust: every request is checked again, nothing is assumed."""
        def wrap(view):
            @wraps(view)
            def inner(*args, **kwargs):
                if request.path.startswith("/api/"):
                    header = request.headers.get("Authorization", "")
                    if not header.startswith("Bearer "):
                        record("api_auth", "denied", "no token")
                        abort(401)
                    try:
                        g.user = as_user(verifier.verify(header[7:]))
                    except InvalidToken as error:
                        record("api_auth", "denied", f"bad token: {error}")
                        abort(401)
                else:
                    g.user = session.get("user")
                    if not g.user:
                        return redirect(url_for("login"))
                if not set(g.user["roles"]) & set(allowed):
                    record("access", "denied", f"{request.method} {request.path}")
                    abort(403)
                return view(*args, **kwargs)
            return inner
        return wrap

    def visible_record(record_id):
        """Students may open only their own record (stops IDOR)."""
        row = database.get_record(record_id)
        if row is None:
            return abort(404)
        if "faculty" not in g.user["roles"] and row["student_username"] != g.user["username"]:
            record("access", "denied", f"record {record_id} belongs to someone else")
            abort(403)
        record("record_read", "success", f"record {record_id}")
        return row

    def search_records():
        owner = None if "faculty" in g.user["roles"] else g.user["username"]
        return database.list_records(owner, request.args.get("q", "")[:50])

    # ---- checks on every request ----------------------------------------
    @app.before_request
    def start():
        g.started = time.time()
        g.nonce = secrets.token_urlsafe(16)
        if request.method == "POST" and not request.path.startswith("/api/"):
            sent = request.form.get("csrf_token", "")
            if not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()) or not sent:
                g.user = session.get("user")
                record("csrf", "denied", request.path)
                abort(400)
        return None

    @app.after_request
    def finish(response):
        endpoint = request.endpoint or "unknown"
        REQUESTS.labels(request.method, endpoint, response.status_code).inc()
        LATENCY.labels(endpoint).observe(time.time() - g.get("started", time.time()))
        response.headers.update({
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; "
                                       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        })
        if endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def helpers():
        if "csrf" not in session and session.get("user"):
            session["csrf"] = secrets.token_urlsafe(32)
        return {"user": session.get("user"), "csrf": session.get("csrf", ""), "grades": GRADES}

    @app.errorhandler(Exception)
    def failed(error):
        code = getattr(error, "code", 500)
        if not isinstance(code, int):
            code = 500
        if code == 500:
            app.logger.exception("Unhandled error")  # details to the log, never to the user
        if code == 429:
            record("rate_limit", "denied", request.path)
        text = {400: "Bad request", 401: "Please log in", 403: "You are not allowed to do this",
                404: "Not found", 429: "Too many requests"}.get(code, "Something went wrong")
        if request.path.startswith("/api/"):
            return jsonify(error=text), code
        return render_template("error.html", code=code, text=text), code

    # ---- login ----------------------------------------------------------
    @app.get("/")
    def home():
        return render_template("home.html")

    @app.get("/login")
    @limiter.limit("10 per minute")
    def login():
        return oauth.keycloak.authorize_redirect(cfg.base_url + url_for("callback"))

    @app.get("/callback")
    @limiter.limit("20 per minute")
    def callback():
        try:
            token = oauth.keycloak.authorize_access_token()
        except OAuthError as error:
            record("login", "denied", error.error)
            abort(400)
        user = as_user(token["userinfo"])
        session.clear()
        session.rotate()
        session["user"] = user
        session["id_token"] = token["id_token"]
        session["csrf"] = secrets.token_urlsafe(32)
        record("login", "success", username=user["username"])
        return redirect(url_for("security_page" if "admin" in user["roles"] else "records"))

    @app.post("/logout")
    def logout():
        id_token = session.get("id_token")
        record("logout", "success", username=(session.get("user") or {}).get("username"))
        session.clear()
        target = f"{cfg.oidc_issuer}/protocol/openid-connect/logout"
        if id_token:
            return render_template("logged_out.html", target=target)
        return redirect("/")

    # ---- web pages ------------------------------------------------------
    @app.get("/records")
    @need_role("student", "faculty")
    def records():
        return render_template("records.html", rows=search_records(), q=request.args.get("q", ""))

    @app.get("/records/<int:record_id>")
    @need_role("student", "faculty")
    def record_page(record_id):
        return render_template("record.html", row=visible_record(record_id),
                               can_edit="faculty" in g.user["roles"])

    @app.post("/records/<int:record_id>")
    @need_role("faculty")
    def record_update(record_id):
        grade = request.form.get("grade", "")
        remarks = request.form.get("remarks", "").strip()
        if grade not in GRADES or len(remarks) > 500:  # allow-list validation
            record("validation", "denied", f"record {record_id}")
            abort(400)
        if not database.update_record(record_id, grade, remarks, g.user["username"]):
            abort(404)
        record("grade_change", "success", f"record {record_id}")
        return redirect(url_for("record_page", record_id=record_id))

    @app.get("/security")
    @need_role("admin")
    def security_page():
        return render_template("security.html", rows=database.recent_alerts())

    # ---- API ------------------------------------------------------------
    @app.get("/api/v1/records")
    @need_role("student", "faculty")
    def api_records():
        return jsonify(records=search_records())

    @app.get("/api/v1/records/<int:record_id>")
    @need_role("student", "faculty")
    def api_record(record_id):
        row = visible_record(record_id)
        return jsonify({k: row[k] for k in ("id", "student_username", "course", "grade", "remarks")})

    # ---- health ---------------------------------------------------------
    @app.get("/healthz")
    @limiter.exempt
    def healthz():
        return "ok"

    @app.get("/readyz")
    @limiter.exempt
    def readyz():
        store.ping()
        with database.connect() as conn:
            conn.execute("SELECT 1")
        return "ready"

    @app.cli.command("rotate-keys")
    def rotate_keys():
        print(f"Re-encrypted {database.rotate_keys()} record(s) with key v{cipher.current}")

    return app

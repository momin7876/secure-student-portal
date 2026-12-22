"""Database access. Every query uses parameters, never string building."""
import threading
import time
from contextlib import contextmanager

import psycopg
import requests
from psycopg.rows import dict_row

SA_TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"  # nosec B105 - a path


class Credentials:
    """Static user/password, or short-lived ones from Vault when VAULT_ADDR is set."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.cached = None
        self.renew_at = 0

    def get(self):
        if not self.cfg.vault_addr:
            return self.cfg.db_user, self.cfg.db_password
        with self.lock:
            if time.time() >= self.renew_at:
                self._fetch()
            return self.cached

    def _fetch(self):
        base = self.cfg.vault_addr.rstrip("/") + "/v1"
        token = self.cfg.vault_token
        if not token:
            with open(SA_TOKEN, encoding="utf-8") as handle:
                jwt = handle.read()
            reply = requests.post(f"{base}/auth/kubernetes/login", timeout=5,
                                  json={"role": self.cfg.vault_k8s_role, "jwt": jwt})
            reply.raise_for_status()
            token = reply.json()["auth"]["client_token"]
        reply = requests.get(f"{base}/database/creds/{self.cfg.vault_db_role}",
                             headers={"X-Vault-Token": token}, timeout=5)
        reply.raise_for_status()
        body = reply.json()
        self.cached = (body["data"]["username"], body["data"]["password"])
        # Ask for new ones well before these expire.
        self.renew_at = time.time() + body["lease_duration"] * 0.6


class Database:
    def __init__(self, cfg, cipher):
        self.cfg = cfg
        self.cipher = cipher
        self.credentials = Credentials(cfg)

    @contextmanager
    def connect(self):
        user, password = self.credentials.get()
        with psycopg.connect(host=self.cfg.db_host, port=self.cfg.db_port,
                             dbname=self.cfg.db_name, user=user, password=password,
                             sslmode="verify-full", sslrootcert=self.cfg.ca_file,
                             connect_timeout=5, row_factory=dict_row) as conn:
            yield conn

    def list_records(self, owner=None, search=""):
        with self.connect() as conn:
            return conn.execute(
                """SELECT id, student_username, student_name, course, grade
                     FROM records
                    WHERE (%(owner)s::text IS NULL OR student_username = %(owner)s)
                      AND (course ILIKE %(like)s OR student_name ILIKE %(like)s)
                    ORDER BY id LIMIT 200""",
                {"owner": owner, "like": f"%{search}%"}).fetchall()

    def get_record(self, record_id):
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM records WHERE id = %s", (record_id,)).fetchone()
        if row:
            stored = row.pop("remarks_enc")
            row["remarks"] = self.cipher.decrypt(stored, f"record:{record_id}") if stored else ""
        return row

    def update_record(self, record_id, grade, remarks, actor):
        """Change the record and write its history in ONE transaction
        (Clark-Wilson well-formed transaction): both happen or neither does."""
        sealed = self.cipher.encrypt(remarks, f"record:{record_id}")
        with self.connect() as conn:
            old = conn.execute("SELECT grade FROM records WHERE id = %s FOR UPDATE",
                               (record_id,)).fetchone()
            if not old:
                return False
            conn.execute("UPDATE records SET grade=%s, remarks_enc=%s, updated_at=now() WHERE id=%s",
                         (grade, sealed, record_id))
            conn.execute("""INSERT INTO record_history (record_id, changed_by, old_grade, new_grade)
                            VALUES (%s, %s, %s, %s)""", (record_id, actor, old["grade"], grade))
        return True

    def recent_alerts(self):
        with self.connect() as conn:
            return conn.execute("""SELECT id, at, event_type, username, source_ip, severity, reason
                                     FROM audit_log ORDER BY id DESC LIMIT 100""").fetchall()

    def rotate_keys(self):
        """Re-encrypt every remark that still uses an old key."""
        changed = 0
        with self.connect() as conn:
            for row in conn.execute("SELECT id, remarks_enc FROM records "
                                    "WHERE remarks_enc IS NOT NULL FOR UPDATE").fetchall():
                if self.cipher.needs_rotation(row["remarks_enc"]):
                    context = f"record:{row['id']}"
                    fresh = self.cipher.encrypt(self.cipher.decrypt(row["remarks_enc"], context), context)
                    conn.execute("UPDATE records SET remarks_enc=%s WHERE id=%s", (fresh, row["id"]))
                    changed += 1
        return changed

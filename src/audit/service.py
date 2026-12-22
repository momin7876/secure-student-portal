"""Audit service: Kafka -> validate -> rules + AI -> tamper-evident log -> QRadar."""
import hashlib
import json
import logging
import os
import signal
import socket
from datetime import datetime

import joblib
import psycopg
from confluent_kafka import Consumer
from prometheus_client import Counter, Gauge, start_http_server

from model import UserWindows

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("audit")

FIELDS = {"id": 36, "at": 40, "event_type": 32, "username": 64, "source_ip": 45,
          "outcome": 10, "detail": 200}
STORED = Counter("audit_events_total", "Events stored", ["severity"])
REJECTED = Counter("audit_events_rejected_total", "Events that failed validation")
SCORE = Gauge("audit_last_anomaly_score", "Last AI score (below 0 = unusual)")


def validate(raw):
    """Do not trust a message just because it came from our own Kafka."""
    event = json.loads(raw)
    if not isinstance(event, dict) or set(event) != set(FIELDS):
        raise ValueError("wrong fields")
    for name, limit in FIELDS.items():
        if not isinstance(event[name], str) or len(event[name]) > limit:
            raise ValueError(f"bad value in {name}")
    if event["outcome"] not in ("success", "denied"):
        raise ValueError("bad outcome")
    if datetime.fromisoformat(event["at"]).tzinfo is None:
        raise ValueError("time needs a time zone")
    return event


def judge(event, features, model):
    """Clear rules first, then the AI model for what rules do not cover."""
    score = float(model.decision_function([features])[0])
    SCORE.set(score)
    if features[1] >= 10:
        return "high", f"{features[1]} denied requests in 5 minutes", score
    if score < 0:
        return "high", f"AI: unusual behaviour (score {score:.3f})", score
    if event["outcome"] == "denied":
        return "medium", event["detail"], score
    return "low", event["detail"], score


def chain_hash(previous, event, severity, reason):
    body = json.dumps([previous, event, severity, reason], sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def store(conn, event, severity, reason, score):
    """Each row includes the hash of the row before it. Editing or deleting an old
    row breaks every hash after it (see verify_chain.py)."""
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(386)")
        last = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        previous = last[0] if last else "0" * 64
        done = conn.execute("SELECT 1 FROM audit_log WHERE event_id = %s", (event["id"],)).fetchone()
        if done:  # Kafka may deliver twice
            return False
        conn.execute(
            """INSERT INTO audit_log (event_id, at, event_type, username, source_ip, outcome,
                                      detail, severity, reason, score, raw, prev_hash, hash)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (event["id"], event["at"], event["event_type"], event["username"], event["source_ip"],
             event["outcome"], event["detail"], severity, reason, score,
             json.dumps(event), previous, chain_hash(previous, event, severity, reason)))
    return True


def leef(event, severity, reason):
    """IBM QRadar's log format (LEEF 2.0, '^' between fields)."""
    def clean(text):
        return "".join(c if c.isprintable() and c != "^" else " " for c in str(text))
    level = {"low": 2, "medium": 5, "high": 9}[severity]
    pairs = {"devTime": event["at"], "usrName": event["username"], "src": event["source_ip"],
             "sev": level, "action": event["outcome"], "reason": reason}
    body = "^".join(f"{k}={clean(v)}" for k, v in pairs.items())
    return (f"<134>1 {event['at']} portal audit - - - "
            f"LEEF:2.0|COMSATS|StudentPortal|1.0|{clean(event['event_type'])}|^|{body}")


def send_qradar(message):
    host = os.environ.get("QRADAR_HOST")
    if not host:
        return
    try:
        with socket.create_connection((host, int(os.environ.get("QRADAR_PORT", "514"))), 3) as sock:
            sock.sendall(message.encode() + b"\n")
    except OSError as error:
        log.error("QRadar not reachable: %s", error)


def connect():
    return psycopg.connect(
        host=os.environ["DB_HOST"], port=os.environ.get("DB_PORT", "5432"),
        dbname=os.environ.get("DB_NAME", "portal"), user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"], sslmode="verify-full",
        sslrootcert=os.environ["CA_FILE"], autocommit=True)


def handle(raw, conn, windows, model):
    try:
        event = validate(raw)
    except (ValueError, TypeError) as error:
        REJECTED.inc()
        log.warning("Rejected event: %s", error)
        return None
    severity, reason, score = judge(event, windows.add(event), model)
    if store(conn, event, severity, reason, score):
        STORED.labels(severity).inc()
        send_qradar(leef(event, severity, reason))
        if severity == "high":
            log.warning("ALERT user=%r reason=%s", event["username"], reason)
    return severity


def main():
    model = joblib.load(os.environ.get("MODEL_FILE", "/app/model.joblib"))
    settings = {"bootstrap.servers": os.environ["KAFKA_BOOTSTRAP"], "group.id": "audit",
                "auto.offset.reset": "earliest", "enable.auto.commit": False}
    if os.environ.get("KAFKA_CERT_FILE"):
        settings.update({"security.protocol": "ssl", "ssl.ca.location": os.environ["CA_FILE"],
                         "ssl.certificate.location": os.environ["KAFKA_CERT_FILE"],
                         "ssl.key.location": os.environ["KAFKA_KEY_FILE"]})
    consumer = Consumer(settings)
    consumer.subscribe([os.environ.get("KAFKA_TOPIC", "security-events")])
    start_http_server(int(os.environ.get("METRICS_PORT", "9465")))
    running = [True]
    signal.signal(signal.SIGTERM, lambda *_: running.clear())
    windows = UserWindows()
    log.info("Audit service started")
    with connect() as conn:
        while running:
            message = consumer.poll(1.0)
            if message is None:
                continue
            if message.error():
                log.error("Kafka: %s", message.error())
                continue
            handle(message.value(), conn, windows, model)
            consumer.commit(message, asynchronous=False)  # only after it is stored
    consumer.close()


if __name__ == "__main__":
    main()

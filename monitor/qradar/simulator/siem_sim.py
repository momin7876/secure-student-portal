"""SIEM simulator. This is NOT IBM QRadar.

It receives the same LEEF 2.0 syslog messages that the audit service would send to
QRadar, reads them, and applies four of the rules in ../README.md. It proves that the
sending, the log format and the rule logic work.
"""
import re
import socketserver
import threading
from collections import defaultdict, deque
from datetime import datetime, timedelta

LEEF = re.compile(r"LEEF:2\.0\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.)\|(.*)")


def parse(line):
    found = LEEF.search(line)
    if not found:
        raise ValueError("not LEEF 2.0")
    vendor, product, _version, event_id, separator, body = found.groups()
    fields = dict(pair.split("=", 1) for pair in body.split(separator))
    fields.update(vendor=vendor, product=product, event=event_id,
                  time=datetime.fromisoformat(fields["devTime"]), sev=int(fields["sev"]))
    return fields


class Rules:
    def __init__(self):
        self.windows = defaultdict(deque)
        self.logins = {}
        self.quiet_until = {}

    def count(self, key, now, minutes):
        """How often this happened in the last few minutes."""
        window = self.windows[key]
        window.append(now)
        while now - window[0] > timedelta(minutes=minutes):
            window.popleft()
        return len(window)

    def check(self, event):
        now, user, address = event["time"], event["usrName"], event["src"]
        denied = event["action"] == "denied"
        hits = []
        if denied and self.count(("guess", address), now, 5) >= 10:
            hits.append(("Portal: guessing", 7, "T1110", f"address {address}"))
        if denied and event["event"] == "access" and self.count(("probe", user), now, 5) >= 5:
            hits.append(("Portal: record probing", 6, "T1190", f"user {user}"))
        if event["sev"] >= 8:
            hits.append(("Portal: high severity event", 8, "T1078", f"user {user}"))
        if event["event"] == "login" and not denied:
            self.logins[user] = now
        if event["event"] == "grade_change":
            changes = self.count(("grades", user), now, 10)
            if changes > 10 and now - self.logins.get(user, now - timedelta(days=1)) <= timedelta(minutes=10):
                hits.append(("Portal: login then mass change", 9, "T1565", f"user {user}"))
        # One offense per rule and source every 5 minutes, so the screen stays readable.
        fresh = []
        for hit in hits:
            key = (hit[0], hit[3])
            if now >= self.quiet_until.get(key, now):
                self.quiet_until[key] = now + timedelta(minutes=5)
                fresh.append(hit)
        return fresh


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        for raw in self.rfile:
            line = raw[:8192].decode("utf-8", "replace").strip()
            with self.server.lock:
                self.server.total += 1
                try:
                    event = parse(line)
                    offenses = self.server.rules.check(event)
                except (ValueError, KeyError) as error:
                    print(f"REJECTED  {error}", flush=True)
                    continue
                print(f"EVENT {self.server.total:<5} {event['devTime'][11:19]}  {event['event']:<13}"
                      f"{event['usrName']:<10} sev={event['sev']} {event['action']:<8} {event['reason'][:60]}", flush=True)
                for name, severity, attack, source in offenses:
                    print(f"*** OFFENSE  {name}  severity={severity}  {attack}  {source}", flush=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, Handler)
        self.lock, self.rules, self.total = threading.Lock(), Rules(), 0


if __name__ == "__main__":
    print("SIEM SIMULATOR (not IBM QRadar) listening on TCP 514", flush=True)
    Server(("0.0.0.0", 514)).serve_forever()  # nosec B104 - internal container network only

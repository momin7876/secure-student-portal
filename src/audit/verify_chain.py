"""Checks that nobody changed or removed audit rows. Run inside the audit container."""
import json
import sys

from service import chain_hash, connect


def verify(conn):
    previous, count = "0" * 64, 0
    for row in conn.execute("SELECT id, raw, severity, reason, prev_hash, hash FROM audit_log ORDER BY id"):
        number, raw, severity, reason, prev_hash, stored = row
        if prev_hash != previous or chain_hash(previous, json.loads(raw), severity, reason) != stored:
            return count, number
        previous, count = stored, count + 1
    return count, None


if __name__ == "__main__":
    with connect() as connection:
        good, broken = verify(connection)
    if broken:
        print(f"TAMPERED: chain breaks at row {broken} ({good} rows before it are fine)")
        sys.exit(1)
    print(f"OK: {good} rows, chain is intact")

"""The SIEM simulator reads exactly what the audit service sends."""
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "monitor/qradar/simulator"))
import siem_sim  # noqa: E402
from service import leef  # noqa: E402

START = datetime(2026, 12, 23, 9, 0, tzinfo=timezone.utc)


def send(rules, second=0, severity="low", **changes):
    event = {"id": str(uuid.uuid4()), "at": (START + timedelta(seconds=second)).isoformat(), "event_type": "record_read",
             "username": "student1", "source_ip": "10.0.0.1", "outcome": "success", "detail": "", **changes}
    return [name for name, *_ in rules.check(siem_sim.parse(leef(event, severity, "a=b reason")))]


def test_normal_use_makes_no_offense():
    rules = siem_sim.Rules()
    assert not any(send(rules, i) for i in range(20))


def test_guessing_is_one_offense_not_many():
    rules = siem_sim.Rules()
    hits = [send(rules, i, event_type="api_auth", outcome="denied") for i in range(30)]
    assert hits[9] == ["Portal: guessing"] and sum(map(len, hits)) == 1


def test_slow_failures_are_not_guessing():
    rules = siem_sim.Rules()
    assert not any(send(rules, i * 60, event_type="api_auth", outcome="denied") for i in range(20))


def test_probing_ai_and_mass_change():
    rules = siem_sim.Rules()
    assert [send(rules, i, event_type="access", outcome="denied") for i in range(5)][-1] == ["Portal: record probing"]
    assert send(rules, 6, "high") == ["Portal: high severity event"]
    send(rules, 7, event_type="login", username="faculty1")
    hits = [send(rules, 8 + i, event_type="grade_change", username="faculty1") for i in range(11)]
    assert hits[-1] == ["Portal: login then mass change"] and not any(hits[:-1])

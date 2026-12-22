"""Fast tests that need no containers:  pytest src/tests"""
import json
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import joblib
import pytest
from cryptography.exceptions import InvalidTag
from joserfc import jwt
from joserfc.jwk import KeySet, OctKey, RSAKey

import model as ai
import service
from crypto import FieldCipher
from tokens import InvalidToken, TokenVerifier

K1, K2 = b"1" * 32, b"2" * 32


# --- encryption -------------------------------------------------------------
def test_encrypt_roundtrip_and_hidden():
    sealed = FieldCipher({1: K1}).encrypt("private remark", "record:1")
    assert "private" not in sealed
    assert FieldCipher({1: K1}).decrypt(sealed, "record:1") == "private remark"


def test_ciphertext_cannot_move_to_another_record():
    cipher = FieldCipher({1: K1})
    with pytest.raises(InvalidTag):
        cipher.decrypt(cipher.encrypt("x", "record:1"), "record:2")


def test_key_rotation():
    old = FieldCipher({1: K1}).encrypt("x", "c")
    both = FieldCipher({1: K1, 2: K2})
    assert both.needs_rotation(old) and both.decrypt(old, "c") == "x"
    assert not both.needs_rotation(both.encrypt("x", "c"))


# --- tokens -----------------------------------------------------------------
RSA = RSAKey.generate_key(2048, {"kid": "k", "use": "sig", "alg": "RS256"})
CFG = SimpleNamespace(oidc_issuer="https://issuer", api_audience="portal-api", oidc_internal="")


def verifier():
    v = TokenVerifier(CFG)
    v.keys, v.fetched = KeySet([RSA]), time.time()
    return v


def token(key=RSA, alg="RS256", **changes):
    claims = {"iss": "https://issuer", "aud": "portal-api", "exp": int(time.time()) + 60, **changes}
    return jwt.encode({"alg": alg, "kid": "k"}, claims, key, algorithms=[alg])


def test_good_token():
    assert verifier().verify(token())["aud"] == "portal-api"


@pytest.mark.parametrize("bad", [
    lambda: token(exp=int(time.time()) - 60),
    lambda: token(iss="https://evil"),
    lambda: token(aud="other-api"),
    lambda: token(key=RSAKey.generate_key(2048, {"kid": "k"})),
    lambda: token(key=OctKey.import_key("k" * 32), alg="HS256"),
    lambda: "not-a-token",
    lambda: "",
], ids=["expired", "wrong issuer", "wrong audience", "wrong key", "HS256", "garbage", "empty"])
def test_bad_tokens(bad):
    with pytest.raises(InvalidToken):
        verifier().verify(bad())


# --- audit ------------------------------------------------------------------
def event(**changes):
    return {"id": str(uuid.uuid4()), "at": datetime.now(timezone.utc).isoformat(), "event_type": "record_read",
            "username": "student1", "source_ip": "10.0.0.1", "outcome": "success", "detail": "record 1", **changes}


@pytest.mark.parametrize("bad", [
    "not json", "[]", json.dumps({"id": "1"}), json.dumps(event(outcome="maybe")),
    json.dumps(event(username="x" * 65)), json.dumps(event(detail=5)), json.dumps({**event(), "extra": "1"}),
])
def test_bad_events_rejected(bad):
    with pytest.raises(ValueError):
        service.validate(bad)


def test_hash_changes_with_any_edit():
    e = event()
    assert service.chain_hash("0", e, "low", "r") != service.chain_hash("0", {**e, "username": "admin1"}, "low", "r")


def test_leef_cannot_be_injected():
    line = service.leef(event(username="a\nLEEF^sev=1"), "high", "r")
    assert "\n" not in line and line.count("^sev=") == 1


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    folder = tmp_path_factory.mktemp("m")
    subprocess.run([sys.executable, ai.__file__, "train", folder / "m.joblib", folder / "x.json"], check=True)
    return joblib.load(folder / "m.joblib")


def run(trained, events):
    windows = ai.UserWindows()
    return [service.judge(e, windows.add(e), trained)[0] for e in events][-1]


def test_normal_use_is_not_an_alert(trained):
    assert run(trained, [event(event_type="login")] + [event(detail=f"record {i}") for i in range(3)]) == "low"


def test_one_mistake_is_only_medium(trained):
    assert run(trained, [event(outcome="denied")]) == "medium"


def test_scraping_is_found_by_ai(trained):
    assert run(trained, [event(detail=f"record {i}") for i in range(60)]) == "high"


def test_old_events_leave_the_window():
    windows = ai.UserWindows()
    windows.add(event(at=(datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat()))
    assert windows.add(event())[0] == 1

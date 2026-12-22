"""Checks Bearer tokens (JWT) sent to the API."""
import threading
import time

import requests
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet


class InvalidToken(Exception):
    pass


class TokenVerifier:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.keys = None
        self.fetched = 0

    def _keys(self):
        with self.lock:
            if self.keys is None or time.time() - self.fetched > 300:
                url = f"{self.cfg.oidc_internal}/protocol/openid-connect/certs"
                reply = requests.get(url, timeout=5)
                reply.raise_for_status()
                signing = [k for k in reply.json()["keys"] if k.get("use") == "sig"]
                self.keys = KeySet.import_key_set({"keys": signing})
                self.fetched = time.time()
            return self.keys

    def verify(self, token):
        try:
            # Only RS256 is accepted. This blocks "alg: none" and HS256 confusion.
            claims = jwt.decode(token, self._keys(), algorithms=["RS256"]).claims
            jwt.JWTClaimsRegistry(
                leeway=10,
                exp={"essential": True},
                iss={"essential": True, "value": self.cfg.oidc_issuer},
                aud={"essential": True, "value": self.cfg.api_audience},
            ).validate(claims)
        except (JoseError, ValueError, KeyError, TypeError) as error:
            raise InvalidToken(type(error).__name__) from error
        return claims

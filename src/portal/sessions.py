"""Server-side sessions. The cookie holds only a random id; the data lives in
Redis, encrypted, and expires. Logging out really deletes the session."""
import json
import secrets

from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

COOKIE = "__Host-session"


class RedisSession(CallbackDict, SessionMixin):
    def __init__(self, data=None, sid=None):
        def changed(self):
            self.modified = True

        super().__init__(data or {}, changed)
        self.sid = sid
        self.modified = False
        self.old_sid = None

    def rotate(self):
        """New id after login: stops session fixation."""
        self.old_sid = self.sid
        self.sid = None
        self.modified = True


class RedisSessions(SessionInterface):
    def __init__(self, redis_client, cipher, ttl):
        self.redis = redis_client
        self.cipher = cipher
        self.ttl = ttl

    def open_session(self, app, request):
        sid = request.cookies.get(COOKIE)
        if sid and len(sid) == 43:
            stored = self.redis.get(f"session:{sid}")
            if stored:
                return RedisSession(json.loads(self.cipher.decrypt(stored, sid)), sid)
        # Never accept an id the server did not create.
        return RedisSession()

    def save_session(self, app, session, response):
        if session.old_sid:
            self.redis.delete(f"session:{session.old_sid}")
        if not session:
            if session.sid:
                self.redis.delete(f"session:{session.sid}")
            if session.modified:
                response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="Lax")
            return
        if session.modified or not session.sid:
            session.sid = session.sid or secrets.token_urlsafe(32)
            value = self.cipher.encrypt(json.dumps(dict(session)), session.sid)
            self.redis.set(f"session:{session.sid}", value, ex=self.ttl)
            response.set_cookie(COOKIE, session.sid, max_age=self.ttl, path="/",
                                secure=True, httponly=True, samesite="Lax")

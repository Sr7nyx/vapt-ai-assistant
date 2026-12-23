"""Authentication for the VAPT API: verify Google ID tokens sent by the Next.js
frontend (Auth.js/NextAuth with the Google provider).

Flow: the frontend signs the user in with Google, obtains the Google ID token
(a JWT signed by Google), and sends it on every API call as
`Authorization: Bearer <id_token>`. This dependency verifies the token against
Google's public keys, checks the audience against GOOGLE_CLIENT_ID, and returns
the user's stable `sub` and email. That `sub` is the owner key the data layer
scopes every project and finding to.

Environment:
    GOOGLE_CLIENT_ID     the OAuth 2.0 client ID (shared with the frontend)
    VAPT_AUTH_DISABLED   set truthy for local development to bypass auth and use
                         a fixed dev identity (never enable in production)
"""
import json
import os
import re
import threading
import time

from fastapi import Header, HTTPException
from pydantic import BaseModel
from google.auth import jwt as google_jwt
from google.oauth2 import id_token as google_id_token
from google.auth.transport import requests as google_requests

GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
_AUTH_DISABLED = os.environ.get("VAPT_AUTH_DISABLED", "").strip().lower() in ("1", "true", "yes", "on")


class _KeyCache:
    """Google's public signing keys, fetched when they expire rather than per call.

    google-auth downloads them on every verification, which put a round trip to
    Google in front of every request the app served. Google states how long they
    are good for in Cache-Control, and that is what is honoured here. Only the
    keys are kept: each token is still checked in full (signature, audience,
    issuer, expiry) every time.
    """

    # A token signed by a key we do not hold means Google has rotated, or that the
    # token is junk. Look again for the first, but not at the pace of the second.
    MIN_REFETCH_S = 60

    def __init__(self, transport):
        self._transport = transport
        self._lock = threading.Lock()
        self._held = {}  # url -> (response, fetched, expires)

    def __call__(self, url, method="GET", **kwargs):
        with self._lock:  # Requests that arrive together share one download.
            held = self._held.get(url)
            if held and time.monotonic() < held[2]:
                return held[0]
            response = self._transport(url, method=method, **kwargs)
            if response.status == 200:
                control = {str(k).lower(): v for k, v in dict(response.headers or {}).items()}.get("cache-control", "")
                age = re.search(r"max-age=(\d+)", str(control))
                now = time.monotonic()
                self._held[url] = (response, now, now + min(int(age.group(1)) if age else 3600, 86400))
            return response

    def refresh_for(self, token):
        """True when the token names a key that is not held and it is worth asking
        Google again; the next call then downloads."""
        try:
            kid = google_jwt.decode_header(token).get("kid")
        except Exception:
            return False
        with self._lock:
            for url, (response, fetched, _) in list(self._held.items()):
                if kid and kid not in json.loads(response.data) and time.monotonic() - fetched > self.MIN_REFETCH_S:
                    del self._held[url]
                    return True
        return False


_google_request = _KeyCache(google_requests.Request())


def _verify(token):
    try:
        return google_id_token.verify_oauth2_token(token, _google_request, GOOGLE_CLIENT_ID)
    except Exception:
        if not _google_request.refresh_for(token):
            raise
        return google_id_token.verify_oauth2_token(token, _google_request, GOOGLE_CLIENT_ID)


class User(BaseModel):
    id: str
    email: str


def get_current_user(authorization: str = Header(default="")) -> User:
    if _AUTH_DISABLED:
        return User(id="dev-user", email="dev@example.com")

    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1].strip()

    # Require the client ID so the token audience is always verified. Without it,
    # verify_oauth2_token would skip the audience check and accept an ID token
    # issued for ANY Google OAuth app -- a real authentication bypass.
    if not GOOGLE_CLIENT_ID:
        raise HTTPException(status_code=500, detail="Server auth is not configured (GOOGLE_CLIENT_ID is missing).")

    try:
        claims = _verify(token)
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}")

    subject = claims.get("sub")
    if not subject:
        raise HTTPException(status_code=401, detail="Token missing subject")
    return User(id=subject, email=claims.get("email", ""))

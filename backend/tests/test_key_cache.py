"""Google's signing keys are cached. What the cache must never do is let a token
through that an uncached check would have refused."""
import datetime
import json
import time
import types

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("google.auth")
x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from google.auth import crypt, jwt

import auth

CLIENT = "client-id.apps.googleusercontent.com"


def make_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return pem, cert.public_bytes(serialization.Encoding.PEM).decode()


KEYS = {kid: make_key() for kid in ("k1", "k2")}


def token(kid="k1", signed_by=None, **over):
    now = int(time.time())
    claims = {"iss": "https://accounts.google.com", "aud": CLIENT, "sub": "u1", "email": "a@example.test",
              "iat": now - 5, "exp": now + 3600, **over}
    signer = crypt.RSASigner.from_string(KEYS[signed_by or kid][0], key_id=kid)
    return "Bearer " + jwt.encode(signer, claims).decode()


@pytest.fixture
def google(monkeypatch):
    """A stand-in for Google's key endpoint that counts downloads."""
    g = types.SimpleNamespace(downloads=0, serving=["k1"], max_age=20000, status=200)

    def transport(url, method="GET", **kw):
        g.downloads += 1
        body = json.dumps({k: KEYS[k][1] for k in g.serving}).encode()
        return types.SimpleNamespace(status=g.status, data=body,
                                     headers={"Cache-Control": f"public, max-age={g.max_age}, must-revalidate"})

    monkeypatch.setattr(auth, "_AUTH_DISABLED", False)
    monkeypatch.setattr(auth, "GOOGLE_CLIENT_ID", CLIENT)
    monkeypatch.setattr(auth, "_google_request", auth._KeyCache(transport))
    return g


def refused(header):
    with pytest.raises(auth.HTTPException) as e:
        auth.get_current_user(header)
    return e.value.status_code == 401


def test_keys_are_downloaded_once(google):
    for _ in range(5):
        assert auth.get_current_user(token()).id == "u1"
    assert google.downloads == 1


def test_every_token_is_still_checked_in_full(google):
    auth.get_current_user(token())
    now = int(time.time())
    assert refused(token(aud="someone-elses-app"))
    assert refused(token(exp=now - 3600, iat=now - 7200))
    assert refused(token(iss="https://evil.example"))
    assert refused(token(kid="k1", signed_by="k2"))  # claims a known key, signed by another
    good = token()
    assert refused(good[:-6] + "AAAAAA")
    assert google.downloads == 1


def test_keys_expire_when_google_says(google):
    google.max_age = 0
    auth.get_current_user(token())
    auth.get_current_user(token())
    assert google.downloads == 2


def test_a_rotated_key_is_picked_up(google, monkeypatch):
    auth.get_current_user(token())
    google.serving = ["k2"]
    clock = time.monotonic() + 120
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock)
    assert auth.get_current_user(token("k2")).id == "u1"
    assert google.downloads == 2
    assert refused(token("k1"))  # retired by Google, so refused here as well


def test_junk_tokens_cannot_make_us_hammer_google(google):
    auth.get_current_user(token())
    for _ in range(20):
        assert refused(token("k2"))
        assert refused("Bearer not.a.token")
    assert google.downloads == 1


def test_a_failed_download_is_not_kept(google):
    google.status = 503
    assert refused(token())
    google.status = 200
    assert auth.get_current_user(token()).id == "u1"

import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import main
from app.main import app, get_settings
from app.settings import Settings

GOOGLE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OUR_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def on(tmp_path):
    path = tmp_path / "jwt.pem"
    path.write_bytes(OUR_KEY.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    return dict(
        google_client_id="client", google_client_secret="secret", jwt_private_key_path=str(path),
        allowed_emails="boss@shop.test, clerk@shop.test:viewer",
    )


def use(**values):
    config = Settings(_env_file=None, **values)
    app.dependency_overrides[get_settings] = lambda: config


@pytest.fixture
def client(monkeypatch, on):
    """The service with Google replaced by a local signing key."""

    class Keys:
        def get_signing_key_from_jwt(self, token):
            return type("Key", (), {"key": GOOGLE_KEY.public_key()})

    monkeypatch.setattr(main, "_google_keys", Keys)
    use(**on)
    yield TestClient(app, follow_redirects=False)
    app.dependency_overrides.clear()


def sign_in(client, monkeypatch, state=None, **claims):
    """Go through login and callback; returns where the browser ends up."""
    query = parse_qs(urlparse(client.get("/auth/login").headers["location"]).query)
    now = int(time.time())
    base = {
        "iss": "https://accounts.google.com", "aud": "client", "sub": "1", "iat": now, "exp": now + 60,
        "nonce": query["nonce"][0], "email": "Boss@shop.test", "email_verified": True,
    }
    token = jwt.encode(base | claims, GOOGLE_KEY, algorithm="RS256")
    monkeypatch.setattr(main, "fetch_id_token", lambda code, verifier, config: token)
    params = {"code": "c", "state": state or query["state"][0]}
    return client.get("/auth/callback", params=params).headers["location"]


def verify(client, method="GET"):
    return client.get("/auth/verify", headers={"X-Original-Method": method})


def test_listed_manager_can_approve(client, monkeypatch):
    assert sign_in(client, monkeypatch) == "/today"
    assert client.get("/auth/me").json() == {"email": "boss@shop.test", "role": "manager", "signed_in": True}
    allowed = verify(client, "POST")
    assert allowed.status_code == 204
    assert allowed.headers["X-User-Email"] == "boss@shop.test"


def test_viewer_can_read_but_not_change(client, monkeypatch):
    sign_in(client, monkeypatch, email="clerk@shop.test")
    assert verify(client).status_code == 204
    assert verify(client, "POST").status_code == 403


def test_unlisted_account_is_refused(client, monkeypatch):
    assert sign_in(client, monkeypatch, email="stranger@shop.test") == "/today?sign_in=not_allowed"
    assert verify(client).status_code == 401


@pytest.mark.parametrize(
    "claims",
    [
        {"nonce": "other"}, {"email_verified": False}, {"aud": "someone-else"},
        {"iss": "https://evil.test"}, {"exp": 1},
    ],
)
def test_untrusted_google_tokens_are_refused(client, monkeypatch, claims):
    assert sign_in(client, monkeypatch, **claims) == "/today?sign_in=failed"
    assert verify(client).status_code == 401


def test_wrong_state_and_a_second_use_are_refused(client, monkeypatch):
    assert sign_in(client, monkeypatch, state="other") == "/today?sign_in=expired"
    assert client.get("/auth/callback", params={"code": "c", "state": "x"}).headers["location"] == "/today?sign_in=expired"
    assert verify(client).status_code == 401


def test_session_cookie_is_hidden_from_scripts_and_removed_on_sign_out(client, monkeypatch):
    sign_in(client, monkeypatch)
    (cookie,) = [c for c in client.cookies.jar if c.name == "dsd_session"]
    assert cookie.has_nonstandard_attr("HttpOnly")
    assert client.post("/auth/logout").status_code == 204
    assert verify(client).status_code == 401


def test_forged_tokens_are_refused(client):
    claims = {"iss": "dsd-auth", "aud": "dsd_session", "sub": "boss@shop.test", "exp": time.time() + 60}
    forged = [
        jwt.encode(claims, GOOGLE_KEY, algorithm="RS256"),
        jwt.encode(claims, None, algorithm="none"),
        # Our own signature, but a sign-in token instead of a session.
        jwt.encode(claims | {"aud": "dsd_sign_in"}, OUR_KEY, algorithm="RS256"),
    ]
    for token in forged:
        client.cookies.set("dsd_session", token)
        assert verify(client).status_code == 401


def test_removed_email_loses_access_at_once(client, monkeypatch, on):
    sign_in(client, monkeypatch)
    use(**(on | {"allowed_emails": "clerk@shop.test:viewer"}))
    assert verify(client).status_code == 403


def test_jwks_verifies_a_session(client, monkeypatch):
    sign_in(client, monkeypatch)
    (key,) = client.get("/.well-known/jwks.json").json()["keys"]
    assert "d" not in key  # public part only
    claims = jwt.decode(client.cookies["dsd_session"], jwt.PyJWK(key).key, algorithms=["RS256"],
                        audience="dsd_session")
    assert claims["sub"] == "boss@shop.test"


def test_sign_in_is_off_when_nothing_is_configured():
    use()
    try:
        assert TestClient(app).get("/auth/me").json()["signed_in"] is False
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize(
    "missing", ["google_client_id", "google_client_secret", "allowed_emails", "jwt_private_key_path"]
)
def test_a_partial_setup_is_refused(on, missing):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **(on | {missing: ""}))

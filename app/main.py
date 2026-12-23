"""auth (B, :8001, stretch): Google sign-in (code flow with PKCE), an email allow-list and our own JWT.

The browser reaches this service only through the web app's nginx, under /api/auth. The session is a
JWT in an HttpOnly cookie, so page scripts never see it. nginx asks /auth/verify before it forwards
any other /api request.
"""
import base64
import hashlib
import hmac
import json
import logging
import secrets
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Annotated, Any
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Response
from fastapi.responses import RedirectResponse
from jwt.algorithms import RSAAlgorithm
from pydantic import BaseModel

from .settings import Role, Settings, settings

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"]

SERVICE = "auth"
ISSUER = "dsd-auth"
KEY_ID = "dsd-1"
SESSION, PENDING = "dsd_session", "dsd_sign_in"  # cookie names, and the audience of the token inside
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

logging.basicConfig(level=settings.log_level)
# httpx logs full URLs at INFO.
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger(SERVICE)

app = FastAPI(title=SERVICE, description="Google sign-in, JWT issuer")


def get_settings() -> Settings:
    return settings


Config = Annotated[Settings, Depends(get_settings)]


class User(BaseModel):
    email: str
    role: Role
    signed_in: bool = True  # False for the demo user, when sign-in is off


class SignInFailed(Exception):
    """Carries the code the web app turns into a message."""


@lru_cache
def _google_keys() -> jwt.PyJWKClient:
    return jwt.PyJWKClient(GOOGLE_JWKS_URL)


def _sign(claims: dict[str, Any], audience: str, lifetime: timedelta, config: Settings) -> str:
    now = datetime.now(UTC)
    claims = {"iss": ISSUER, "aud": audience, "iat": now, "exp": now + lifetime} | claims
    return jwt.encode(claims, config.private_key, algorithm="RS256", headers={"kid": KEY_ID})


def _read(token: str | None, audience: str, config: Settings) -> dict[str, Any]:
    return jwt.decode(
        token or "", config.private_key.public_key(), algorithms=["RS256"], audience=audience,
        issuer=ISSUER, options={"require": ["exp", "aud", "iss"]},
    )


def _set_cookie(response: Response, name: str, value: str, lifetime: timedelta, config: Settings) -> None:
    response.set_cookie(
        name, value, max_age=int(lifetime.total_seconds()), httponly=True, samesite="lax",
        secure=config.google_redirect_uri.startswith("https://"),
    )


def fetch_id_token(code: str, verifier: str, config: Settings) -> str:
    try:
        response = httpx.post(
            GOOGLE_TOKEN_URL,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "client_id": config.google_client_id,
                "client_secret": config.google_client_secret,
                "redirect_uri": config.google_redirect_uri,
            },
            timeout=10,
        )
        if response.status_code != 200:
            log.warning("google refused the code: %s", response.status_code)
            raise SignInFailed("failed")
        return response.json()["id_token"]
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        log.warning("google token exchange failed: %s", type(exc).__name__)
        raise SignInFailed("failed") from exc


def verify_google_token(id_token: str, nonce: str, config: Settings) -> str:
    """Return the verified email, or refuse."""
    try:
        claims = jwt.decode(
            id_token,
            _google_keys().get_signing_key_from_jwt(id_token).key,
            algorithms=["RS256"],
            audience=config.google_client_id,
            issuer=GOOGLE_ISSUERS,
            options={"require": ["exp", "iat", "aud", "iss", "sub"]},
        )
    except jwt.PyJWTError as exc:
        log.warning("invalid google token: %s", exc)
        raise SignInFailed("failed") from exc
    if claims.get("nonce") != nonce or not claims.get("email_verified") or not claims.get("email"):
        raise SignInFailed("failed")
    return claims["email"].lower()


def current_user(config: Config, dsd_session: Annotated[str | None, Cookie()] = None) -> User:
    if not config.enabled:
        return User(email="demo@localhost", role="manager", signed_in=False)
    try:
        email = _read(dsd_session, SESSION, config)["sub"]
    except (jwt.PyJWTError, KeyError) as exc:
        raise HTTPException(401, "sign in first") from exc
    # Looked up on every request, so removing an email takes effect without waiting for expiry.
    role = config.allowed.get(email)
    if role is None:
        raise HTTPException(403, "this account is not on the allow-list")
    return User(email=email, role=role)


CurrentUser = Annotated[User, Depends(current_user)]


@app.get("/health")
async def health() -> dict:
    return {"service": SERVICE, "status": "ok"}


@app.get("/auth/login")
def login(config: Config):
    """Start the flow. State, nonce and verifier wait in a signed cookie that lasts ten minutes."""
    if not config.enabled:
        return RedirectResponse("/", 303)
    pending = {name: secrets.token_urlsafe(32) for name in ("state", "nonce", "verifier")}
    digest = hashlib.sha256(pending["verifier"].encode()).digest()
    query = {
        "client_id": config.google_client_id,
        "redirect_uri": config.google_redirect_uri,
        "response_type": "code",
        "scope": "openid email",
        "state": pending["state"],
        "nonce": pending["nonce"],
        "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    response = RedirectResponse(f"{GOOGLE_AUTH_URL}?{urlencode(query)}", 303)
    lifetime = timedelta(minutes=10)
    _set_cookie(response, PENDING, _sign(pending, PENDING, lifetime, config), lifetime, config)
    return response


@app.get("/auth/callback")
def callback(
    config: Config, code: str = "", state: str = "", dsd_sign_in: Annotated[str | None, Cookie()] = None
):
    """Finish the flow and go back to the app, with a session or with a reason."""
    if not config.enabled:
        return RedirectResponse("/", 303)
    try:
        try:
            pending = _read(dsd_sign_in, PENDING, config)
        except jwt.PyJWTError as exc:
            raise SignInFailed("expired") from exc
        if not code or not hmac.compare_digest(state.encode(), pending["state"].encode()):
            raise SignInFailed("expired")
        email = verify_google_token(
            fetch_id_token(code, pending["verifier"], config), pending["nonce"], config
        )
        if email not in config.allowed:
            log.warning("refused an account that is not on the allow-list")
            raise SignInFailed("not_allowed")
        response = RedirectResponse("/", 303)
        lifetime = timedelta(hours=config.token_hours)
        _set_cookie(response, SESSION, _sign({"sub": email}, SESSION, lifetime, config), lifetime, config)
    except SignInFailed as exc:
        response = RedirectResponse(f"/?sign_in={exc}", 303)
    response.delete_cookie(PENDING)
    return response


@app.post("/auth/logout", status_code=204)
def logout():
    response = Response(status_code=204)
    response.delete_cookie(SESSION)
    return response


@app.get("/.well-known/jwks.json")
def jwks(config: Config) -> dict:
    if not config.enabled:
        return {"keys": []}
    key = json.loads(RSAAlgorithm.to_jwk(config.private_key.public_key()))
    return {"keys": [key | {"kid": KEY_ID, "use": "sig", "alg": "RS256"}]}


@app.get("/auth/me")
def me(user: CurrentUser) -> User:
    return user


@app.get("/auth/verify", status_code=204)
def verify(user: CurrentUser, x_original_method: Annotated[str, Header()] = "GET"):
    """For nginx auth_request: 204 to allow, 401 or 403 to refuse."""
    if x_original_method.upper() not in SAFE_METHODS and user.role != "manager":
        raise HTTPException(403, "only a manager can change this")
    return Response(status_code=204, headers={"X-User-Email": user.email})

"""auth (B, :8001, stretch): Google or password sign-in, an email allow-list and our own JWT.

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
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Annotated, Any, Literal
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import RedirectResponse
from jwt.algorithms import RSAAlgorithm
from pydantic import BaseModel, Field

from dsd_common.metrics import instrument

from . import accounts
from .passwords import Attempts, hash_password, matches
from .settings import STAFF, Role, Settings, StaffRole, settings

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"]

SERVICE = "auth"
ISSUER = "dsd-auth"
KEY_ID = "dsd-1"
DASHBOARD = "/today"  # the web page to return to; "/" is the public home page
SESSION, PENDING = "dsd_session", "dsd_sign_in"  # cookie names, and the audience of the token inside
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

logging.basicConfig(level=settings.log_level)
# httpx logs full URLs at INFO.
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger(SERVICE)



@asynccontextmanager
async def lifespan(_: FastAPI):
    if settings.enabled:
        await accounts.create_tables()
    yield


app = FastAPI(title=SERVICE, description="Google and password sign-in, JWT issuer", lifespan=lifespan)
instrument(app)

guesses = Attempts(limit=5, window_seconds=15 * 60)  # per email
sign_ups = Attempts(limit=20, window_seconds=60 * 60)  # for everyone together


def get_settings() -> Settings:
    return settings


Config = Annotated[Settings, Depends(get_settings)]


class User(BaseModel):
    email: str
    role: Role
    signed_in: bool = True  # False for the demo user, when sign-in is off
    account_id: uuid.UUID | None = Field(default=None, exclude=True)


class Credentials(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class SignUp(BaseModel):
    email: str = Field(max_length=254, pattern=r"^\s*[^@\s]+@[^@\s]+\.[^@\s]+\s*$")
    password: str = Field(min_length=10, max_length=256)
    kind: Literal["staff", "customer", "business"] = "staff"


class RoleChange(BaseModel):
    role: StaffRole


class AccountView(BaseModel):
    id: uuid.UUID
    email: str
    role: Role
    created_at: datetime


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


def _start_session(response: Response, claims: dict[str, str], config: Settings) -> None:
    lifetime = timedelta(hours=config.token_hours)
    _set_cookie(response, SESSION, _sign(claims, SESSION, lifetime, config), lifetime, config)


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


async def current_user(config: Config, dsd_session: Annotated[str | None, Cookie()] = None) -> User:
    if not config.enabled:
        return User(email="demo@localhost", role="manager", signed_in=False)
    try:
        claims = _read(dsd_session, SESSION, config)
        email = claims["sub"]
    except (jwt.PyJWTError, KeyError) as exc:
        raise HTTPException(401, "sign in first") from exc
    # Looked up on every request, so a changed role or a removed person takes effect without waiting for expiry.
    if "account" in claims:
        # Nobody checked that this person owns the email, so it must never give them the allow-list's role.
        account = await accounts.get(uuid.UUID(claims["account"]))
        if account is None:
            raise HTTPException(401, "sign in first")
        return User(email=account.email, role=account.role, account_id=account.id)
    role = config.allowed.get(email)
    if role is None:
        raise HTTPException(403, "this account is not on the allow-list")
    return User(email=email, role=role)


CurrentUser = Annotated[User, Depends(current_user)]


def needs_accounts(config: Config) -> None:
    if not config.enabled:
        raise HTTPException(503, "Accounts are not set up on this server yet.")


def needs_manager(user: CurrentUser) -> User:
    if user.role != "manager":
        raise HTTPException(403, "only a manager can do this")
    return user


HasAccounts = Depends(needs_accounts)  # listed before Manager, so a demo user never reaches the accounts
Manager = Annotated[User, Depends(needs_manager)]


@app.get("/health")
async def health() -> dict:
    return {"service": SERVICE, "status": "ok"}


@app.get("/auth/login")
def login(config: Config):
    """Start the flow. State, nonce and verifier wait in a signed cookie that lasts ten minutes."""
    if not config.enabled:
        return RedirectResponse(DASHBOARD, 303)
    if not config.google_client_id:
        return RedirectResponse(f"{DASHBOARD}?sign_in=no_google", 303)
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
    if not config.google_client_id:
        return RedirectResponse(DASHBOARD, 303)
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
        response = RedirectResponse(DASHBOARD, 303)
        _start_session(response, {"sub": email}, config)
    except SignInFailed as exc:
        response = RedirectResponse(f"{DASHBOARD}?sign_in={exc}", 303)
    response.delete_cookie(PENDING)
    return response


@app.post("/auth/signup", status_code=201, dependencies=[HasAccounts])
async def sign_up(form: SignUp, response: Response, config: Config) -> User:
    """Open to anyone who can reach the page. Shoppers and businesses get their own pages and nothing else.
    New staff may only view until a manager changes that."""
    email = form.email.strip().lower()
    if not sign_ups.start("all"):
        raise HTTPException(429, "Too many new accounts. Try again in an hour.")
    if email in config.allowed:
        raise HTTPException(409, "This email signs in with Google.")
    hashed = await run_in_threadpool(hash_password, form.password)
    role: Role = "viewer" if form.kind == "staff" else form.kind
    account = await accounts.add(email, hashed, first_is_manager=not config.allowed, role=role)
    if account is None:
        raise HTTPException(409, "This email already has an account. Sign in instead.")
    log.info("new account, role %s", account.role)
    _start_session(response, {"sub": email, "account": str(account.id)}, config)
    return User(email=email, role=account.role)


@app.post("/auth/password", dependencies=[HasAccounts])
async def password_login(form: Credentials, response: Response, config: Config) -> User:
    email = form.email.strip().lower()
    if not guesses.start(email):
        log.warning("too many password attempts for one email")
        raise HTTPException(429, "Too many tries. Wait 15 minutes, then try again.")
    account = await accounts.by_email(email)
    if not await run_in_threadpool(matches, form.password, account and account.password_hash):
        raise HTTPException(401, "The email or password is wrong.")
    guesses.clear(email)
    _start_session(response, {"sub": email, "account": str(account.id)}, config)
    return User(email=email, role=account.role)


@app.get("/auth/options")
async def options(config: Config) -> dict[str, bool]:
    """What the sign-in pages should say. `first`: the next staff account becomes the manager."""
    return {
        "accounts": config.enabled,
        "google": bool(config.google_client_id),
        "first": config.enabled and not config.allowed and await accounts.has_no_staff(),
    }


@app.get("/auth/accounts", dependencies=[HasAccounts])
async def list_accounts(_: Manager) -> list[AccountView]:
    return [AccountView.model_validate(a, from_attributes=True) for a in await accounts.everyone()]


async def _someone_else(account_id: uuid.UUID, user: Manager) -> uuid.UUID:
    """Managers cannot change themselves, so there is always one left."""
    account = await accounts.get(account_id)
    if account is None:
        raise HTTPException(404, "This account no longer exists.")
    if account.email == user.email:
        raise HTTPException(400, "You cannot change your own account. Ask another manager.")
    return account_id


async def _another_staff_member(account_id: Annotated[uuid.UUID, Depends(_someone_else)]) -> uuid.UUID:
    """Anyone can sign up as a shopper, so one click must not be able to turn a shopper into a manager."""
    account = await accounts.get(account_id)
    if account is None or account.role not in STAFF:
        raise HTTPException(400, "Only staff accounts can become managers.")
    return account_id


OtherAccount = Annotated[uuid.UUID, Depends(_someone_else)]


@app.patch("/auth/accounts/{account_id}", dependencies=[HasAccounts])
async def change_role(account_id: Annotated[uuid.UUID, Depends(_another_staff_member)], change: RoleChange) -> AccountView:
    account = await accounts.set_role(account_id, change.role)
    if account is None:
        raise HTTPException(404, "This account no longer exists.")
    return AccountView.model_validate(account, from_attributes=True)


@app.delete("/auth/accounts/{account_id}", status_code=204, dependencies=[HasAccounts])
async def remove_account(account_id: OtherAccount) -> None:
    await accounts.remove(account_id)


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
    """For nginx auth_request in front of the dashboard's data: 204 to allow, 401 or 403 to refuse."""
    if user.role not in STAFF:
        raise HTTPException(403, "this page is for the store's staff")
    if x_original_method.upper() not in SAFE_METHODS and user.role != "manager":
        raise HTTPException(403, "only a manager can change this")
    return Response(status_code=204, headers={"X-User-Email": user.email})


@app.get("/auth/verify-shop", status_code=204)
def verify_shop(user: CurrentUser):
    """For nginx auth_request in front of the storefront, which decides by itself what each role may do.

    The id is the account's, not the email: someone who signs up later with a removed person's email is a new person.
    """
    return Response(status_code=204, headers={
        "X-User-Email": user.email, "X-User-Role": user.role, "X-User-Id": str(user.account_id or user.email)})

<!-- repo-header -->
# dsd-auth

Part of Dead Stock Doctor: the whole system, its docs and how to run it are in [dead-stock-doctor/dsd-platform](https://github.com/dead-stock-doctor/dsd-platform).

**In short:**

- Sign-in for the manager dashboard and the business portal.
- Google sign-in (optional) or local accounts; issues signed JWTs that nginx checks on every request.
- Roles: staff (manager, viewer) and approved businesses.
- Needs its own signing key (`JWT_PRIVATE_KEY` or a mounted key file), never committed.
- Owner: team-orchestration.

- **Owner:** Mohammad (B), team `@dead-stock-doctor/team-orchestration`
- **Port:** 8001
- **Image:** `ghcr.io/dead-stock-doctor/dsd-auth:<git sha>` (and `:main`)

## Endpoints

- `GET /.well-known/jwks.json`
- `GET /auth/accounts`
- `DELETE /auth/accounts/{account_id}`
- `PATCH /auth/accounts/{account_id}`
- `GET /auth/callback`
- `GET /auth/login`
- `POST /auth/logout`
- `GET /auth/me`
- `GET /auth/options`
- `POST /auth/password`
- `POST /auth/signup`
- `GET /auth/verify`
- `GET /auth/verify-shop`
- `GET /health`

## Run

```sh
docker build -t dsd-auth . && docker run --env-file .env -p 8001:8001 dsd-auth
# or the whole system: see dsd-platform (make clone-all && make up)
```

## Test

```sh
uv sync
uv run ruff check .
uv run pytest -q
```

The database tests need Postgres with pgvector: set `DATABASE_URL` and `TEST_DATABASE_URL` to `postgresql+asyncpg://dsd:dsd@localhost:5432/dsd` (CI starts `pgvector/pgvector:pg16`); without them they skip or use SQLite.

<!-- /repo-header -->

# auth

Email and password accounts, Google sign-in (code flow with PKCE) with an allow-list, and an 8-hour RS256 session.

- **Owner:** B
- **Port:** 8001 (compose profile `stretch`)

| Endpoint | Purpose |
|---|---|
| `GET /auth/login` | Sends the browser to Google |
| `POST /auth/signup` | Creates an account. The first one is the manager; later ones may only view |
| `POST /auth/password` | Email and password sign-in. Five wrong tries lock that email for 15 minutes |
| `GET /auth/options` | What the sign-in pages should offer |
| `GET /auth/accounts`, `PATCH` and `DELETE /auth/accounts/{id}` | For managers: approve, make view only, remove |
| `GET /auth/callback` | Google returns here; sets the session cookie and opens the app |
| `GET /.well-known/jwks.json` | Public key for checking our tokens |
| `GET /auth/me`, `POST /auth/logout` | Used by the web app |
| `GET /auth/verify` | nginx asks this before forwarding an `/api` request |

## Turning it on

With nothing set, sign-in is off and everyone is a demo manager. Settings go in `.env`:

| Variable | Value |
|---|---|
| `JWT_PRIVATE_KEY_PATH` | Turns on accounts. An RSA key: `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt.pem`. Mount it into the container and never commit it |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Also turns on Google. From an OAuth web client with the redirect `http://localhost:5173/api/auth/callback` |
| `ALLOWED_EMAILS` | Who may use Google: `boss@example.com,clerk@example.com:viewer`. Without a suffix, the person is a manager |

Google needs all four; with only some of them the service refuses to start. Then create your own account at once:
**whoever signs up first is the manager** (unless `ALLOWED_EMAILS` already names people).

Sign-up does not check that a person owns the email they type. That is why new accounts may only view, and why an
account never gets a role from `ALLOWED_EMAILS`. Accounts are in the Postgres table `auth.account`, which this
service creates. `scripts/seed.py --reset` does not touch it.

Viewers may read; managers may also approve and change lessons. Only requests through the web app's nginx
(:5173) are checked. The other services publish their ports on this computer only (D43), without a check. Test: `uv run pytest`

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

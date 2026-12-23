# auth

Google sign-in (code flow with PKCE), an email allow-list and an 8-hour RS256 session.

- **Owner:** B
- **Port:** 8001 (compose profile `stretch`)

| Endpoint | Purpose |
|---|---|
| `GET /auth/login` | Sends the browser to Google |
| `GET /auth/callback` | Google returns here; sets the session cookie and opens the app |
| `GET /.well-known/jwks.json` | Public key for checking our tokens |
| `GET /auth/me`, `POST /auth/logout` | Used by the web app |
| `GET /auth/verify` | nginx asks this before forwarding an `/api` request |

## Turning it on

With none of these set, sign-in is off and everyone is a demo manager. With only some set, the service
refuses to start. Create a Google OAuth web client with the redirect
`http://localhost:5173/api/auth/callback`, then fill in `.env`:

| Variable | Value |
|---|---|
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | From the Google client |
| `ALLOWED_EMAILS` | `boss@example.com,clerk@example.com:viewer`. Without a suffix, the person is a manager |
| `JWT_PRIVATE_KEY_PATH` | An RSA key: `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt.pem`. Mount it into the container and never commit it |

Viewers may read; managers may also approve and change lessons. Only requests through the web app's nginx
(:5173) are checked. The ports the services publish on the laptop stay open. Test: `uv run pytest`

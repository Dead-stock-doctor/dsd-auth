# auth

Auth (stretch): Google sign-in, JWT issuer.

- **Owner:** B
- **Port:** 8001 (compose profile `stretch`)

## Endpoints

- `GET /health`
- `GET /auth/login`
- `GET /auth/callback`
- `GET /.well-known/jwks.json`

Stub endpoints answer **501** `{"todo": "B"}`; request and response models come from `dsd_contracts.api` (see `docs/spec/03-http-apis.md`).

## Run

```bash
uv sync --all-packages            # from the repo root
cd services/auth
uv run pytest
uv run uvicorn app.main:app --reload --port 8001
```

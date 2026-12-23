"""auth (B, :8001): Auth (stretch): Google sign-in, JWT issuer. Stub: endpoints answer 501 until B builds them."""
from fastapi import FastAPI
from fastapi.responses import JSONResponse

SERVICE, OWNER = "auth", "B"
app = FastAPI(title="auth", description="Auth (stretch): Google sign-in, JWT issuer")


def todo() -> JSONResponse:
    return JSONResponse(status_code=501, content={"todo": OWNER})


@app.get("/health")
async def health() -> dict:
    return {"service": SERVICE, "status": "ok"}


@app.get("/auth/login")
async def login():
    return todo()


@app.get("/auth/callback")
async def callback():
    return todo()


@app.get("/.well-known/jwks.json")
async def jwks():
    return todo()

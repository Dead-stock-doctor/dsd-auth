from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app import accounts, main, passwords
from app.main import app, get_settings
from app.passwords import Attempts
from app.settings import Settings

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PASSWORD = "correct horse battery"


async def _empty():
    await accounts.create_tables()
    async with accounts.engine.begin() as conn:
        await conn.execute(accounts.Account.__table__.delete())


@pytest.fixture
def server(tmp_path, monkeypatch):
    path = tmp_path / "jwt.pem"
    path.write_bytes(KEY.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    monkeypatch.setitem(passwords.COST, "n", 2)  # the real cost is slow on purpose
    monkeypatch.setattr(main, "guesses", Attempts(5, 60))
    monkeypatch.setattr(main, "sign_ups", Attempts(20, 60))
    use(path)
    with TestClient(app, follow_redirects=False) as client:
        client.portal.call(_empty)
        yield client
        client.portal.call(accounts.engine.dispose)
    app.dependency_overrides.clear()


def use(path, **values):
    config = Settings(_env_file=None, jwt_private_key_path=str(path), **values)
    app.dependency_overrides[get_settings] = lambda: config


def sign_up(client, email, password=PASSWORD):
    client.cookies.clear()
    return client.post("/auth/signup", json={"email": email, "password": password})


def enter(client, email, password=PASSWORD):
    client.cookies.clear()
    return client.post("/auth/password", json={"email": email, "password": password})


def verify(client, method="GET"):
    return client.get("/auth/verify", headers={"X-Original-Method": method}).status_code


def ids(client):
    return {a["email"]: a["id"] for a in client.get("/auth/accounts").json()}


@pytest.fixture
def shop(server):
    """A manager and a viewer. The manager is signed in."""
    sign_up(server, "boss@shop.test")
    sign_up(server, "clerk@shop.test")
    enter(server, "boss@shop.test")
    return server


def test_only_the_first_account_is_a_manager(server):
    assert server.get("/auth/options").json() == {"accounts": True, "google": False, "first": True}
    assert verify(server) == 401
    first = sign_up(server, " Boss@shop.test ")
    assert first.status_code == 201
    assert first.json() == {"email": "boss@shop.test", "role": "manager", "signed_in": True}
    assert verify(server, "POST") == 204
    assert server.get("/auth/options").json()["first"] is False
    assert sign_up(server, "clerk@shop.test").json()["role"] == "viewer"
    assert verify(server) == 204
    assert verify(server, "POST") == 403


def test_a_manager_approves_and_removes_someone_at_once(shop):
    clerk = ids(shop)["clerk@shop.test"]
    boss_cookie = shop.cookies["dsd_session"]
    enter(shop, "clerk@shop.test")
    clerk_cookie = shop.cookies["dsd_session"]

    def as_(cookie):
        shop.cookies.clear()
        shop.cookies.set("dsd_session", cookie)

    as_(boss_cookie)
    assert shop.patch(f"/auth/accounts/{clerk}", json={"role": "manager"}).json()["role"] == "manager"
    as_(clerk_cookie)
    assert verify(shop, "POST") == 204
    as_(boss_cookie)
    assert shop.delete(f"/auth/accounts/{clerk}").status_code == 204
    assert shop.delete(f"/auth/accounts/{clerk}").status_code == 404
    as_(clerk_cookie)
    assert verify(shop) == 401
    sign_up(shop, "clerk@shop.test")  # a new account with that email does not revive the old session
    as_(clerk_cookie)
    assert verify(shop) == 401


def test_a_viewer_cannot_see_or_change_accounts(shop):
    boss = ids(shop)["boss@shop.test"]
    clerk = ids(shop)["clerk@shop.test"]
    enter(shop, "clerk@shop.test")
    assert shop.get("/auth/accounts").status_code == 403
    assert shop.patch(f"/auth/accounts/{clerk}", json={"role": "manager"}).status_code == 403
    assert shop.delete(f"/auth/accounts/{boss}").status_code == 403
    shop.cookies.clear()
    assert shop.get("/auth/accounts").status_code == 401


def test_a_manager_cannot_lock_everyone_out(shop):
    boss = ids(shop)["boss@shop.test"]
    assert shop.patch(f"/auth/accounts/{boss}", json={"role": "viewer"}).status_code == 400
    assert shop.delete(f"/auth/accounts/{boss}").status_code == 400


def test_hashes_never_leave_the_service(shop):
    assert set(shop.get("/auth/accounts").json()[0]) == {"id", "email", "role", "created_at"}


def test_the_same_email_cannot_sign_up_twice(shop):
    assert sign_up(shop, "BOSS@shop.test", "another password").status_code == 409
    assert enter(shop, "boss@shop.test").status_code == 200


@pytest.mark.parametrize("email, password", [("boss", PASSWORD), ("a b@c.d", PASSWORD), ("a@b.c", "short")])
def test_bad_sign_ups_are_refused(server, email, password):
    assert sign_up(server, email, password).status_code == 422


def test_wrong_password_and_unknown_email_look_the_same(shop):
    wrong, unknown = enter(shop, "boss@shop.test", "nope"), enter(shop, "nobody@shop.test")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert verify(shop) == 401


def test_guessing_is_stopped_for_that_email_only(shop):
    for _ in range(5):
        assert enter(shop, "boss@shop.test", "nope").status_code == 401
    assert enter(shop, "boss@shop.test").status_code == 429
    assert enter(shop, "clerk@shop.test").status_code == 200


def test_sign_ups_are_limited(server, monkeypatch):
    monkeypatch.setattr(main, "sign_ups", Attempts(1, 60))
    assert sign_up(server, "a@shop.test").status_code == 201
    assert sign_up(server, "b@shop.test").status_code == 429


def test_an_account_never_gets_the_allow_lists_role(server, tmp_path):
    google = {"google_client_id": "c", "google_client_secret": "s", "allowed_emails": "boss@shop.test"}
    sign_up(server, "first@shop.test")
    sign_up(server, "boss@shop.test")
    use(tmp_path / "jwt.pem", **google)  # the email joins the allow-list after someone took it
    assert verify(server) == 204
    assert verify(server, "POST") == 403
    assert sign_up(server, "boss@shop.test").status_code == 409
    server.portal.call(_empty)
    assert sign_up(server, "new@shop.test").json()["role"] == "viewer"  # Google already has a manager


def test_only_one_first_manager_when_two_sign_up_at_once(server):
    if not accounts.is_postgres:
        pytest.skip("needs TEST_DATABASE_URL")

    def go(n):
        return server.post("/auth/signup", json={"email": f"p{n}@shop.test", "password": PASSWORD}).json()["role"]

    with ThreadPoolExecutor(8) as pool:
        assert sorted(pool.map(go, range(8))) == ["manager"] + ["viewer"] * 7


def test_everything_is_off_without_a_key(server):
    app.dependency_overrides[get_settings] = lambda: Settings(_env_file=None)
    assert server.get("/auth/options").json() == {"accounts": False, "google": False, "first": False}
    assert sign_up(server, "a@shop.test").status_code == 503
    assert enter(server, "a@shop.test").status_code == 503
    assert server.get("/auth/accounts").status_code == 503


def join(client, email, kind):
    client.cookies.clear()
    return client.post("/auth/signup", json={"email": email, "password": PASSWORD, "kind": kind})


@pytest.mark.parametrize("kind", ["customer", "business"])
def test_shoppers_get_the_storefront_and_never_the_dashboard(server, kind):
    r = join(server, "new@example.com", kind)
    assert r.status_code == 201 and r.json() == {"email": "new@example.com", "role": kind, "signed_in": True}
    assert verify(server) == 403 and verify(server, "POST") == 403
    assert server.get("/auth/accounts").status_code == 403
    shop = server.get("/auth/verify-shop")
    assert shop.status_code == 204 and shop.headers["x-user-role"] == kind
    assert shop.headers["x-user-id"] != "new@example.com"
    server.cookies.clear()
    assert server.get("/auth/verify-shop").status_code == 401


def test_the_first_staff_account_is_the_manager_even_after_shoppers(server):
    join(server, "asha@example.com", "customer")
    assert server.get("/auth/options").json()["first"] is True
    assert sign_up(server, "boss@example.com").json()["role"] == "manager"
    assert sign_up(server, "clerk@example.com").json()["role"] == "viewer"


def test_a_shopper_cannot_be_made_a_manager_but_can_be_removed(server):
    sign_up(server, "boss@example.com")
    join(server, "asha@example.com", "customer")
    enter(server, "boss@example.com")
    asha = ids(server)["asha@example.com"]
    assert server.patch(f"/auth/accounts/{asha}", json={"role": "manager"}).status_code == 400
    assert server.patch(f"/auth/accounts/{asha}", json={"role": "business"}).status_code in (400, 422)
    assert server.delete(f"/auth/accounts/{asha}").status_code == 204


def test_nobody_can_ask_to_be_a_manager(server):
    assert join(server, "x@example.com", "manager").status_code == 422

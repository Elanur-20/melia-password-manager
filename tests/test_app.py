from app.crypto import decrypt
from app.extensions import db
from app.models import User, VaultEntry

from .conftest import login, logout, register


def test_home_page_is_public(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"Strong Password Generator" in res.data


def test_security_headers(client):
    res = client.get("/")
    assert res.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]


def test_register_hashes_master_password(client):
    res = register(client)
    assert b"My Vault" in res.data
    user = db.session.execute(db.select(User).filter_by(username="ela")).scalar_one()
    assert user.password_hash != "CorrectHorse!42"
    assert user.check_password("CorrectHorse!42")


def test_register_validation(client):
    assert register(client, password="short").status_code == 400
    assert register(client, confirm="different-password").status_code == 400
    assert register(client, username="x").status_code == 400
    register(client)
    logout(client)
    res = register(client)  # duplicate username
    assert res.status_code == 400
    assert b"already taken" in res.data


def test_login_and_logout(client):
    register(client)
    logout(client)
    assert client.post("/login", data={"username": "ela", "password": "wrong"}).status_code == 401
    assert b"My Vault" in login(client).data
    logout(client)
    res = client.get("/vault/")
    assert res.status_code == 302
    assert "/login" in res.headers["Location"]


def test_login_rejects_open_redirect(client):
    register(client)
    logout(client)
    res = client.post(
        "/login?next=https://evil.example.com",
        data={"username": "ela", "password": "CorrectHorse!42"},
    )
    assert res.headers["Location"].endswith("/vault/")


def test_vault_entry_is_encrypted_and_revealable(client):
    register(client)
    client.post("/vault/add", data={"site": "github.com", "username": "ela", "password": "s3cret!"})

    entry = db.session.execute(db.select(VaultEntry)).scalar_one()
    assert entry.encrypted_password != "s3cret!"
    assert decrypt(entry.encrypted_password) == "s3cret!"

    res = client.post(f"/vault/{entry.id}/reveal")
    assert res.get_json() == {"password": "s3cret!"}
    assert res.headers["Cache-Control"] == "no-store"


def test_vault_requires_site_and_password(client):
    register(client)
    client.post("/vault/add", data={"site": "", "password": "x"})
    client.post("/vault/add", data={"site": "example.com", "password": ""})
    assert db.session.execute(db.select(VaultEntry)).first() is None


def test_edit_keeps_password_when_left_empty(client):
    register(client)
    client.post("/vault/add", data={"site": "old.com", "password": "keep-me"})
    entry = db.session.execute(db.select(VaultEntry)).scalar_one()

    client.post(f"/vault/{entry.id}/edit", data={"site": "new.com", "username": "", "password": ""})
    db.session.refresh(entry)
    assert entry.site == "new.com"
    assert decrypt(entry.encrypted_password) == "keep-me"

    client.post(f"/vault/{entry.id}/edit", data={"site": "new.com", "password": "changed"})
    db.session.refresh(entry)
    assert decrypt(entry.encrypted_password) == "changed"


def test_delete_entry(client):
    register(client)
    client.post("/vault/add", data={"site": "temp.com", "password": "x"})
    entry_id = db.session.execute(db.select(VaultEntry)).scalar_one().id
    client.post(f"/vault/{entry_id}/delete")
    assert db.session.get(VaultEntry, entry_id) is None


def test_users_cannot_access_each_others_entries(client):
    register(client, username="alice")
    client.post("/vault/add", data={"site": "alice.com", "password": "alice-pw"})
    entry_id = db.session.execute(db.select(VaultEntry)).scalar_one().id
    logout(client)

    register(client, username="mallory")
    assert client.post(f"/vault/{entry_id}/reveal").status_code == 404
    assert client.get(f"/vault/{entry_id}/edit").status_code == 404
    assert client.post(f"/vault/{entry_id}/delete").status_code == 404
    assert b"alice.com" not in client.get("/vault/").data
    assert db.session.get(VaultEntry, entry_id) is not None

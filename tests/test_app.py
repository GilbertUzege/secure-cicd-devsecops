"""Security regression tests: each test replays an attack and proves it no longer works."""
import importlib
import os
import secrets
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    # Fresh random secrets per test - no credential ever appears in the repo
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("API_TOKEN", token)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "notes.db"))
    import config
    import app as app_module
    importlib.reload(config)
    importlib.reload(app_module)
    app_module.app.config["TESTING"] = True
    test_client = app_module.app.test_client()
    test_client.auth = {"X-API-Token": token}
    return test_client


def add(client, owner, body):
    return client.post("/notes", json={"owner": owner, "body": body}, headers=client.auth)


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_missing_secret_fails_closed(client, monkeypatch):
    import config
    monkeypatch.delenv("SECRET_KEY")
    with pytest.raises(KeyError):
        importlib.reload(config)


def test_wrong_token_rejected(client):
    r = client.post("/notes", json={"owner": "mallory", "body": "x"}, headers={"X-API-Token": "guessed-value"})
    assert r.status_code == 401


def test_create_and_list(client):
    assert add(client, "alice", "hello").status_code == 201
    assert client.get("/notes?owner=alice").get_json()[0]["body"] == "hello"


def test_sql_injection_returns_nothing(client):
    add(client, "alice", "alice private note")
    assert client.get("/notes", query_string={"owner": "x' OR '1'='1"}).get_json() == []


def test_template_injection_not_evaluated(client):
    greeting = client.get("/greet", query_string={"name": "{{7*7}}"}).get_json()["greeting"]
    assert "{{7*7}}" in greeting
    assert "49" not in greeting


def test_ping_endpoint_removed(client):
    assert client.get("/ping", query_string={"host": "127.0.0.1;id"}).status_code == 404


def test_yaml_python_object_rejected(client):
    payload = "!!python/object/apply:os.system ['id']"
    r = client.post("/import", data=payload, headers=client.auth)
    assert r.status_code == 400


def test_import_requires_auth(client):
    r = client.post("/import", data="- {owner: a, body: b}")
    assert r.status_code == 401


def test_import_valid_yaml(client):
    r = client.post("/import", data="- {owner: bob, body: hi}\n- {owner: bob, body: there}", headers=client.auth)
    assert r.get_json() == {"imported": 2}


def test_debug_mode_off(client):
    import app as app_module
    assert app_module.app.debug is False
    
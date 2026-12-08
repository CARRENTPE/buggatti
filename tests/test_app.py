"""Integration tests. They need a real PostgreSQL reachable at TEST_DATABASE_URL.

    TEST_DATABASE_URL=postgresql://... pytest -q

Every table in that database named in schema.sql is TRUNCATED between tests,
so never point this at production.
"""

import csv
import io
import os
import sys
from pathlib import Path

import psycopg
import pytest
from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parent.parent
TEST_DB = os.environ.get("TEST_DATABASE_URL")
if not TEST_DB:
    pytest.skip("TEST_DATABASE_URL not set", allow_module_level=True)

os.environ.update({
    "DATABASE_URL": TEST_DB,
    "SECRET_KEY": "test-secret-key-not-for-production",
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD_HASH": generate_password_hash("correct horse battery"),
    "TRUST_PROXY": "none",
    "RATE_LIMIT_VISIT_PER_MIN": "5",
    "RATE_LIMIT_CONSENT_PER_MIN": "5",
    "RATE_LIMIT_LOGIN_PER_15MIN": "3",
})
sys.path.insert(0, str(ROOT / "api"))
from api import index  # noqa: E402

CHROME_ANDROID = ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/131.0.6778.81 Mobile Safari/537.36")
FIREFOX_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"


@pytest.fixture(scope="session", autouse=True)
def schema():
    with psycopg.connect(TEST_DB, autocommit=True, prepare_threshold=None) as c:
        c.execute((ROOT / "schema.sql").read_text())


@pytest.fixture(autouse=True)
def clean():
    with psycopg.connect(TEST_DB, autocommit=True, prepare_threshold=None) as c:
        c.execute("truncate visits, rate_limits")
    yield


@pytest.fixture
def client():
    index.app.config["TESTING"] = True
    return index.app.test_client()


def query(sql, params=()):
    with psycopg.connect(TEST_DB, autocommit=True, prepare_threshold=None) as c:
        return c.execute(sql, params).fetchall()


def new_visit(client, ip="203.0.113.7", ua=CHROME_ANDROID, **body):
    payload = {"language": "en-GB", "referrer": "https://example.com/chat"}
    payload.update(body)
    return client.post("/api/visit", json=payload,
                       headers={"User-Agent": ua}, environ_base={"REMOTE_ADDR": ip})


def login(client, password="correct horse battery", ip="198.51.100.1"):
    page = client.get("/admin", environ_base={"REMOTE_ADDR": ip})
    token = page.get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    return client.post("/admin/login", data={
        "csrf_token": token, "username": "admin", "password": password,
    }, environ_base={"REMOTE_ADDR": ip})


# --------------------------------------------------------------------------- #
# Visitor submission & persistence
# --------------------------------------------------------------------------- #
def test_index_shows_disclosure(client):
    r = client.get("/")
    html = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "This visit is being recorded" in html
    assert "public IP address" in html
    assert "Never collected" in html
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]


def test_visit_is_persisted_with_server_observed_ip(client):
    r = new_visit(client)
    assert r.status_code == 201
    token = r.get_json()["visit_id"]
    rows = query("select host(ip_address), browser, browser_version, os, device, language, "
                 "referrer, consent_status, screen_width from visits where visit_token = %s",
                 (token,))
    assert rows == [("203.0.113.7", "Chrome", "131.0.6778.81", "Android 14", "mobile",
                     "en-GB", "https://example.com/chat", "pending", None)]


def test_spoofed_forwarding_headers_are_ignored(client):
    r = client.post("/api/visit", json={}, environ_base={"REMOTE_ADDR": "203.0.113.9"},
                    headers={"X-Forwarded-For": "1.2.3.4", "X-Real-IP": "5.6.7.8"})
    assert r.status_code == 201
    assert query("select host(ip_address) from visits") == [("203.0.113.9",)]


def test_vercel_mode_uses_edge_header(client, monkeypatch):
    monkeypatch.setattr(index, "TRUST_PROXY", "vercel")
    r = client.post("/api/visit", json={}, environ_base={"REMOTE_ADDR": "10.0.0.1"},
                    headers={"X-Real-IP": "198.51.100.23", "X-Forwarded-For": "198.51.100.23"})
    assert r.status_code == 201
    assert query("select host(ip_address) from visits") == [("198.51.100.23",)]


def test_language_falls_back_to_accept_language(client):
    r = client.post("/api/visit", json={}, headers={"Accept-Language": "fr-FR,fr;q=0.9"})
    assert r.status_code == 201
    assert query("select language from visits") == [("fr-FR",)]


def test_user_agent_parsing():
    assert index.parse_user_agent(FIREFOX_WIN) == {
        "browser": "Firefox", "browser_version": "133.0", "os": "Windows 10/11", "device": "desktop"}
    iphone = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
              "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1")
    assert index.parse_user_agent(iphone) == {
        "browser": "Safari", "browser_version": "17.5", "os": "iOS 17.5", "device": "mobile"}
    assert index.parse_user_agent("curl/8.4.0")["device"] == "bot"
    assert index.parse_user_agent("")["device"] == "unknown"


# --------------------------------------------------------------------------- #
# Consent
# --------------------------------------------------------------------------- #
def test_consent_granted_records_screen(client):
    token = new_visit(client).get_json()["visit_id"]
    r = client.post("/api/consent", json={"visit_id": token, "decision": "granted",
                                          "screen_width": 1080, "screen_height": 2400})
    assert r.status_code == 200
    rows = query("select consent_status, screen_width, screen_height, consent_at is not null "
                 "from visits")
    assert rows == [("granted", 1080, 2400, True)]


def test_consent_declined_records_no_screen(client):
    token = new_visit(client).get_json()["visit_id"]
    r = client.post("/api/consent", json={"visit_id": token, "decision": "declined"})
    assert r.status_code == 200
    assert query("select consent_status, screen_width from visits") == [("declined", None)]


def test_declined_with_screen_is_rejected(client):
    token = new_visit(client).get_json()["visit_id"]
    r = client.post("/api/consent", json={"visit_id": token, "decision": "declined",
                                          "screen_width": 100, "screen_height": 100})
    assert r.status_code == 400
    assert query("select consent_status from visits") == [("pending",)]


def test_consent_cannot_be_changed_once_recorded(client):
    token = new_visit(client).get_json()["visit_id"]
    client.post("/api/consent", json={"visit_id": token, "decision": "declined"})
    r = client.post("/api/consent", json={"visit_id": token, "decision": "granted",
                                          "screen_width": 1, "screen_height": 1})
    assert r.status_code == 409
    assert query("select consent_status from visits") == [("declined",)]


def test_consent_unknown_visit(client):
    r = client.post("/api/consent", json={
        "visit_id": "00000000-0000-4000-8000-000000000000", "decision": "declined"})
    assert r.status_code == 404


# --------------------------------------------------------------------------- #
# Invalid requests
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("kwargs", [
    {"data": "language=en", "content_type": "application/x-www-form-urlencoded"},
    {"data": "not json", "content_type": "application/json"},
    {"json": ["a list"]},
    {"json": {"language": "en", "ip": "1.1.1.1"}},          # unknown field
    {"json": {"language": "<script>"}},
    {"json": {"language": 5}},
    {"json": {"referrer": "javascript:alert(1)"}},
    {"json": {"referrer": "https://x.com/" + "a" * 3000}},
])
def test_invalid_visit_payloads(client, kwargs):
    r = client.post("/api/visit", **kwargs)
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()["ok"] is False
    assert query("select count(*) from visits") == [(0,)]


@pytest.mark.parametrize("body", [
    {"visit_id": "not-a-uuid", "decision": "declined"},
    {"visit_id": "00000000-0000-4000-8000-000000000000", "decision": "maybe"},
    {"visit_id": "00000000-0000-4000-8000-000000000000", "decision": "granted"},
    {"visit_id": "00000000-0000-4000-8000-000000000000", "decision": "granted",
     "screen_width": 0, "screen_height": 100},
    {"visit_id": "00000000-0000-4000-8000-000000000000", "decision": "granted",
     "screen_width": "1920", "screen_height": 1080},
    {"visit_id": "00000000-0000-4000-8000-000000000000", "decision": "granted",
     "screen_width": True, "screen_height": 1080},
])
def test_invalid_consent_payloads(client, body):
    assert client.post("/api/consent", json=body).status_code == 400


def test_oversized_body_rejected(client):
    r = client.post("/api/visit", data="x" * 20000, content_type="application/json")
    assert r.status_code == 413


def test_cross_origin_rejected(client):
    r = client.post("/api/visit", json={}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_wrong_method(client):
    assert client.get("/api/visit").status_code == 405


# --------------------------------------------------------------------------- #
# Rate limiting
# --------------------------------------------------------------------------- #
def test_visit_rate_limit_per_ip(client):
    codes = [new_visit(client, ip="203.0.113.50").status_code for _ in range(7)]
    assert codes == [201] * 5 + [429, 429]
    # A different IP is unaffected.
    assert new_visit(client, ip="203.0.113.51").status_code == 201
    assert query("select count(*) from visits") == [(6,)]


def test_login_rate_limit(client):
    codes = [login(client, password="wrong").status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]
    # Even the right password is refused while limited.
    assert login(client).status_code == 429


# --------------------------------------------------------------------------- #
# Admin authentication
# --------------------------------------------------------------------------- #
def test_admin_requires_login(client):
    new_visit(client)
    r = client.get("/admin")
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "Admin sign in" in html
    assert "203.0.113.7" not in html
    assert r.headers["Cache-Control"] == "no-store"
    assert client.get("/admin/export.csv").status_code == 401


def test_admin_wrong_password(client):
    r = login(client, password="nope")
    assert r.status_code == 401
    assert "Invalid username or password" in r.get_data(as_text=True)


def test_admin_login_without_csrf_rejected(client):
    r = client.post("/admin/login", data={"username": "admin",
                                          "password": "correct horse battery"})
    assert r.status_code == 400


def test_admin_dashboard_search_filter_logout(client):
    t1 = new_visit(client, ip="203.0.113.7").get_json()["visit_id"]
    new_visit(client, ip="198.51.100.99", ua=FIREFOX_WIN, language="de-DE")
    client.post("/api/consent", json={"visit_id": t1, "decision": "granted",
                                      "screen_width": 1080, "screen_height": 2400})

    assert login(client).status_code == 302
    html = client.get("/admin").get_data(as_text=True)
    assert "203.0.113.7" in html and "198.51.100.99" in html and "1080×2400" in html

    html = client.get("/admin?q=firefox").get_data(as_text=True)
    assert "198.51.100.99" in html and "203.0.113.7" not in html

    html = client.get("/admin?consent=granted").get_data(as_text=True)
    assert "203.0.113.7" in html and "198.51.100.99" not in html

    html = client.get("/admin?device=desktop").get_data(as_text=True)
    assert "198.51.100.99" in html and "203.0.113.7" not in html

    html = client.get("/admin?q=100%25_").get_data(as_text=True)   # wildcards are literal
    assert "No visits match" in html

    html = client.get("/admin?from=2000-01-01&to=2000-01-02").get_data(as_text=True)
    assert "No visits match" in html

    token = html.split('name="csrf_token" value="')[1].split('"')[0]
    assert client.post("/admin/logout", data={"csrf_token": token}).status_code == 302
    assert "Admin sign in" in client.get("/admin").get_data(as_text=True)


# --------------------------------------------------------------------------- #
# CSV export
# --------------------------------------------------------------------------- #
def test_csv_export_with_filter_and_formula_escaping(client):
    new_visit(client, ip="203.0.113.7", ua="=HYPERLINK(\"http://x\") Chrome/1.0")
    new_visit(client, ip="198.51.100.99", ua=FIREFOX_WIN)
    login(client)

    r = client.get("/admin/export.csv")
    assert r.status_code == 200
    assert r.mimetype == "text/csv"
    assert "attachment" in r.headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(r.get_data(as_text=True).lstrip("﻿"))))
    assert rows[0][:3] == ["id", "created_at_utc", "ip_address"]
    assert len(rows) == 3
    ua_cells = [row[-1] for row in rows[1:]]
    assert "'=HYPERLINK(\"http://x\") Chrome/1.0" in ua_cells

    r = client.get("/admin/export.csv?q=firefox")
    rows = list(csv.reader(io.StringIO(r.get_data(as_text=True).lstrip("﻿"))))
    assert len(rows) == 2 and rows[1][2] == "198.51.100.99"


# --------------------------------------------------------------------------- #
# Health
# --------------------------------------------------------------------------- #
def test_health_ok(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.get_json() == {"status": "ok", "database": "ok"}


def test_health_reports_db_down_without_leaking(client, monkeypatch):
    monkeypatch.setattr(index, "DATABASE_URL",
                        "postgresql://user:secretpw@127.0.0.1:1/none")
    r = client.get("/api/health")
    assert r.status_code == 503
    assert "secretpw" not in r.get_data(as_text=True)
    r = client.post("/api/visit", json={})
    assert r.status_code == 503 and "secretpw" not in r.get_data(as_text=True)

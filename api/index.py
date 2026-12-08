"""Scam Evidence Logger - Flask app for Vercel serverless (Python 3.12+).

Records disclosed, consent-aware visit metadata in Supabase PostgreSQL and
exposes a password-protected admin dashboard.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import ipaddress
import logging
import os
import re
import secrets
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pymysql
import pymysql.cursors
from flask import (
    Flask,
    Response,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash

ROOT = Path(__file__).resolve().parent.parent
log = logging.getLogger("evidence_logger")


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
def _load_dotenv(path: Path) -> None:
    """Minimal .env loader for local development only (never on Vercel).

    Values are taken literally (no interpolation), so password hashes that
    contain '$' survive unchanged. Existing environment variables win.
    """
    if os.environ.get("VERCEL") or not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        os.environ.setdefault(key, value)


_load_dotenv(ROOT / ".env")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


ON_VERCEL = bool(os.environ.get("VERCEL"))
DATABASE_URL = os.environ.get("DATABASE_URL", "")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "")
# "vercel": trust X-Real-IP / X-Forwarded-For, which Vercel's edge overwrites.
# "none":   use the TCP peer address only (local dev, or no proxy in front).
TRUST_PROXY = os.environ.get("TRUST_PROXY", "vercel" if ON_VERCEL else "none").lower()
NOTICE_CONTACT = os.environ.get("NOTICE_CONTACT", "").strip()[:200]

RATE_VISIT = _env_int("RATE_LIMIT_VISIT_PER_MIN", 10)
RATE_CONSENT = _env_int("RATE_LIMIT_CONSENT_PER_MIN", 10)
RATE_LOGIN = _env_int("RATE_LIMIT_LOGIN_PER_15MIN", 5)

PAGE_SIZE = 50
CSV_MAX_ROWS = 50_000


# --------------------------------------------------------------------------- #
# App
# --------------------------------------------------------------------------- #
app = Flask(
    __name__,
    template_folder=str(ROOT / "templates"),
    static_folder=str(ROOT / "static"),
    static_url_path="/static",
)

_secret = os.environ.get("SECRET_KEY", "")
if not _secret:
    if ON_VERCEL:
        # Fail closed: admin sessions cannot be signed safely without a key.
        log.error("SECRET_KEY is not set; admin login is disabled.")
    _secret = secrets.token_hex(32)  # per-process; sessions won't survive restarts
    ADMIN_LOGIN_ENABLED = bool(not ON_VERCEL and ADMIN_PASSWORD_HASH)
else:
    ADMIN_LOGIN_ENABLED = bool(ADMIN_PASSWORD_HASH)

app.config.update(
    SECRET_KEY=_secret,
    MAX_CONTENT_LENGTH=8 * 1024,  # JSON bodies and login forms are tiny
    SESSION_COOKIE_NAME="sel_admin",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1" if ON_VERCEL else "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    JSON_SORT_KEYS=False,
)


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
class DatabaseUnavailable(Exception):
    pass


def _mysql_connect_kwargs() -> dict:
    if DATABASE_URL:
        parts = urlsplit(DATABASE_URL)
        if parts.scheme not in ("mysql", "mysql+pymysql"):
            raise DatabaseUnavailable("DATABASE_URL must use mysql:// scheme")
        return {
            "host": parts.hostname or "127.0.0.1",
            "port": parts.port or 3306,
            "user": unquote(parts.username or ""),
            "password": unquote(parts.password or ""),
            "database": parts.path.lstrip("/"),
        }
    host = os.environ.get("DB_HOST", "")
    user = os.environ.get("DB_USER", "")
    database = os.environ.get("DB_NAME", "")
    if host and user and database:
        return {
            "host": host,
            "port": _env_int("DB_PORT", 3306),
            "user": user,
            "password": os.environ.get("DB_PASSWORD", ""),
            "database": database,
        }
    raise DatabaseUnavailable("DATABASE_URL not configured")


def db() -> pymysql.connections.Connection:
    """One short-lived MySQL connection per request (serverless friendly)."""
    if "db" not in g:
        kwargs = _mysql_connect_kwargs()
        try:
            g.db = pymysql.connect(
                **kwargs,
                charset="utf8mb4",
                autocommit=True,
                connect_timeout=5,
                cursorclass=pymysql.cursors.DictCursor,
            )
        except pymysql.MySQLError as exc:
            raise DatabaseUnavailable(str(exc)) from exc
    return g.db


@app.teardown_appcontext
def _close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:  # pragma: no cover
            pass


# --------------------------------------------------------------------------- #
# Client IP and rate limiting
# --------------------------------------------------------------------------- #
def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def client_ip() -> str:
    """Server-observed public IP.

    Client-supplied forwarding headers are ignored unless TRUST_PROXY=vercel,
    in which case Vercel's edge sets X-Real-IP / X-Forwarded-For itself and
    overwrites anything the client sent.
    """
    if TRUST_PROXY == "vercel":
        ip = _valid_ip(request.headers.get("X-Real-IP"))
        if ip:
            return ip
        xff = request.headers.get("X-Forwarded-For", "")
        ip = _valid_ip(xff.split(",")[0]) if xff else None
        if ip:
            return ip
    return _valid_ip(request.remote_addr) or "0.0.0.0"


def rate_limited(action: str, limit: int, window_seconds: int) -> bool:
    """Fixed-window counter stored in Postgres so it holds across instances.

    Returns True when the caller is over the limit. The IP is hashed so the
    counter table does not hold raw addresses.
    """
    if limit <= 0:
        return False
    key = hashlib.sha256(f"{action}|{client_ip()}|{app.secret_key}".encode()).hexdigest()[:32]
    bucket = f"{action}:{key}"
    with db().cursor() as cur:
        cur.execute(
            """
            insert into rate_limits (bucket, window_start, hits)
            values (%s, from_unixtime(floor(unix_timestamp(utc_timestamp()) / %s) * %s), 1)
            on duplicate key update hits = hits + 1
            """,
            (bucket, window_seconds, window_seconds),
        )
        cur.execute(
            """
            select hits from rate_limits
            where bucket = %s
              and window_start = from_unixtime(floor(unix_timestamp(utc_timestamp()) / %s) * %s)
            """,
            (bucket, window_seconds, window_seconds),
        )
        hits = cur.fetchone()["hits"]
        if secrets.randbelow(50) == 0:  # opportunistic cleanup, ~2% of calls
            cur.execute("delete from rate_limits where window_start < utc_timestamp() - interval 1 day")
    return hits > limit


# --------------------------------------------------------------------------- #
# User-Agent parsing (best effort, no external dependency)
# --------------------------------------------------------------------------- #
_BROWSERS = [
    ("Edge", r"Edg(?:e|A|iOS)?/([\d.]+)"),
    ("Opera", r"(?:OPR|Opera)/([\d.]+)"),
    ("Samsung Internet", r"SamsungBrowser/([\d.]+)"),
    ("Firefox", r"(?:Firefox|FxiOS)/([\d.]+)"),
    ("Chrome", r"(?:CriOS|Chrome)/([\d.]+)"),
    ("Safari", r"Version/([\d.]+).*Safari/"),
    ("Internet Explorer", r"(?:MSIE |Trident/.*rv:)([\d.]+)"),
]
_OS = [
    ("iPadOS", r"iPad.*OS ([\d_]+)"),
    ("iOS", r"(?:iPhone|iPod).*OS ([\d_]+)"),
    ("Android", r"Android ([\d.]+)"),
    ("Windows", r"Windows NT ([\d.]+)"),
    ("ChromeOS", r"CrOS \S+ ([\d.]+)"),
    ("macOS", r"Mac OS X ([\d_.]+)"),
    ("Linux", r"Linux()"),
]
_WINDOWS = {"10.0": "10/11", "6.3": "8.1", "6.2": "8", "6.1": "7"}


def parse_user_agent(ua: str) -> dict:
    browser, version, os_name = "Unknown", None, "Unknown"
    for name, pattern in _BROWSERS:
        m = re.search(pattern, ua)
        if m:
            browser, version = name, m.group(1)[:20]
            break
    for name, pattern in _OS:
        m = re.search(pattern, ua)
        if m:
            ver = (m.group(1) or "").replace("_", ".")
            if name == "Windows":
                ver = _WINDOWS.get(ver, ver)
            os_name = f"{name} {ver}".strip()[:40]
            break
    lower = ua.lower()
    if re.search(r"bot|crawl|spider|slurp|headless|curl|wget|python-requests", lower):
        device = "bot"
    elif "ipad" in lower or "tablet" in lower or ("android" in lower and "mobile" not in lower):
        device = "tablet"
    elif "mobi" in lower or "iphone" in lower or "android" in lower:
        device = "mobile"
    elif ua:
        device = "desktop"
    else:
        device = "unknown"
    return {"browser": browser, "browser_version": version, "os": os_name, "device": device}


# --------------------------------------------------------------------------- #
# Validation helpers
# --------------------------------------------------------------------------- #
_LANG_RE = re.compile(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8}){0,4}$")


class BadInput(Exception):
    pass


def json_body(allowed: set[str]) -> dict:
    if not request.is_json:
        raise BadInput("Content-Type must be application/json")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise BadInput("Body must be a JSON object")
    unknown = set(data) - allowed
    if unknown:
        raise BadInput(f"Unknown field(s): {', '.join(sorted(unknown))}")
    return data


def clean_language(value) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 35 or not _LANG_RE.match(value):
        raise BadInput("Invalid language")
    return value


def clean_referrer(value) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 2048:
        raise BadInput("Invalid referrer")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise BadInput("Invalid referrer")
    return value


def clean_dimension(value, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 20000:
        raise BadInput(f"Invalid {name}")
    return value


def clean_token(value) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError):
        raise BadInput("Invalid visit_id") from None


def same_origin_or_absent() -> bool:
    """Reject cross-site API calls. Browsers always send Origin on POST."""
    origin = request.headers.get("Origin")
    if not origin:
        return True
    return urlsplit(origin).netloc == request.host


def accept_language_fallback() -> str | None:
    header = request.headers.get("Accept-Language", "")
    first = header.split(",")[0].split(";")[0].strip()
    return first if first and len(first) <= 35 and _LANG_RE.match(first) else None


# --------------------------------------------------------------------------- #
# Security headers
# --------------------------------------------------------------------------- #
@app.after_request
def _security_headers(resp: Response):
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    )
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.path.startswith(("/admin", "/api")):
        resp.headers["Cache-Control"] = "no-store"
    if request.path.startswith("/admin"):
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
def api_error(status: int, message: str):
    return jsonify({"ok": False, "error": message}), status


@app.errorhandler(BadInput)
def _bad_input(exc):
    return api_error(400, str(exc))


@app.errorhandler(DatabaseUnavailable)
def _db_down(exc):
    log.error("database unavailable: %s", exc)
    if request.path.startswith("/api"):
        return api_error(503, "Service temporarily unavailable")
    return render_template("admin.html", view="error", message="Database unavailable."), 503


@app.errorhandler(HTTPException)
def _http_error(exc: HTTPException):
    if request.path.startswith("/api"):
        return api_error(exc.code or 500, exc.name)
    return exc


@app.errorhandler(Exception)
def _unhandled(exc):
    log.exception("unhandled error")
    if request.path.startswith("/api"):
        return api_error(500, "Internal error")
    return "Internal error", 500


# --------------------------------------------------------------------------- #
# Public routes
# --------------------------------------------------------------------------- #
@app.get("/")
def index():
    return render_template("index.html", contact=NOTICE_CONTACT)


@app.get("/favicon.ico")
def favicon():
    return "", 204


@app.post("/api/visit")
def api_visit():
    if not same_origin_or_absent():
        return api_error(403, "Cross-origin request rejected")
    if rate_limited("visit", RATE_VISIT, 60):
        return api_error(429, "Too many requests")
    data = json_body({"language", "referrer"})
    language = clean_language(data.get("language")) or accept_language_fallback()
    referrer = clean_referrer(data.get("referrer"))
    ua = request.headers.get("User-Agent", "")[:512]
    parsed = parse_user_agent(ua)

    token = str(uuid.uuid4())
    now_utc = datetime.now(timezone.utc)
    with db().cursor() as cur:
        cur.execute(
            """
            insert into visits (visit_token, created_at, ip_address, user_agent, browser,
                                browser_version, os, device, language, referrer)
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (token, now_utc.replace(tzinfo=None), client_ip(), ua or None, parsed["browser"],
             parsed["browser_version"], parsed["os"], parsed["device"], language, referrer),
        )
    return jsonify({
        "ok": True,
        "visit_id": token,
        "recorded_at": now_utc.isoformat(),
    }), 201


@app.post("/api/consent")
def api_consent():
    if not same_origin_or_absent():
        return api_error(403, "Cross-origin request rejected")
    if rate_limited("consent", RATE_CONSENT, 60):
        return api_error(429, "Too many requests")
    data = json_body({"visit_id", "decision", "screen_width", "screen_height"})
    token = clean_token(data.get("visit_id"))
    decision = data.get("decision")
    if decision not in ("granted", "declined"):
        raise BadInput("decision must be 'granted' or 'declined'")

    width = height = None
    if decision == "granted":
        width = clean_dimension(data.get("screen_width"), "screen_width")
        height = clean_dimension(data.get("screen_height"), "screen_height")
    elif "screen_width" in data or "screen_height" in data:
        raise BadInput("Screen size is only accepted with consent")

    with db().cursor() as cur:
        cur.execute(
            """
            update visits
               set consent_status = %s, consent_at = utc_timestamp(6),
                   screen_width = %s, screen_height = %s
             where visit_token = %s and consent_status = 'pending'
            """,
            (decision, width, height, token),
        )
        if cur.rowcount > 0:
            return jsonify({"ok": True, "consent_status": decision})
        cur.execute("select consent_status from visits where visit_token = %s", (token,))
        existing = cur.fetchone()
    if existing is None:
        return api_error(404, "Visit not found")
    return api_error(409, "Consent already recorded")


@app.get("/api/health")
def api_health():
    try:
        with db().cursor() as cur:
            cur.execute("select 1 as ok")
            cur.fetchone()
        return jsonify({"status": "ok", "database": "ok"})
    except (DatabaseUnavailable, pymysql.MySQLError):
        return jsonify({"status": "degraded", "database": "unavailable"}), 503


# --------------------------------------------------------------------------- #
# Admin
# --------------------------------------------------------------------------- #
def is_admin() -> bool:
    return session.get("admin") is True


def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf() -> None:
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(sent, expected):
        abort(400, "Invalid CSRF token")


def parse_filters(args) -> dict:
    f = {
        "q": (args.get("q") or "").strip()[:100],
        "consent": args.get("consent") or "",
        "device": args.get("device") or "",
        "date_from": args.get("from") or "",
        "date_to": args.get("to") or "",
    }
    if f["consent"] not in ("", "pending", "granted", "declined"):
        f["consent"] = ""
    if f["device"] not in ("", "desktop", "mobile", "tablet", "bot", "unknown"):
        f["device"] = ""
    for key in ("date_from", "date_to"):
        try:
            f[key] = date.fromisoformat(f[key]).isoformat() if f[key] else ""
        except ValueError:
            f[key] = ""
    return f


def build_where(f: dict) -> tuple[str, list]:
    clauses, params = [], []
    if f["q"]:
        like = "%" + f["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        clauses.append(
            "(ip_address like %s or browser like %s or os like %s "
            "or language like %s or referrer like %s or user_agent like %s)"
        )
        params += [like] * 6
    if f["consent"]:
        clauses.append("consent_status = %s")
        params.append(f["consent"])
    if f["device"]:
        clauses.append("device = %s")
        params.append(f["device"])
    if f["date_from"]:
        clauses.append("created_at >= %s")
        params.append(f["date_from"])
    if f["date_to"]:
        clauses.append("created_at < date_add(%s, interval 1 day)")
        params.append(f["date_to"])
    return ("where " + " and ".join(clauses)) if clauses else "", params


SELECT_COLUMNS = """
    id, created_at, ip_address, browser, browser_version, os,
    device, language, screen_width, screen_height, referrer, consent_status,
    consent_at, user_agent
"""


@app.route("/admin", methods=["GET"])
def admin():
    if not is_admin():
        return render_template(
            "admin.html", view="login", csrf=csrf_token(),
            login_enabled=ADMIN_LOGIN_ENABLED, error=None,
        )
    f = parse_filters(request.args)
    try:
        page = max(1, min(int(request.args.get("page", 1)), 100_000))
    except ValueError:
        page = 1
    where, params = build_where(f)
    with db().cursor() as cur:
        cur.execute("select count(*) as n from visits")
        total = cur.fetchone()["n"]
        cur.execute(
            """select coalesce(sum(case when consent_status = 'granted'  then 1 else 0 end), 0) as granted,
                      coalesce(sum(case when consent_status = 'declined' then 1 else 0 end), 0) as declined,
                      coalesce(sum(case when consent_status = 'pending'  then 1 else 0 end), 0) as pending,
                      count(distinct ip_address) as unique_ips
                 from visits"""
        )
        stats = cur.fetchone()
        cur.execute(f"select count(*) as n from visits {where}", params)
        matched = cur.fetchone()["n"]
        cur.execute(
            f"select {SELECT_COLUMNS} from visits {where} "
            "order by created_at desc, id desc limit %s offset %s",
            params + [PAGE_SIZE, (page - 1) * PAGE_SIZE],
        )
        rows = cur.fetchall()
    pages = max(1, -(-matched // PAGE_SIZE))
    return render_template(
        "admin.html", view="dashboard", rows=rows, total=total, stats=stats,
        matched=matched, page=page, pages=pages, f=f, csrf=csrf_token(),
        username=ADMIN_USERNAME,
    )


@app.post("/admin/login")
def admin_login():
    check_csrf()
    if not ADMIN_LOGIN_ENABLED:
        abort(503, "Admin login is not configured")
    if rate_limited("login", RATE_LOGIN, 15 * 60):
        return render_template(
            "admin.html", view="login", csrf=csrf_token(), login_enabled=True,
            error="Too many attempts. Try again in 15 minutes.",
        ), 429
    username = request.form.get("username", "")[:100]
    password = request.form.get("password", "")[:200]
    user_ok = hmac.compare_digest(username.encode(), ADMIN_USERNAME.encode())
    try:
        pass_ok = check_password_hash(ADMIN_PASSWORD_HASH, password)
    except (ValueError, TypeError):
        pass_ok = False
    if not (user_ok and pass_ok):
        return render_template(
            "admin.html", view="login", csrf=csrf_token(), login_enabled=True,
            error="Invalid username or password.",
        ), 401
    session.clear()  # rotate session on privilege change
    session.permanent = True
    session["admin"] = True
    session["csrf"] = secrets.token_urlsafe(32)
    return redirect(url_for("admin"))


@app.post("/admin/logout")
def admin_logout():
    check_csrf()
    session.clear()
    return redirect(url_for("admin"))


_CSV_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = str(value)
    # Neutralise spreadsheet formula injection from attacker-controlled fields.
    return "'" + text if text.startswith(_CSV_DANGEROUS) else text


@app.get("/admin/export.csv")
def admin_export():
    if not is_admin():
        abort(401)
    f = parse_filters(request.args)
    where, params = build_where(f)
    header = ["id", "created_at_utc", "ip_address", "browser", "browser_version", "os",
              "device", "language", "screen_width", "screen_height", "referrer",
              "consent_status", "consent_at_utc", "user_agent"]
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(header)
    with db().cursor() as cur:
        cur.execute(
            f"select {SELECT_COLUMNS} from visits {where} "
            "order by created_at desc, id desc limit %s",
            params + [CSV_MAX_ROWS],
        )
        for row in cur:
            writer.writerow([_csv_cell(v) for v in row.values()])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Response(
        "﻿" + out.getvalue(),  # BOM so Excel reads UTF-8 correctly
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="visits-{stamp}.csv"'},
    )


@app.template_filter("utc")
def _fmt_utc(value):
    if not value:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


if __name__ == "__main__":  # local development: python api/index.py
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)

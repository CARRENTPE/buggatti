# Scam Evidence Logger

A small Flask app that records **disclosed** visit metadata from a link you share (for example with someone you believe is scamming you), stores it in Supabase PostgreSQL, and shows it on a password-protected admin dashboard with search, filters and CSV export. It runs on Vercel's free plan at a `*.vercel.app` URL.

The visitor page states plainly what is recorded. Nothing is hidden, and no camera, microphone, location, password or third-party tracking is used.

## What is recorded

| Field | Source | When |
|---|---|---|
| Public IP address | Server-observed (Vercel edge header on Vercel, TCP peer locally) | Page open |
| Timestamp (UTC) | Database `now()` | Page open |
| Browser + version, OS, device category | Parsed server-side from the `User-Agent` header (best effort) | Page open |
| Browser language | `navigator.language`, falling back to `Accept-Language` | Page open |
| Referrer | `document.referrer`, if the browser sends one | Page open |
| Screen resolution | `window.screen` | **Only after the visitor clicks "I acknowledge and agree"** |
| Consent status | `pending` / `granted` / `declined` | Visitor's choice |

The visit is recorded by JavaScript after the page loads. Visitors with JavaScript disabled are not recorded. Reloading in the same tab does not create a duplicate row.

## Project layout

```
scam-evidence-logger/
├── api/index.py          Flask app (all routes)
├── templates/index.html  Visitor page with the disclosure
├── templates/admin.html  Admin login + dashboard
├── static/style.css
├── static/app.js         Visitor page logic (no inline scripts; strict CSP)
├── schema.sql            Supabase / PostgreSQL schema
├── tests/test_app.py     Integration tests (need a real PostgreSQL)
├── requirements.txt      Exact runtime versions
├── requirements-dev.txt  pytest
├── vercel.json
├── .python-version       3.12
└── .env.example
```

## Routes

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | Visitor page |
| POST | `/api/visit` | Record a visit. JSON `{language?, referrer?}` → `201 {visit_id, recorded_at}` |
| POST | `/api/consent` | JSON `{visit_id, decision: "granted"\|"declined", screen_width?, screen_height?}`. Screen size is required with `granted` and refused with `declined`. A decision can be made once (`409` after). |
| GET | `/api/health` | `200 {"status":"ok","database":"ok"}` or `503` |
| GET | `/admin` | Login form, or the dashboard when signed in. Query: `q`, `consent`, `device`, `from`, `to`, `page` |
| POST | `/admin/login`, `/admin/logout` | Session login / logout (CSRF protected) |
| GET | `/admin/export.csv` | CSV of the current filters (max 50,000 rows), admin only |

## Dependencies (exact versions)

Runtime (`requirements.txt`): Flask 3.1.3, Werkzeug 3.1.9, Jinja2 3.1.6, itsdangerous 2.2.0, click 8.5.1, blinker 1.9.0, MarkupSafe 3.0.4, psycopg 3.3.9, psycopg-binary 3.3.9, tzdata 2026.6.
Tests (`requirements-dev.txt`): pytest 9.2.0.

There is no SQLite anywhere: Vercel's filesystem is not persistent, so all state (visits and rate-limit counters) lives in PostgreSQL.

## 1. Create the Supabase database

1. Create a free project at <https://supabase.com>.
2. Open **SQL Editor**, paste the contents of [`schema.sql`](schema.sql) and run it. It is safe to run again.
3. Open **Project Settings → Database → Connection string**, choose **Transaction pooler** (port `6543`) and copy the URI. Replace `[YOUR-PASSWORD]` with your database password. Add `?sslmode=require` if it isn't there.

The schema enables Row Level Security on both tables **with no policies**, so Supabase's public REST API (the `anon` and `authenticated` keys) cannot read or write visitor records. The app connects with the database owner role, which is not subject to RLS. Do not add RLS policies, and do not put the `service_role` key anywhere in this app: it doesn't need it.

## 2. Environment variables

| Name | Required | Notes |
|---|---|---|
| `DATABASE_URL` | yes | Supabase transaction pooler URI (port 6543). The app disables prepared statements, which that pooler requires. |
| `SECRET_KEY` | yes | Signs the admin session cookie. `python -c "import secrets; print(secrets.token_hex(32))"` |
| `ADMIN_USERNAME` | no | Default `admin` |
| `ADMIN_PASSWORD_HASH` | yes | A Werkzeug hash, never the plain password: `python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('your-long-password'))"` |
| `TRUST_PROXY` | no | `vercel` (automatic on Vercel) or `none` |
| `NOTICE_CONTACT` | no | Contact line shown on the visitor notice |
| `RATE_LIMIT_VISIT_PER_MIN` | no | Default 10 per IP |
| `RATE_LIMIT_CONSENT_PER_MIN` | no | Default 10 per IP |
| `RATE_LIMIT_LOGIN_PER_15MIN` | no | Default 5 per IP |

On Vercel, if `SECRET_KEY` or `ADMIN_PASSWORD_HASH` is missing, admin login is disabled (fails closed).

## 3. Deploy to Vercel (free plan)

1. Push this folder to a GitHub repository (`.env` is git-ignored; check it is not committed).
2. In Vercel, **Add New → Project**, import the repository. Leave the framework preset as detected / "Other"; no build command is needed.
3. In **Settings → Environment Variables**, add `DATABASE_URL`, `SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` (and optional ones) for the Production environment.
4. Deploy. Your URL will be `https://<project-name>.vercel.app`.
5. Verify: open `https://<project>.vercel.app/api/health` (expect `"database":"ok"`), open `/`, then sign in at `/admin` and confirm the visit is listed with your own public IP.

Or from the CLI: `npm i -g vercel`, then `vercel` (preview) and `vercel --prod`, adding variables with `vercel env add`.

How it is wired: `vercel.json` sends every path to the single Python function `api/index.py` and bundles `templates/` and `static/` into it. `.python-version` asks for Python 3.12. `.vercelignore` keeps `.env`, tests and docs out of the upload.

**IP handling:** on Vercel the app reads `X-Real-IP` (then the first `X-Forwarded-For` entry). Vercel's edge sets these itself and overwrites values sent by the client, so they cannot be spoofed. Anywhere else, leave `TRUST_PROXY=none`: forwarding headers are then ignored and the TCP peer address is used. If you put another proxy in front, you must adapt `client_ip()` to that proxy's header.

## 4. Local development

Requires Python 3.12+ and a PostgreSQL you can reach (a free Supabase project works; so does any local Postgres).

```powershell
cd scam-evidence-logger
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt -r requirements-dev.txt
copy .env.example .env    # then edit the values
.venv\Scripts\python api\index.py
```

Open <http://127.0.0.1:5000> and <http://127.0.0.1:5000/admin>. The app reads `.env` itself in local development (values are taken literally, so `$` in the password hash is fine). Apply `schema.sql` to the database first.

## 5. Tests

The tests run against a real PostgreSQL and **truncate the `visits` and `rate_limits` tables**, so use a throwaway database, never production.

```powershell
$env:TEST_DATABASE_URL = "postgresql://user:pass@host:5432/testdb"
.venv\Scripts\python -m pytest -q
```

37 tests cover: visitor submission and persistence, server-observed IP and ignored spoofed headers, Vercel header mode, user-agent parsing, consent granted / declined / repeated / unknown, invalid and oversized payloads, cross-origin rejection, per-IP rate limiting for visits and login, admin authentication (wrong password, missing CSRF, logout), search and filters (including literal `%`/`_`), CSV export with filters and formula-injection escaping, and the health check (including that DB credentials are not leaked when the DB is down).

## Security checklist

- [ ] `.env` is not committed; secrets exist only in Vercel environment variables.
- [ ] `SECRET_KEY` is 32+ random bytes and unique to this deployment.
- [ ] `ADMIN_PASSWORD_HASH` comes from a long, unique password; the plain password is stored nowhere.
- [ ] `schema.sql` was applied, so RLS is enabled on `visits` and `rate_limits` with no policies.
- [ ] The Supabase `service_role` key is not used or stored anywhere in this project.
- [ ] `DATABASE_URL` uses SSL (`sslmode=require`) and the transaction pooler.
- [ ] `/api/health` returns `ok` and `/admin` shows only the login form when signed out.
- [ ] `/admin/export.csv` returns 401 when signed out.
- [ ] You checked the visitor notice wording fits your jurisdiction and how you will use the records.

Built in:

- Parameterized SQL everywhere; filter values are whitelisted and `LIKE` wildcards are escaped.
- Strict JSON validation: unknown fields rejected, types and lengths checked, 8 KB body limit.
- Per-IP fixed-window rate limits stored in Postgres (so they hold across serverless instances); IPs in that table are hashed.
- Same-origin check on API POSTs; admin forms use CSRF tokens.
- Admin session cookie is `HttpOnly`, `Secure` on Vercel, `SameSite=Strict`, 8-hour lifetime, rotated on login.
- Constant-time username comparison and Werkzeug scrypt password hashing.
- Strict Content-Security-Policy (no inline scripts or styles), `X-Frame-Options: DENY`, `nosniff`, a Permissions-Policy that denies camera, microphone and geolocation, `no-store` on admin and API responses, `noindex` on all pages.
- Errors never return stack traces or connection strings.
- CSV cells starting with `= + - @` are prefixed with `'` to block spreadsheet formula injection.

## Limitations

- Browser, OS and device come from the user-agent string and can be spoofed or reduced by the browser. Treat them as indicative.
- A VPN, proxy, Tor or mobile carrier NAT shows that network's IP, not the person's home connection.
- Rate limiting is per IP; many IPs can still create many rows (bounded by Vercel's and Supabase's free-tier limits).
- Records are only as strong as the way you keep them; export the CSV and keep it with your report to the authorities.
#   b u g g a t t i  
 
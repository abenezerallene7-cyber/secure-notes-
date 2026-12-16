# Secure Notes

Secure Notes is a small Flask and SQLite application for storing private, per-user notes. It includes account registration and login, note create/edit/delete operations, and layered defenses against common web vulnerabilities.

The implementation is intentionally easy to inspect: security controls are tagged `[C1]` through `[C10]` in `app.py`, with a detailed design document in [`docs/security_design.md`](docs/security_design.md).

## Features

- Account registration and login
- Password hashing with Werkzeug (salted scrypt or PBKDF2)
- Private notes isolated by logged-in user
- Create, edit, and delete notes
- Server-side input validation
- CSRF protection on state-changing requests
- Login lockout for repeated failed attempts
- Security headers and restrictive Content Security Policy
- Docker and Gunicorn deployment support

## Technology

- Python 3 and Flask
- SQLite
- Gunicorn
- HTML/CSS and vanilla JavaScript
- Docker Compose

## Getting started

### Prerequisites

- Python 3.12 or later
- A virtual environment tool such as `venv`

For Docker deployment, install Docker Compose.

### Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python app.py
```

Open `http://127.0.0.1:5000`.

When `python app.py` is used without a `SECRET_KEY`, it generates a temporary key at startup and allows cookies over local HTTP. Sessions will stop working after restart because the key changes. Set `SECRET_KEY` for persistent sessions.

```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export SESSION_COOKIE_SECURE=0
python app.py
```

### Run with Docker Compose

Create a `.env` file in the repository root:

```dotenv
SECRET_KEY=<generate-a-long-random-value>
SESSION_COOKIE_SECURE=1
DATABASE_PATH=/data/notes.db
```

Generate a suitable key with:

```bash
python -c 'import secrets; print(secrets.token_hex(32))'
```

Then start the application:

```bash
docker compose up -d --build
```

Open `http://localhost:8000`.

The SQLite database is stored in the `notes_data` named volume. Stop the service with `docker compose down`; retain that volume to keep users and notes.

### Run directly with Gunicorn

```bash
export SECRET_KEY="<a-long-random-value>"
export SESSION_COOKIE_SECURE=1
export DATABASE_PATH="./notes.db"
gunicorn -b 0.0.0.0:8000 wsgi:app
```

Production should be deployed behind HTTPS. A reverse proxy must be configured to preserve the real client IP if IP-based login lockout is enabled.

## Tests

Run the security-focused unit test suite:

```bash
python -m unittest discover -s tests -v
```

The tests cover password hashing, SQL injection resistance, XSS escaping, user isolation, authentication, input validation, CSRF protection, cookie flags, lockouts, note ownership, security headers, and generic error responses.

## Security controls

| Control | Summary |
|---|---|
| Password storage | Werkzeug salted password hashing |
| SQL safety | Parameterized SQLite queries |
| XSS protection | Jinja autoescaping and a restrictive CSP |
| Sessions | Signed, HttpOnly, SameSite=Lax, secure-cookie option, 1-hour lifetime |
| Access control | Login checks and `user_id` filtering on every note query |
| Input validation | Username, password, note, request-size, and method validation |
| Error handling | Debug mode disabled and generic responses |
| Brute-force defense | 15-minute lockout after five failures per username and IP |
| CSRF protection | Random per-session tokens on every POST |
| Security headers | CSP, HSTS, X-Frame-Options, no-sniff, and no-cache headers |

Review [`docs/checklist.md`](docs/checklist.md) for control evidence and [`docs/remediation_report.md`](docs/remediation_report.md) for documenting tester findings.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | Required in production | Signs Flask session cookies; use a persistent random value |
| `SESSION_COOKIE_SECURE` | `1` | Set to `1` for HTTPS; set to `0` only for local HTTP |
| `DATABASE_PATH` | `notes.db` | SQLite database file path |

## Project structure

```text
app.py                 Flask application and security controls
static/app.js          Frontend JavaScript
static/style.css       Styles
templates/             Jinja templates
tests/test_security.py Security unit tests
docs/                  Security design and test evidence
Dockerfile             Container build
docker-compose.yml     Local container deployment
Procfile               Platform Gunicorn command
wsgi.py                WSGI entry point
```

## Known limitations

- No password reset, MFA, or CAPTCHA
- Per-IP lockout can affect users behind a shared NAT
- Per-username lockout can allow a denial of service against a known account
- Login rate limiting depends on correct reverse-proxy client-IP configuration

Run this application only in an environment you control or for authorized security testing.

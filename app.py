"""Secure Notes - Flask + SQLite.
Every security control is tagged with [Cn] matching the 10-control checklist.
"""
import os
import re
import secrets
import sqlite3
import time
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# ---- Limits (C6, C8) -------------------------------------------------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")   # C6: 3-30 chars, safe charset
PASSWORD_MIN, PASSWORD_MAX = 8, 128                    # C6 (max stops hash-DoS)
NOTE_MAX = 500                                         # C6
MAX_FAILS, LOCK_SECONDS, WINDOW = 5, 15 * 60, 15 * 60  # C8

# A real hash to compare against when the user does not exist, so response time
# does not reveal which usernames are registered (user enumeration).
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS login_attempts(
  key TEXT PRIMARY KEY,           -- "user:<name>" or "ip:<addr>"
  fails INTEGER NOT NULL DEFAULT 0,
  first_fail REAL NOT NULL,
  locked_until REAL NOT NULL DEFAULT 0);
"""


def create_app(test_config=None):
    app = Flask(__name__)
    secret = os.environ.get("SECRET_KEY")
    if not secret and not test_config:
        raise RuntimeError("SECRET_KEY environment variable is required")
    app.config.update(
        SECRET_KEY=secret or secrets.token_hex(32),
        DATABASE=os.environ.get("DATABASE_PATH", "notes.db"),
        # C4: cookie hardening
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1") == "1",
        PERMANENT_SESSION_LIFETIME=60 * 60,        # 1h session
        MAX_CONTENT_LENGTH=16 * 1024,              # reject huge bodies
        DEBUG=False,                               # C7
    )
    if test_config:
        app.config.update(test_config)

    # ---- DB helpers --------------------------------------------------------
    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys=ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn:
            conn.close()

    with app.app_context():
        os.makedirs(os.path.dirname(os.path.abspath(app.config["DATABASE"])), exist_ok=True)
        db().executescript(SCHEMA)

    # ---- C9: CSRF ----------------------------------------------------------
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def csrf_protect():
        # Every state-changing request (all POSTs) must carry the session's token.
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            expected = session.get("csrf", "")
            if not expected or not secrets.compare_digest(sent, expected):
                abort(400)

    # ---- C10: security headers --------------------------------------------
    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"   # private notes never cached
        if app.config["SESSION_COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    # ---- C7: generic errors, no stack traces -------------------------------
    MESSAGES = {400: "Bad request.", 403: "Forbidden.", 404: "Page not found.",
                405: "Method not allowed.", 413: "Request too large.",
                429: "Too many requests."}

    @app.errorhandler(Exception)
    def handle_error(e):
        code = getattr(e, "code", 500)
        if not isinstance(code, int):
            code = 500
        if code == 500:
            app.logger.exception("internal error")   # details go to the log only
        return render_template("error.html", message=MESSAGES.get(code, "Something went wrong.")), code

    # ---- C5: access control ------------------------------------------------
    def login_required(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if "user_id" not in session:
                return redirect(url_for("login"))
            return view(*a, **kw)
        return wrapped

    # ---- C8: brute-force defence (per-username AND per-IP) -----------------
    def attempt_keys(username):
        return [f"user:{username.lower()}", f"ip:{request.remote_addr}"]

    def locked(keys):
        now = time.time()
        for k in keys:
            row = db().execute("SELECT locked_until FROM login_attempts WHERE key=?", (k,)).fetchone()
            if row and row["locked_until"] > now:
                return True
        return False

    def record_fail(keys):
        now = time.time()
        for k in keys:
            row = db().execute("SELECT fails, first_fail FROM login_attempts WHERE key=?", (k,)).fetchone()
            if not row or now - row["first_fail"] > WINDOW:
                fails, first = 1, now
            else:
                fails, first = row["fails"] + 1, row["first_fail"]
            until = now + LOCK_SECONDS if fails >= MAX_FAILS else 0
            db().execute("INSERT OR REPLACE INTO login_attempts(key,fails,first_fail,locked_until) VALUES(?,?,?,?)",
                         (k, fails, first, until))
        db().commit()

    def clear_fails(keys):
        db().execute("DELETE FROM login_attempts WHERE key=?", (keys[0],))  # user key only
        db().commit()

    # ---- Routes ------------------------------------------------------------
    @app.route("/")
    def index():
        return redirect(url_for("notes" if "user_id" in session else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not USERNAME_RE.match(username):
                flash("Username must be 3-30 characters: letters, digits, _ . -")
            elif not (PASSWORD_MIN <= len(password) <= PASSWORD_MAX):
                flash(f"Password must be {PASSWORD_MIN}-{PASSWORD_MAX} characters.")
            else:
                try:
                    # C1 hash, C2 parameterized
                    db().execute("INSERT INTO users(username,password_hash) VALUES(?,?)",
                                 (username, generate_password_hash(password)))
                    db().commit()
                    flash("Account created. Please log in.")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    flash("Could not create account with those details.")  # no enumeration detail
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")[:30]
            password = request.form.get("password", "")[:PASSWORD_MAX]
            keys = attempt_keys(username)
            if locked(keys):
                flash("Too many failed attempts. Try again later.")
                return render_template("login.html"), 429
            row = db().execute("SELECT id, password_hash FROM users WHERE username=?", (username,)).fetchone()
            ok = check_password_hash(row["password_hash"] if row else DUMMY_HASH, password)
            if row and ok:
                clear_fails(keys)
                session.clear()                    # C4: drop any pre-login session (fixation)
                session["user_id"] = row["id"]
                session.permanent = True
                return redirect(url_for("notes"))
            record_fail(keys)
            flash("Invalid username or password.")  # same message either way
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])        # POST + CSRF so a third-party page can't log users out
    def logout():
        session.clear()                            # C4
        return redirect(url_for("login"))

    @app.route("/notes", methods=["GET", "POST"])
    @login_required
    def notes():
        uid = session["user_id"]
        if request.method == "POST":
            body = request.form.get("body", "").strip()
            if not body or len(body) > NOTE_MAX:
                flash(f"Note must be 1-{NOTE_MAX} characters.")
            else:
                db().execute("INSERT INTO notes(user_id,body) VALUES(?,?)", (uid, body))
                db().commit()
                return redirect(url_for("notes"))   # PRG: avoids resubmit
        # C5: always filtered by the logged-in user's id
        rows = db().execute("SELECT id, body, created_at FROM notes WHERE user_id=? ORDER BY id DESC", (uid,)).fetchall()
        return render_template("notes.html", notes=rows, note_max=NOTE_MAX)

    # ---- Edit / delete (C5): ownership is enforced IN the SQL --------------
    # The note id comes from the URL (attacker-controlled), so every query also
    # requires user_id = logged-in user. A foreign or missing id both give 404,
    # so an attacker cannot even learn which note ids exist (anti-IDOR).
    def owned_note(note_id):
        row = db().execute("SELECT id, body FROM notes WHERE id=? AND user_id=?",
                           (note_id, session["user_id"])).fetchone()
        if row is None:
            abort(404)
        return row

    @app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_note(note_id):
        note = owned_note(note_id)
        if request.method == "POST":
            body = request.form.get("body", "").strip()
            if not body or len(body) > NOTE_MAX:
                flash(f"Note must be 1-{NOTE_MAX} characters.")
            else:
                db().execute("UPDATE notes SET body=? WHERE id=? AND user_id=?",
                             (body, note_id, session["user_id"]))
                db().commit()
                return redirect(url_for("notes"))
        return render_template("edit.html", note=note, note_max=NOTE_MAX)

    @app.route("/notes/<int:note_id>/delete", methods=["POST"])   # POST only + CSRF, never GET
    @login_required
    def delete_note(note_id):
        owned_note(note_id)
        db().execute("DELETE FROM notes WHERE id=? AND user_id=?", (note_id, session["user_id"]))
        db().commit()
        return redirect(url_for("notes"))

    return app


if __name__ == "__main__":
    # Local dev only. Production uses gunicorn (wsgi.py), which still REQUIRES SECRET_KEY.
    # Convenience: if no key is set, make a temporary random one (logins reset on restart)
    # and allow the cookie over plain http://127.0.0.1. debug is never on (C7).
    if not os.environ.get("SECRET_KEY"):
        os.environ["SECRET_KEY"] = secrets.token_hex(32)
        print("Dev mode: using a temporary SECRET_KEY (set SECRET_KEY to keep logins across restarts).")
    os.environ.setdefault("SESSION_COOKIE_SECURE", "0")
    create_app().run(host="127.0.0.1", port=5000, debug=False)

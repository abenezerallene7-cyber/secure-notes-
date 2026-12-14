# Security Design Document – Secure Notes

**Assets protected:** user credentials, private notes, session integrity.
**Trust boundary:** all browser input is untrusted; the server decides identity from the signed session only.

| # | Control | How it is built | Attack it stops |
|---|---------|-----------------|-----------------|
| 1 | Password storage | `generate_password_hash` (salted scrypt/PBKDF2); `check_password_hash` to verify; password max 128 chars | Credential theft from a DB leak; hash-DoS via huge passwords |
| 2 | SQL safety | Every query uses `?` placeholders; no string-built SQL | SQL injection (`' OR 1=1--`, `; DROP TABLE`) |
| 3 | XSS | Jinja autoescape on all `.html` templates; no `\|safe`; CSP `default-src 'none'` with no inline/remote script as a second layer | Stored XSS in notes, reflected XSS in messages |
| 4 | Sessions | Signed cookie, `HttpOnly`, `SameSite=Lax`, `Secure` in prod, 1h lifetime; `session.clear()` on login and logout; logout is POST+CSRF | Cookie theft via JS, session fixation, forced logout, cross-site cookie sending |
| 5 | Access control | `@login_required`; notes query is `WHERE user_id = <session id>`; no note id is ever taken from the client | IDOR / viewing another user's notes, anonymous access |
| 6 | Input validation | Username `^[A-Za-z0-9_.-]{3,30}$`, password 8–128, note 1–500 (server side; HTML limits are only UX); 16 KB request cap | Oversized/malformed input, storage abuse |
| 7 | Error handling | `debug=False`; global handler returns generic text; details only in server log; same login message for unknown user/wrong password; dummy hash keeps timing equal | Information leakage, stack traces, username enumeration |
| 8 | Brute force | Lock out for 15 min after 5 failures, tracked per username **and** per IP in SQLite (survives restarts/workers); correct password is refused while locked (429) | Password guessing, credential stuffing from one IP |
| 9 | CSRF | Random per-session token in every form (login, register, add note, logout); checked with `compare_digest` on every POST; `SameSite=Lax` as backup | Forged cross-site posts (add notes, logout, login CSRF) |
| 10 | Headers | CSP (`default-src 'none'; style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, plus HSTS, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` | Clickjacking, MIME sniffing, script injection, cached private pages |

## Extra feature: edit / delete notes
Routes `/notes/<id>/edit` and `/notes/<id>/delete` take an attacker-controlled id, so ownership is enforced in SQL (`WHERE id=? AND user_id=?`). A note that is missing or belongs to someone else returns the same 404, so ids cannot be enumerated. Delete is POST-only with a CSRF token (never GET); edit re-applies the 500-character validation and Jinja escaping. Stops: IDOR (editing/deleting other users' notes), CSRF deletion, delete via link or image tag.

## Known limits (be ready to discuss)
- Per-IP lockout can lock a shared NAT; per-username lockout lets an attacker lock a victim out (accepted trade-off, 15 min).
- No password reset, MFA, or CAPTCHA (out of scope).
- Behind a reverse proxy, `request.remote_addr` must be the real client IP (ProxyFix).

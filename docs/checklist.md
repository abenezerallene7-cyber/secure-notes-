# Protection Checklist

| # | Control | Status | Notes / evidence |
|---|---------|--------|------------------|
| 1 | Password storage | Done | `generate_password_hash`; test `test_password_hashed` |
| 2 | SQL safety | Done | all queries parameterized; `test_sqli_login_and_note` |
| 3 | XSS protection | Done | Jinja autoescape + CSP; `test_xss_escaped` |
| 4 | Sessions | Done | HttpOnly, SameSite=Lax, Secure, clear on login/logout; `test_cookie_flags_and_session_cleared` |
| 5 | Access control | Done | `WHERE user_id=?`, `login_required`; `test_isolation`, `test_auth_required` |
| 6 | Input validation | Done | server-side limits; `test_validation` |
| 7 | Error handling | Done | debug off, generic errors; `test_generic_errors` |
| 8 | Brute-force defence | Done (added) | 5 fails → 15 min lock, per user + IP; `test_lockout` |
| 9 | CSRF protection | Done (added) | token on all POST forms; `test_csrf` |
| 10 | Security headers | Done (added) | CSP, XFO, nosniff (+HSTS etc.); `test_headers` |
| – | Logout route | Done (added) | POST `/logout`, clears session |

Run all evidence: `python -m unittest discover -s tests -v` (11 tests pass).

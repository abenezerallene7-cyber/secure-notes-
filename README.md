# Secure Notes

Flask + SQLite notes app built to resist the tester team. Security controls are tagged `[C1]`–`[C10]` in `app.py`.

## Run locally
```bash
pip install -r requirements.txt
# Optional locally: python app.py makes a temporary key and allows http cookies automatically.
python app.py                       # http://127.0.0.1:5000
python -m unittest discover -s tests -v
```

## Deploy (Docker)
```bash
cp .env.example .env     # set SECRET_KEY; keep SESSION_COOKIE_SECURE=1
docker compose up -d --build   # app on :8000, DB in a named volume
```
Put it behind an HTTPS reverse proxy (Caddy/nginx). Secure cookies require HTTPS.
Behind a proxy, also set `ProxyFix` or pass the real client IP so the per-IP lockout works.
Without Docker: `gunicorn -b 0.0.0.0:8000 wsgi:app` (also works on Render/Railway/Heroku via `Procfile`).

Frontend: plain CSS (`static/style.css`) and vanilla JS (`static/app.js`, external file so the CSP can block inline scripts).

Lab rule: run only in your own local/lab environment.

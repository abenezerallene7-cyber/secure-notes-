"""Run: python -m unittest discover -s tests -v   (self-review evidence for the checklist)"""
import os, re, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import create_app

def token(html):
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

class T(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.f.close()
        self.app = create_app({"DATABASE": self.f.name, "SESSION_COOKIE_SECURE": False, "TESTING": False})
        self.c = self.app.test_client()
    def tearDown(self): os.unlink(self.f.name)

    def post(self, c, url, data, page=None):
        t = token(c.get(page or url).get_data(as_text=True))
        return c.post(url, data={**data, "csrf_token": t})
    def signup(self, c, u, p="password123"):
        return self.post(c, "/register", {"username": u, "password": p})
    def login(self, c, u, p="password123"):
        return self.post(c, "/login", {"username": u, "password": p})

    def test_password_hashed(self):
        self.signup(self.c, "alice")
        import sqlite3
        h = sqlite3.connect(self.f.name).execute("select password_hash from users").fetchone()[0]
        self.assertNotIn("password123", h); self.assertTrue(h.startswith(("scrypt:", "pbkdf2:")))

    def test_sqli_login_and_note(self):
        self.signup(self.c, "alice")
        r = self.login(self.c, "' OR '1'='1' --", "x"); self.assertNotEqual(r.status_code, 302)
        self.login(self.c, "alice"); self.post(self.c, "/notes", {"body": "x'); DROP TABLE notes;--"})
        self.assertIn("DROP TABLE", self.c.get("/notes").get_data(as_text=True))  # stored literally, table survives

    def test_xss_escaped(self):
        self.signup(self.c, "alice"); self.login(self.c, "alice")
        self.post(self.c, "/notes", {"body": "<script>alert(1)</script>"})
        html = self.c.get("/notes").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)", html); self.assertIn("&lt;script&gt;", html)

    def test_isolation(self):
        a, b = self.app.test_client(), self.app.test_client()
        self.signup(a, "alice"); self.login(a, "alice"); self.post(a, "/notes", {"body": "ALICE-SECRET"})
        self.signup(b, "bobby"); self.login(b, "bobby")
        self.assertNotIn("ALICE-SECRET", b.get("/notes").get_data(as_text=True))

    def test_auth_required(self):
        self.assertEqual(self.c.get("/notes").status_code, 302)

    def test_validation(self):
        self.assertIn("Username must", self.signup(self.c, "ab").get_data(as_text=True))
        self.assertIn("Password must", self.signup(self.c, "carol", "short").get_data(as_text=True))
        self.signup(self.c, "alice"); self.login(self.c, "alice")
        self.post(self.c, "/notes", {"body": "a" * 501})
        self.assertNotIn("aaaaaaaaaa", self.c.get("/notes").get_data(as_text=True))
        self.post(self.c, "/notes", {"body": "a" * 500})
        self.assertIn("a" * 500, self.c.get("/notes").get_data(as_text=True))

    def test_generic_errors(self):
        r = self.c.get("/nope"); self.assertEqual(r.status_code, 404)
        self.assertNotIn("Traceback", r.get_data(as_text=True))
        self.assertFalse(self.app.debug)

    def test_cookie_flags_and_session_cleared(self):
        self.signup(self.c, "alice")
        r = self.login(self.c, "alice")
        ck = r.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", ck); self.assertIn("SameSite=Lax", ck)
        t = token(self.c.get("/notes").get_data(as_text=True))
        self.c.post("/logout", data={"csrf_token": t})
        self.assertEqual(self.c.get("/notes").status_code, 302)

    def test_lockout(self):
        self.signup(self.c, "alice")
        for _ in range(5): self.login(self.c, "alice", "wrongpass1")
        r = self.login(self.c, "alice")           # correct password, but locked
        self.assertEqual(r.status_code, 429)

    def test_csrf(self):
        self.signup(self.c, "alice"); self.login(self.c, "alice")
        self.assertEqual(self.c.post("/notes", data={"body": "x"}).status_code, 400)
        self.assertEqual(self.c.post("/notes", data={"body": "x", "csrf_token": "bad"}).status_code, 400)
        self.assertEqual(self.c.post("/logout").status_code, 400)

    def _note_id(self, c, text):
        import sqlite3
        return sqlite3.connect(self.f.name).execute("select id from notes where body=?", (text,)).fetchone()[0]

    def test_cannot_edit_or_delete_others_notes(self):
        a, b = self.app.test_client(), self.app.test_client()
        self.signup(a, "alice"); self.login(a, "alice"); self.post(a, "/notes", {"body": "ALICE-ONLY"})
        nid = self._note_id(a, "ALICE-ONLY")
        self.signup(b, "bobby"); self.login(b, "bobby")
        self.assertEqual(b.get(f"/notes/{nid}/edit").status_code, 404)
        self.assertEqual(self.post(b, f"/notes/{nid}/edit", {"body": "HACKED"}, page="/notes").status_code, 404)
        self.assertEqual(self.post(b, f"/notes/{nid}/delete", {}, page="/notes").status_code, 404)
        self.assertIn("ALICE-ONLY", a.get("/notes").get_data(as_text=True))
        self.assertNotIn("HACKED", a.get("/notes").get_data(as_text=True))

    def test_owner_can_edit_and_delete(self):
        self.signup(self.c, "alice"); self.login(self.c, "alice"); self.post(self.c, "/notes", {"body": "v1"})
        nid = self._note_id(self.c, "v1")
        self.post(self.c, f"/notes/{nid}/edit", {"body": "v2 <b>x</b>"}, page=f"/notes/{nid}/edit")
        html = self.c.get("/notes").get_data(as_text=True)
        self.assertIn("v2 &lt;b&gt;x&lt;/b&gt;", html)
        self.post(self.c, f"/notes/{nid}/delete", {}, page="/notes")
        self.assertNotIn("v2", self.c.get("/notes").get_data(as_text=True))

    def test_edit_delete_need_csrf_login_post_and_validation(self):
        self.signup(self.c, "alice"); self.login(self.c, "alice"); self.post(self.c, "/notes", {"body": "keep"})
        nid = self._note_id(self.c, "keep")
        self.assertEqual(self.c.post(f"/notes/{nid}/delete").status_code, 400)
        self.assertEqual(self.c.post(f"/notes/{nid}/edit", data={"body": "x"}).status_code, 400)
        self.assertEqual(self.c.get(f"/notes/{nid}/delete").status_code, 405)   # no delete via GET
        self.post(self.c, f"/notes/{nid}/edit", {"body": "a" * 501}, page=f"/notes/{nid}/edit")
        self.assertIn("keep", self.c.get("/notes").get_data(as_text=True))       # unchanged
        anon = self.app.test_client()
        self.assertEqual(anon.get(f"/notes/{nid}/edit").status_code, 302)

    def test_headers(self):
        h = self.c.get("/login").headers
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        csp = h["Content-Security-Policy"]
        self.assertIn("script-src 'self'", csp); self.assertNotIn("unsafe-inline", csp); self.assertNotIn("unsafe-eval", csp)
        self.assertEqual(h["X-Frame-Options"], "DENY"); self.assertEqual(h["X-Content-Type-Options"], "nosniff")

if __name__ == "__main__": unittest.main()

import html
import os
import sqlite3
import secrets
import hashlib
from http.server import HTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlparse


DB_PATH = os.environ.get("DB_PATH", "app.db")
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))


db = sqlite3.connect(DB_PATH, check_same_thread=False)


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100000).hex()


def check_pw(pw, stored):
    return hash_pw(pw, stored.split("$")[0]) == stored


db.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT, role TEXT)")
db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, username TEXT)")
db.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT, content TEXT)")

for name, pw, role in [
    ("user1", "user1pass", "user"),
    ("user2", "user2pass", "user"),
    ("admin", "adminpass", "admin"),
]:
    if not db.execute("SELECT 1 FROM users WHERE username = ?", (name,)).fetchone():
        db.execute("INSERT INTO users VALUES (?, ?, ?)", (name, hash_pw(pw), role))

if db.execute("SELECT COUNT(*) FROM notes").fetchone()[0] == 0:
    db.executemany(
        "INSERT INTO notes (owner, content) VALUES (?, ?)",
        [
            ("user1", "User 1 first note"),
            ("user1", "User 1 second note"),
            ("user2", "User 2 private note"),
        ],
    )

db.commit()


def page(title, body):
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title></head><body>{body}</body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    def sid(self):
        c = SimpleCookie(self.headers.get("Cookie"))
        return c["sid"].value if "sid" in c else None

    def current_user(self):
        sid = self.sid()
        if not sid:
            return None
        return db.execute(
            "SELECT u.username, u.role FROM sessions s JOIN users u ON s.username = u.username WHERE s.id = ?",
            (sid,),
        ).fetchone()

    def send(self, code, body_html, cookie=None, location=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body_html.encode())

    def read_form(self):
        length = int(self.headers.get("Content-Length", "0"))
        return parse_qs(self.rfile.read(length).decode())

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/login":
            return self.send(
                200,
                page(
                    "Login",
                    '<h1>Login</h1><form method="post" action="/login">'
                    'User <input name="u"> Pass <input name="p" type="password"> '
                    '<button>Login</button></form><p><a href="/">Back to Info Home</a></p>',
                ),
            )


        if path == "/logout":
            db.execute("DELETE FROM sessions WHERE id = ?", (self.sid(),))
            db.commit()
            return self.send(302, "", "sid=; Max-Age=0; Path=/", "/")


        user = self.current_user()


        if path == "/":
            if not user:
                return self.send(
                    200,
                    page(
                        "Info Home",
                        "<h1>Campus Info Portal</h1>"
                        "<p>Welcome! This public homepage shares general info. Log in to manage your personal notes.</p>"
                        '<p><a href="/login">Login</a></p>',
                    ),
                )

            username, role = user
            my_notes = db.execute(
                "SELECT id, content FROM notes WHERE owner = ? ORDER BY id",
                (username,),
            ).fetchall()

            items_html = ""
            for note_id, content in my_notes:
                items_html += (
                    f"<li>{html.escape(content)} "
                    f'[<a href="/edit?id={note_id}">Edit</a>] '
                    f'<form style="display:inline" method="post" action="/delete">'
                    f'<input type="hidden" name="id" value="{note_id}">'
                    f"<button>Delete</button></form></li>"
                )

            admin_link = '<p><a href="/admin">Admin Panel (All Notes)</a></p>' if role == "admin" else ""
            body = (
                "<h1>Campus Info Portal</h1>"
                f"<p>Signed in as <b>{html.escape(username)}</b> ({html.escape(role)}) | "
                f'<a href="/logout">Logout</a></p>'
                f"{admin_link}"
                "<h2>My Notes</h2>"
                '<form method="post" action="/notes">'
                '<input name="content" placeholder="New note" required> '
                "<button>Add Note</button></form>"
                f"<ul>{items_html or '<li>No notes yet.</li>'}</ul>"
            )
            return self.send(200, page("Dashboard", body))

        if path == "/edit":
            if not user:
                return self.send(401, page("401", "<h1>401 Unauthorized</h1><p><a href='/login'>Login</a></p>"))
            username, role = user
            note_id = qs.get("id", [""])[0]
            if not note_id.isdigit():
                return self.send(400, page("400", "<h1>400 Bad Request</h1>"))
            note = db.execute("SELECT id, owner, content FROM notes WHERE id = ?", (int(note_id),)).fetchone()
            if not note:
                return self.send(404, page("404", "<h1>404 Not Found</h1>"))
            # Ownership check: prevent user1 from viewing/editing user2's note
            if note[1] != username and role != "admin":
                return self.send(403, page("403", "<h1>403 Forbidden</h1><p>You cannot edit another user's note.</p>"))
            return self.send(
                200,
                page(
                    "Edit Note",
                    f'<h1>Edit Note</h1><form method="post" action="/edit">'
                    f'<input type="hidden" name="id" value="{note[0]}">'
                    f'<input name="content" value="{html.escape(note[2])}" required> '
                    f'<button>Save</button></form><p><a href="/">Cancel</a></p>',
                ),
            )

        if path == "/admin":
            if not user:
                return self.send(401, page("401", "<h1>401 Unauthorized</h1><p><a href='/login'>Login</a></p>"))
            if user[1] != "admin":
                return self.send(403, page("403", "<h1>403 Forbidden</h1><p>Admins only.</p>"))
            all_notes = db.execute("SELECT id, owner, content FROM notes ORDER BY id").fetchall()
            rows_html = ""
            for note_id, owner, content in all_notes:
                rows_html += (
                    f"<li><b>{html.escape(owner)}</b>: {html.escape(content)} "
                    f'<form style="display:inline" method="post" action="/admin/delete">'
                    f'<input type="hidden" name="id" value="{note_id}">'
                    f"<button>Admin Delete</button></form></li>"
                )
            return self.send(
                200,
                page(
                    "Admin Panel",
                    "<h1>Admin Panel — All Notes</h1>"
                    f'<p><a href="/">Back to My Notes</a> | <a href="/logout">Logout</a></p>'
                    f"<ul>{rows_html or '<li>No notes in system.</li>'}</ul>",
                ),
            )

        return self.send(404, page("404", "<h1>404 Not Found</h1>"))

    def do_POST(self):
        path = urlparse(self.path).path
        form = self.read_form()

        if path == "/login":
            u = form.get("u", [""])[0]
            p = form.get("p", [""])[0]
            row = db.execute("SELECT password FROM users WHERE username = ?", (u,)).fetchone()
            if not row or not check_pw(p, row[0]):
                return self.send(401, page("401", "<h1>401 Invalid username or password</h1><p><a href='/login'>Try again</a></p>"))
            db.execute("DELETE FROM sessions WHERE id = ?", (self.sid(),))
            sid = secrets.token_hex(16)
            db.execute("INSERT INTO sessions VALUES (?, ?)", (sid, u))
            db.commit()
            return self.send(302, "", f"sid={sid}; HttpOnly; Path=/", "/")

        user = self.current_user()
        if not user:
            return self.send(401, page("401", "<h1>401 Unauthorized</h1><p><a href='/login'>Login</a></p>"))
        username, role = user

        if path == "/notes":
            content = form.get("content", [""])[0].strip()
            if not content:
                return self.send(400, page("400", "<h1>400 Note cannot be empty</h1>"))
            db.execute("INSERT INTO notes (owner, content) VALUES (?, ?)", (username, content))
            db.commit()
            return self.send(302, "", None, "/")

        if path == "/edit":
            note_id = form.get("id", [""])[0]
            content = form.get("content", [""])[0].strip()
            if not note_id.isdigit() or not content:
                return self.send(400, page("400", "<h1>400 Bad Request</h1>"))
            note = db.execute("SELECT owner FROM notes WHERE id = ?", (int(note_id),)).fetchone()
            if not note:
                return self.send(404, page("404", "<h1>404 Not Found</h1>"))
            if note[0] != username and role != "admin":
                return self.send(403, page("403", "<h1>403 Forbidden</h1><p>You cannot edit another user's note.</p>"))
            db.execute("UPDATE notes SET content = ? WHERE id = ?", (content, int(note_id)))
            db.commit()
            return self.send(302, "", None, "/")

        if path == "/delete":
            note_id = form.get("id", [""])[0]
            if not note_id.isdigit():
                return self.send(400, page("400", "<h1>400 Bad Request</h1>"))
            note = db.execute("SELECT owner FROM notes WHERE id = ?", (int(note_id),)).fetchone()
            if not note:
                return self.send(404, page("404", "<h1>404 Not Found</h1>"))
            if note[0] != username and role != "admin":
                return self.send(403, page("403", "<h1>403 Forbidden</h1><p>You cannot delete another user's note.</p>"))
            db.execute("DELETE FROM notes WHERE id = ?", (int(note_id),))
            db.commit()
            return self.send(302, "", None, "/")

        if path == "/admin/delete":
            if role != "admin":
                return self.send(403, page("403", "<h1>403 Forbidden</h1><p>Admins only.</p>"))
            note_id = form.get("id", [""])[0]
            if not note_id.isdigit():
                return self.send(400, page("400", "<h1>400 Bad Request</h1>"))
            db.execute("DELETE FROM notes WHERE id = ?", (int(note_id),))
            db.commit()
            return self.send(302, "", None, "/admin")

        return self.send(404, page("404", "<h1>404 Not Found</h1>"))


print(f"Running on http://localhost:{PORT}", flush=True)
HTTPServer((HOST, PORT), Handler).serve_forever()

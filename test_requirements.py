"""Automated verification tests for Blue Team requirements R1, R2, R5, and R6.

The fixture launches the submitted app.py with an isolated temporary SQLite DB.
Run from the repository root with: pytest -v test_requirements.py
"""

import hashlib
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests


ROOT = Path(__file__).resolve().parents[1] / "Group-Project-2"
ACCOUNTS = {
    "user1": "user1pass",
    "user2": "user2pass",
    "admin": "adminpass",
}


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="session")
def app_server(tmp_path_factory):
    """Start the application against a clean database for this test session."""
    db_path = tmp_path_factory.mktemp("task1-db") / "task1-test.db"
    port = _free_port()
    env = os.environ.copy()
    env.update({"DB_PATH": str(db_path), "HOST": "127.0.0.1", "PORT": str(port)})
    process = subprocess.Popen(
        [sys.executable, "app.py"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10
    while time.time() < deadline:
        if process.poll() is not None:
            output = process.stdout.read() if process.stdout else ""
            raise RuntimeError(f"Application exited during startup:\n{output}")
        try:
            requests.get(base_url + "/login", timeout=0.3)
            break
        except requests.RequestException:
            time.sleep(0.1)
    else:
        process.terminate()
        raise RuntimeError("Application did not become ready within 10 seconds")

    yield {"base_url": base_url, "db_path": db_path}

    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
    if process.stdout:
        process.stdout.close()


# R1: Passwords must be salted PBKDF2-SHA256 hashes, not plaintext.
def test_r1_seeded_passwords_are_salted_pbkdf2_hashes(app_server):
    with sqlite3.connect(app_server["db_path"]) as conn:
        rows = conn.execute(
            "SELECT username, password FROM users ORDER BY username"
        ).fetchall()

    stored = {username: password for username, password in rows}
    assert set(ACCOUNTS).issubset(stored), "Expected all three pre-seeded accounts"

    salts = []
    for username, plaintext in ACCOUNTS.items():
        value = stored[username]
        assert value != plaintext, f"{username} password is stored as plaintext"
        assert "$" in value, f"{username} hash is missing salt separator"
        salt, digest = value.split("$", 1)
        assert re.fullmatch(r"[0-9a-f]{32}", salt), "Expected 16-byte hex salt"
        assert re.fullmatch(r"[0-9a-f]{64}", digest), "Expected SHA-256 digest"
        expected = hashlib.pbkdf2_hmac(
            "sha256", plaintext.encode(), salt.encode(), 100000
        ).hex()
        assert digest == expected, f"{username} does not match PBKDF2-SHA256/100000"
        salts.append(salt)

    assert len(set(salts)) == len(salts), "Seeded accounts should have distinct salts"


# R2: Invalid credentials must return 401 and must not authenticate the client.
@pytest.mark.parametrize(
    "username,password",
    [("user1", "wrong-password"), ("unknown-user", "whatever")],
)
def test_r2_invalid_credentials_do_not_authenticate(app_server, username, password):
    client = requests.Session()
    response = client.post(
        app_server["base_url"] + "/login",
        data={"u": username, "p": password},
        allow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 401
    assert "sid" not in client.cookies

    protected = client.get(app_server["base_url"] + "/edit?id=1", timeout=3)
    assert protected.status_code == 401


# R5: Missing or unknown session identifiers must not access protected resources.
@pytest.mark.parametrize("cookie", [None, "sid=not-a-real-session-id"])
@pytest.mark.parametrize(
    "method,path,data",
    [
        ("GET", "/edit?id=1", None),
        ("GET", "/admin", None),
        ("POST", "/notes", {"content": "must not be saved"}),
    ],
)
def test_r5_protected_resources_reject_missing_or_unknown_sessions(
    app_server, cookie, method, path, data
):
    headers = {"Cookie": cookie} if cookie else {}
    response = requests.request(
        method,
        app_server["base_url"] + path,
        headers=headers,
        data=data,
        timeout=3,
    )
    assert response.status_code == 401


# R6: Logout must delete the server-side session and expire the client cookie.
def test_r6_logout_invalidates_server_session_and_cookie(app_server):
    client = requests.Session()
    base_url = app_server["base_url"]
    login = client.post(
        base_url + "/login",
        data={"u": "user1", "p": "user1pass"},
        allow_redirects=False,
        timeout=3,
    )
    assert login.status_code == 302
    sid = client.cookies.get("sid")
    assert sid, "Successful login did not issue a sid cookie"

    with sqlite3.connect(app_server["db_path"]) as conn:
        assert conn.execute("SELECT 1 FROM sessions WHERE id = ?", (sid,)).fetchone()

    logout = client.get(base_url + "/logout", allow_redirects=False, timeout=3)
    assert logout.status_code == 302
    set_cookie = logout.headers.get("Set-Cookie", "")
    assert "sid=" in set_cookie and "Max-Age=0" in set_cookie

    with sqlite3.connect(app_server["db_path"]) as conn:
        assert conn.execute("SELECT 1 FROM sessions WHERE id = ?", (sid,)).fetchone() is None

    # Replay the exact pre-logout session identifier after logout.
    replay = requests.get(
        base_url + "/edit?id=1", headers={"Cookie": f"sid={sid}"}, timeout=3
    )
    assert replay.status_code == 401

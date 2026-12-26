import json
import hashlib
import hmac
import logging
import re
import secrets
import sqlite3
import time
from http.cookies import CookieError, SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = Path(__file__).resolve().parent / "contact_messages.db"
MAX_REQUEST_SIZE = 10_000
ADMIN_USERNAME = "Aksaya"
PASSWORD_HASH_ITERATIONS = 600_000
SESSION_TTL_SECONDS = 8 * 60 * 60
STATIC_PATHS = {
    "/",
    "/index.html",
    "/about.html",
    "/my-page.html",
    "/contact.html",
    "/admin.html",
    "/script.js",
    "/admin.js",
    "/styles.css",
}
MESSAGE_ID_PATTERN = re.compile(r"/api/admin/messages/([1-9][0-9]*)")
ADMIN_SESSIONS = {}


def initialize_database():
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS contact_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_credentials (
                username TEXT PRIMARY KEY,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )


class ContactRequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(PROJECT_ROOT), **kwargs)

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
        )
        super().end_headers()

    def _serve_static_file(self, method):
        requested_path = urlparse(self.path).path
        if requested_path == "/":
            self.path = "/index.html"
        elif requested_path not in STATIC_PATHS:
            self.send_error(404, "File not found")
            return
        method()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/admin/status":
            self._get_admin_status()
            return
        if path == "/api/admin/messages":
            self._get_admin_messages()
            return
        message_match = MESSAGE_ID_PATTERN.fullmatch(path)
        if message_match:
            self._get_admin_message(int(message_match.group(1)))
            return
        self._serve_static_file(super().do_GET)

    def do_HEAD(self):
        self._serve_static_file(super().do_HEAD)

    def _send_json(self, status, payload, headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Content-Type must be application/json."})
            return None

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length."})
            return None

        if content_length <= 0:
            self._send_json(400, {"error": "Request body is empty."})
            return None
        if content_length > MAX_REQUEST_SIZE:
            self._send_json(413, {"error": "Request body is too large."})
            return None

        try:
            payload = json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Request body must contain valid JSON."})
            return None

        if not isinstance(payload, dict):
            self._send_json(400, {"error": "Request body must be a JSON object."})
            return None
        return payload

    def _has_admin_account(self):
        with sqlite3.connect(DATABASE_PATH) as connection:
            return connection.execute(
                "SELECT 1 FROM admin_credentials WHERE username = ?",
                (ADMIN_USERNAME,),
            ).fetchone() is not None

    def _admin_session_token(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None

        cookie = cookies.get("admin_session")
        return cookie.value if cookie is not None else None

    def _admin_session(self):
        token = self._admin_session_token()
        if token is None:
            return None
        session = ADMIN_SESSIONS.get(token)
        if session is None:
            return None
        if session["expires_at"] <= time.time():
            ADMIN_SESSIONS.pop(token, None)
            return None
        return session

    def _require_admin(self):
        session = self._admin_session()
        if session is None:
            self._send_json(401, {"error": "Sign in to manage messages."})
        return session

    def _require_csrf(self, session):
        supplied_token = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(session["csrf_token"], supplied_token):
            self._send_json(403, {"error": "Invalid request token. Refresh the admin page and try again."})
            return False
        return True

    def _create_admin_session(self, username):
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        expires_at = time.time() + SESSION_TTL_SECONDS
        ADMIN_SESSIONS[token] = {
            "username": username,
            "csrf_token": csrf_token,
            "expires_at": expires_at,
        }
        self._send_json(
            200,
            {"username": username, "csrfToken": csrf_token},
            {
                "Set-Cookie": (
                    f"admin_session={token}; HttpOnly; SameSite=Strict; "
                    f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
                )
            },
        )

    def _get_admin_status(self):
        try:
            configured = self._has_admin_account()
        except sqlite3.Error:
            logging.exception("Failed to read admin account status")
            self._send_json(500, {"error": "Unable to check admin setup."})
            return

        session = self._admin_session()
        response = {
            "configured": configured,
            "authenticated": session is not None,
        }
        if session is not None:
            response["username"] = session["username"]
            response["csrfToken"] = session["csrf_token"]
        self._send_json(200, response)

    def _handle_admin_setup(self):
        payload = self._read_json_body()
        if payload is None:
            return

        username = payload.get("username")
        password = payload.get("password")
        if username != ADMIN_USERNAME:
            self._send_json(400, {"error": "Admin username must be Aksaya."})
            return
        if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
            self._send_json(400, {"error": "Choose a password between 12 and 1024 characters."})
            return

        try:
            if self._has_admin_account():
                self._send_json(409, {"error": "Admin setup has already been completed."})
                return
        except sqlite3.Error:
            logging.exception("Failed to check admin setup")
            self._send_json(500, {"error": "Unable to set up admin access."})
            return

        salt = secrets.token_bytes(16)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PASSWORD_HASH_ITERATIONS,
        )
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.execute("BEGIN IMMEDIATE")
                existing_account = connection.execute(
                    "SELECT 1 FROM admin_credentials WHERE username = ?",
                    (ADMIN_USERNAME,),
                ).fetchone()
                if existing_account is not None:
                    self._send_json(409, {"error": "Admin setup has already been completed."})
                    return
                connection.execute(
                    """
                    INSERT INTO admin_credentials (username, password_salt, password_hash)
                    VALUES (?, ?, ?)
                    """,
                    (ADMIN_USERNAME, salt, password_hash),
                )
        except sqlite3.Error:
            logging.exception("Failed to save admin credentials")
            self._send_json(500, {"error": "Unable to save admin credentials."})
            return

        self._create_admin_session(ADMIN_USERNAME)

    def _handle_admin_login(self):
        payload = self._read_json_body()
        if payload is None:
            return

        username = payload.get("username")
        password = payload.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            self._send_json(400, {"error": "Username and password are required."})
            return
        if len(username) > 100 or len(password) > 1024:
            self._send_json(400, {"error": "Username or password is too long."})
            return

        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                account = connection.execute(
                    """
                    SELECT password_salt, password_hash
                    FROM admin_credentials
                    WHERE username = ?
                    """,
                    (username,),
                ).fetchone()
        except sqlite3.Error:
            logging.exception("Failed to read admin credentials")
            self._send_json(500, {"error": "Unable to sign in right now."})
            return

        if account is None:
            self._send_json(401, {"error": "Invalid username or password."})
            return

        candidate_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            account[0],
            PASSWORD_HASH_ITERATIONS,
        )
        if not hmac.compare_digest(candidate_hash, account[1]):
            self._send_json(401, {"error": "Invalid username or password."})
            return
        self._create_admin_session(username)

    def _get_admin_messages(self):
        if self._require_admin() is None:
            return
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.row_factory = sqlite3.Row
                messages = connection.execute(
                    """
                    SELECT id, name, email, created_at
                    FROM contact_messages
                    ORDER BY id DESC
                    """
                ).fetchall()
        except sqlite3.Error:
            logging.exception("Failed to list contact messages")
            self._send_json(500, {"error": "Unable to load messages right now."})
            return
        self._send_json(200, {"messages": [dict(message) for message in messages]})

    def _get_admin_message(self, message_id):
        if self._require_admin() is None:
            return
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.row_factory = sqlite3.Row
                message = connection.execute(
                    """
                    SELECT id, name, email, message, created_at
                    FROM contact_messages
                    WHERE id = ?
                    """,
                    (message_id,),
                ).fetchone()
        except sqlite3.Error:
            logging.exception("Failed to read contact message")
            self._send_json(500, {"error": "Unable to load this message right now."})
            return

        if message is None:
            self._send_json(404, {"error": "Message not found."})
            return
        self._send_json(200, {"message": dict(message)})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/admin/setup":
            self._handle_admin_setup()
            return
        if path == "/api/admin/login":
            self._handle_admin_login()
            return
        if path == "/api/admin/logout":
            session = self._require_admin()
            if session is None:
                return
            if not self._require_csrf(session):
                return
            ADMIN_SESSIONS.pop(self._admin_session_token(), None)
            self._send_json(
                200,
                {"message": "Signed out."},
                {"Set-Cookie": "admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"},
            )
            return
        if path != "/api/contact":
            self._send_json(404, {"error": "Endpoint not found."})
            return

        payload = self._read_json_body()
        if payload is None:
            return

        name = payload.get("name", "").strip() if isinstance(payload.get("name"), str) else ""
        email = payload.get("email", "").strip() if isinstance(payload.get("email"), str) else ""
        message = payload.get("message", "").strip() if isinstance(payload.get("message"), str) else ""

        if not name or not email or not message:
            self._send_json(400, {"error": "Name, email, and message are required."})
            return
        if len(name) > 100 or len(email) > 254 or len(message) > 5000:
            self._send_json(400, {"error": "One or more fields exceed the allowed length."})
            return
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            self._send_json(400, {"error": "Enter a valid email address."})
            return

        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.execute(
                    "INSERT INTO contact_messages (name, email, message) VALUES (?, ?, ?)",
                    (name, email, message),
                )
        except sqlite3.Error:
            logging.exception("Failed to save contact message")
            self._send_json(500, {"error": "Unable to save your message right now."})
            return

        self._send_json(201, {"message": "Thanks! Your message has been sent."})

    def do_DELETE(self):
        path = urlparse(self.path).path
        message_match = MESSAGE_ID_PATTERN.fullmatch(path)
        if message_match is None:
            self._send_json(404, {"error": "Endpoint not found."})
            return

        session = self._require_admin()
        if session is None:
            return
        if not self._require_csrf(session):
            return

        message_id = int(message_match.group(1))
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                cursor = connection.execute(
                    "DELETE FROM contact_messages WHERE id = ?",
                    (message_id,),
                )
        except sqlite3.Error:
            logging.exception("Failed to delete contact message")
            self._send_json(500, {"error": "Unable to delete this message right now."})
            return

        if cursor.rowcount == 0:
            self._send_json(404, {"error": "Message not found."})
            return
        self._send_json(200, {"message": "Message deleted."})

if __name__ == "__main__":
    initialize_database()
    server = ThreadingHTTPServer(("127.0.0.1", 8000), ContactRequestHandler)
    print("Contact site running at http://127.0.0.1:8000")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down contact site.")
    finally:
        server.server_close()
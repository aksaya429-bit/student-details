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
ADMIN_USERNAME = "aksaya429@gmail.com"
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
    "/app/register.html",
    "/app/login.html",
    "/app/dashboard.html",
    "/app/admin.html",
    "/app/auth.css",
    "/app/auth.js",
    "/app/dashboard.js",
    "/app/admin.css",
    "/app/admin.js",
}
MESSAGE_ID_PATTERN = re.compile(r"/api/admin/messages/([1-9][0-9]*)")
ADMIN_USER_ID_PATTERN = re.compile(r"/api/admin/users/([1-9][0-9]*)(?:/ban)?")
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
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                whatsapp TEXT NOT NULL,
                whatsapp_normalized TEXT,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                registered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                is_banned INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
                csrf_token_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS login_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                email TEXT NOT NULL,
                outcome TEXT NOT NULL,
                occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            """
            UPDATE admin_credentials
            SET username = ?
            WHERE username = 'Aksaya'
              AND NOT EXISTS (
                  SELECT 1 FROM admin_credentials WHERE username = ?
              )
            """,
            (ADMIN_USERNAME, ADMIN_USERNAME),
        )
        user_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(auth_users)")
        }
        if "whatsapp_normalized" not in user_columns:
            connection.execute("ALTER TABLE auth_users ADD COLUMN whatsapp_normalized TEXT")
        if "is_banned" not in user_columns:
            connection.execute(
                "ALTER TABLE auth_users ADD COLUMN is_banned INTEGER NOT NULL DEFAULT 0"
            )
        for user_id, whatsapp in connection.execute(
            "SELECT id, whatsapp FROM auth_users WHERE whatsapp_normalized IS NULL"
        ).fetchall():
            normalized_phone = re.sub(r"\D", "", whatsapp)
            if normalized_phone:
                connection.execute(
                    "UPDATE auth_users SET whatsapp_normalized = ? WHERE id = ?",
                    (normalized_phone, user_id),
                )
        connection.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_users_whatsapp_normalized
            ON auth_users(whatsapp_normalized)
            WHERE whatsapp_normalized IS NOT NULL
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
        elif requested_path in {"/app", "/app/"}:
            self.path = "/app/login.html"
        elif requested_path in {"/app/admin", "/app/admin/"}:
            self.path = "/app/admin.html"
        elif requested_path not in STATIC_PATHS:
            self.send_error(404, "File not found")
            return
        method()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/auth/status":
            self._get_auth_status()
            return
        if path == "/api/admin/status":
            self._get_admin_status()
            return
        if path == "/api/admin/messages":
            self._get_admin_messages()
            return
        if path == "/api/admin/users":
            self._get_admin_users()
            return
        if path == "/api/admin/login-activity":
            self._get_admin_login_activity()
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

    def _auth_session(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None

        cookie = cookies.get("auth_session")
        if cookie is None:
            return None

        token_hash = hashlib.sha256(cookie.value.encode("utf-8")).hexdigest()
        with sqlite3.connect(DATABASE_PATH) as connection:
            connection.row_factory = sqlite3.Row
            session = connection.execute(
                """
                SELECT auth_sessions.token_hash, auth_sessions.csrf_token_hash,
                       auth_sessions.expires_at, auth_users.id, auth_users.name,
                       auth_users.email, auth_users.whatsapp, auth_users.registered_at
                FROM auth_sessions
                JOIN auth_users ON auth_users.id = auth_sessions.user_id
                WHERE auth_sessions.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()

        if session is None or session["expires_at"] <= int(time.time()):
            return None
        return session

    def _create_auth_session(self, user_id, email):
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        csrf_token_hash = hashlib.sha256(csrf_token.encode("utf-8")).hexdigest()
        expires_at = int(time.time()) + SESSION_TTL_SECONDS
        account_banned = False
        account_missing = False
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("PRAGMA foreign_keys = ON")
                account = connection.execute(
                    "SELECT is_banned FROM auth_users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if account is None:
                    account_missing = True
                elif account[0]:
                    account_banned = True
                    connection.execute(
                        """
                        INSERT INTO login_activity (user_id, email, outcome)
                        VALUES (?, ?, 'banned')
                        """,
                        (user_id, email),
                    )
                else:
                    connection.execute(
                        "DELETE FROM auth_sessions WHERE expires_at <= ?",
                        (int(time.time()),),
                    )
                    connection.execute(
                        """
                        INSERT INTO auth_sessions (token_hash, user_id, csrf_token_hash, expires_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (token_hash, user_id, csrf_token_hash, expires_at),
                    )
                    connection.execute(
                        """
                        INSERT INTO login_activity (user_id, email, outcome)
                        VALUES (?, ?, 'success')
                        """,
                        (user_id, email),
                    )
        except sqlite3.Error:
            logging.exception("Failed to create authentication session")
            self._send_json(500, {"error": "Unable to sign in right now."})
            return

        if account_banned:
            self._send_json(403, {"error": "This account is disabled. Contact the administrator."})
            return
        if account_missing:
            self._send_json(401, {"error": "This account no longer exists."})
            return
        self._send_json(
            200,
            {"message": "Signed in successfully.", "csrfToken": csrf_token},
            {
                "Set-Cookie": (
                    f"auth_session={token}; HttpOnly; SameSite=Strict; "
                    f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
                )
            },
        )

    def _get_auth_status(self):
        try:
            session = self._auth_session()
        except sqlite3.Error:
            logging.exception("Failed to read authentication session")
            self._send_json(500, {"error": "Unable to check sign-in status."})
            return
        if session is None:
            self._send_json(200, {"authenticated": False})
            return
        csrf_token = secrets.token_urlsafe(32)
        csrf_token_hash = hashlib.sha256(csrf_token.encode("utf-8")).hexdigest()
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.execute(
                    "UPDATE auth_sessions SET csrf_token_hash = ? WHERE token_hash = ?",
                    (csrf_token_hash, session["token_hash"]),
                )
        except sqlite3.Error:
            logging.exception("Failed to refresh authentication request token")
            self._send_json(500, {"error": "Unable to verify your sign-in."})
            return
        self._send_json(
            200,
            {
                "authenticated": True,
                "user": {
                    "name": session["name"],
                    "email": session["email"],
                    "whatsapp": session["whatsapp"],
                    "registeredAt": session["registered_at"],
                },
                "csrfToken": csrf_token,
            },
        )

    def _handle_auth_register(self):
        payload = self._read_json_body()
        if payload is None:
            return

        name = payload.get("name", "").strip() if isinstance(payload.get("name"), str) else ""
        email = payload.get("email", "").strip().lower() if isinstance(payload.get("email"), str) else ""
        whatsapp = (
            payload.get("whatsapp", "").strip()
            if isinstance(payload.get("whatsapp"), str)
            else ""
        )
        password = payload.get("password")

        if not name or not email or not whatsapp or not isinstance(password, str):
            self._send_json(400, {"error": "Name, email, WhatsApp, and password are required."})
            return
        if len(name) > 100 or len(email) > 254 or len(whatsapp) > 30:
            self._send_json(400, {"error": "One or more fields exceed the allowed length."})
            return
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            self._send_json(400, {"error": "Enter a valid email address."})
            return
        normalized_phone = re.sub(r"\D", "", whatsapp)
        if len(normalized_phone) < 7 or len(normalized_phone) > 15:
            self._send_json(400, {"error": "Enter a valid WhatsApp number with 7 to 15 digits."})
            return
        if len(password) < 8 or len(password) > 1024:
            self._send_json(400, {"error": "Choose a password between 8 and 1024 characters."})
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
                existing = connection.execute(
                    """
                    SELECT email, whatsapp_normalized
                    FROM auth_users
                    WHERE email = ? OR whatsapp_normalized = ?
                    """,
                    (email, normalized_phone),
                ).fetchone()
                if existing is not None:
                    if existing[0].lower() == email:
                        self._send_json(409, {"error": "An account with that email already exists."})
                    else:
                        self._send_json(409, {"error": "An account with that WhatsApp number already exists."})
                    return
                cursor = connection.execute(
                    """
                    INSERT INTO auth_users (
                        name, email, whatsapp, whatsapp_normalized, password_salt, password_hash
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (name, email, whatsapp, normalized_phone, salt, password_hash),
                )
                user_id = cursor.lastrowid
                account = connection.execute(
                    "SELECT registered_at FROM auth_users WHERE id = ?",
                    (user_id,),
                ).fetchone()
        except sqlite3.IntegrityError:
            self._send_json(409, {"error": "An account with that email or WhatsApp number already exists."})
            return
        except sqlite3.Error:
            logging.exception("Failed to create user account")
            self._send_json(500, {"error": "Unable to create your account right now."})
            return

        self._send_json(
            201,
            {
                "message": "Your account is ready. Sign in to continue.",
                "registeredAt": account[0],
            },
        )

    def _record_login_activity(self, email, user_id, outcome):
        with sqlite3.connect(DATABASE_PATH) as connection:
            connection.execute(
                """
                INSERT INTO login_activity (user_id, email, outcome)
                VALUES (?, ?, ?)
                """,
                (user_id, email, outcome),
            )

    def _handle_auth_login(self):
        payload = self._read_json_body()
        if payload is None:
            return

        email = payload.get("email", "").strip().lower() if isinstance(payload.get("email"), str) else ""
        password = payload.get("password")
        if not email or not isinstance(password, str):
            self._send_json(400, {"error": "Email and password are required."})
            return
        if len(email) > 254 or len(password) > 1024:
            self._send_json(400, {"error": "Email or password is too long."})
            return

        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                account = connection.execute(
                    """
                    SELECT id, password_salt, password_hash, is_banned
                    FROM auth_users
                    WHERE email = ?
                    """,
                    (email,),
                ).fetchone()
        except sqlite3.Error:
            logging.exception("Failed to read user credentials")
            self._send_json(500, {"error": "Unable to sign in right now."})
            return

        if account is None:
            try:
                self._record_login_activity(email, None, "invalid")
            except sqlite3.Error:
                logging.exception("Failed to record unsuccessful login")
                self._send_json(500, {"error": "Unable to sign in right now."})
                return
            self._send_json(401, {"error": "Invalid email or password."})
            return
        candidate_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            account[1],
            PASSWORD_HASH_ITERATIONS,
        )
        if not hmac.compare_digest(candidate_hash, account[2]):
            try:
                self._record_login_activity(email, account[0], "invalid")
            except sqlite3.Error:
                logging.exception("Failed to record unsuccessful login")
                self._send_json(500, {"error": "Unable to sign in right now."})
                return
            self._send_json(401, {"error": "Invalid email or password."})
            return
        if account[3]:
            try:
                self._record_login_activity(email, account[0], "banned")
            except sqlite3.Error:
                logging.exception("Failed to record blocked login")
                self._send_json(500, {"error": "Unable to sign in right now."})
                return
            self._send_json(403, {"error": "This account is disabled. Contact the administrator."})
            return
        self._create_auth_session(account[0], email)

    def _handle_auth_logout(self):
        try:
            session = self._auth_session()
        except sqlite3.Error:
            logging.exception("Failed to read authentication session")
            self._send_json(500, {"error": "Unable to sign out right now."})
            return
        if session is None:
            self._send_json(401, {"error": "Sign in to continue."})
            return
        supplied_token = self.headers.get("X-CSRF-Token", "")
        supplied_hash = hashlib.sha256(supplied_token.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(session["csrf_token_hash"], supplied_hash):
            self._send_json(403, {"error": "Invalid request token."})
            return

        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.execute(
                    "DELETE FROM auth_sessions WHERE token_hash = ?",
                    (session["token_hash"],),
                )
        except sqlite3.Error:
            logging.exception("Failed to end authentication session")
            self._send_json(500, {"error": "Unable to sign out right now."})
            return
        self._send_json(
            200,
            {"message": "Signed out."},
            {"Set-Cookie": "auth_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"},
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
            self._send_json(400, {"error": "Admin email and password are required."})
            return
        username = username.strip().lower()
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

    def _get_admin_users(self):
        if self._require_admin() is None:
            return
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.row_factory = sqlite3.Row
                users = connection.execute(
                    """
                    SELECT id, name, email, whatsapp, registered_at, is_banned
                    FROM auth_users
                    ORDER BY registered_at DESC, id DESC
                    """
                ).fetchall()
        except sqlite3.Error:
            logging.exception("Failed to list user accounts")
            self._send_json(500, {"error": "Unable to load user accounts."})
            return
        self._send_json(200, {"users": [dict(user) for user in users]})

    def _get_admin_login_activity(self):
        if self._require_admin() is None:
            return
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.row_factory = sqlite3.Row
                activity = connection.execute(
                    """
                    SELECT id, user_id, email, outcome, occurred_at
                    FROM login_activity
                    ORDER BY id DESC
                    LIMIT 500
                    """
                ).fetchall()
        except sqlite3.Error:
            logging.exception("Failed to list login activity")
            self._send_json(500, {"error": "Unable to load login activity."})
            return
        self._send_json(200, {"activity": [dict(entry) for entry in activity]})

    def _handle_admin_user_ban(self, user_id):
        session = self._require_admin()
        if session is None:
            return
        if not self._require_csrf(session):
            return
        payload = self._read_json_body()
        if payload is None:
            return
        banned = payload.get("banned")
        if not isinstance(banned, bool):
            self._send_json(400, {"error": "The banned field must be true or false."})
            return

        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.execute("BEGIN IMMEDIATE")
                cursor = connection.execute(
                    "UPDATE auth_users SET is_banned = ? WHERE id = ?",
                    (int(banned), user_id),
                )
                if cursor.rowcount == 0:
                    self._send_json(404, {"error": "User not found."})
                    return
                if banned:
                    connection.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        except sqlite3.Error:
            logging.exception("Failed to change user access status")
            self._send_json(500, {"error": "Unable to update this user."})
            return
        message = "User banned and signed out." if banned else "User unbanned."
        self._send_json(200, {"message": message})

    def _handle_admin_user_delete(self, user_id):
        session = self._require_admin()
        if session is None:
            return
        if not self._require_csrf(session):
            return
        try:
            with sqlite3.connect(DATABASE_PATH) as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
                cursor = connection.execute("DELETE FROM auth_users WHERE id = ?", (user_id,))
        except sqlite3.Error:
            logging.exception("Failed to delete user account")
            self._send_json(500, {"error": "Unable to delete this user."})
            return
        if cursor.rowcount == 0:
            self._send_json(404, {"error": "User not found."})
            return
        self._send_json(200, {"message": "User deleted."})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/auth/register":
            self._handle_auth_register()
            return
        if path == "/api/auth/login":
            self._handle_auth_login()
            return
        if path == "/api/auth/logout":
            self._handle_auth_logout()
            return
        if path == "/api/admin/setup":
            self._handle_admin_setup()
            return
        if path == "/api/admin/login":
            self._handle_admin_login()
            return
        user_match = ADMIN_USER_ID_PATTERN.fullmatch(path)
        if user_match and path.endswith("/ban"):
            self._handle_admin_user_ban(int(user_match.group(1)))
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
        user_match = ADMIN_USER_ID_PATTERN.fullmatch(path)
        if user_match and not path.endswith("/ban"):
            self._handle_admin_user_delete(int(user_match.group(1)))
            return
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
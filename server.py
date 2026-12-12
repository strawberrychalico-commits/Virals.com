"""
My Media Vault - a small upload server.

Run:  python server.py        (or double-click start.bat)
Then open http://localhost:8000 on this computer, or the "network" address it
prints on other devices connected to the same Wi-Fi.

Only uses Python's standard library. Everything is stored in the ./data folder:
  data/vault.db    accounts, logins and file info (SQLite)
  data/uploads/    the uploaded files themselves
"""

import hashlib
import hmac
import http.server
import json
import mimetypes
import os
import re
import secrets
import socket
import sqlite3
import time
import urllib.parse
from http import cookies

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(ROOT, "data")
UPLOADS = os.path.join(DATA, "uploads")
DB_PATH = os.path.join(DATA, "vault.db")
PORT = int(os.environ.get("PORT", "8000"))
MAX_UPLOAD = 4 * 1024 ** 3          # 4 GB per file
SESSION_SECONDS = 30 * 24 * 3600    # "keep me logged in" lasts 30 days
COOKIE = "vault_session"

# Types that are safe for the browser to display inline. Anything else
# (HTML, SVG, scripts...) is always sent as a download so uploads can't run code.
INLINE_OK = re.compile(r"^(video|audio)/[\w.+-]+$|^image/(png|jpe?g|gif|webp|bmp|avif)$")

# What people are allowed to upload: videos and normal photo formats only.
ALLOWED_UPLOAD = re.compile(r"^video/[\w.+-]+$|^image/(png|jpe?g|gif|webp|bmp|avif)$")

for ext, t in ((".mkv", "video/x-matroska"), (".webm", "video/webm"), (".mov", "video/quicktime"),
               (".m4v", "video/mp4"), (".3gp", "video/3gpp"), (".ogv", "video/ogg"),
               (".webp", "image/webp"), (".avif", "image/avif")):
    mimetypes.add_type(t, ext)

AVATARS = os.path.join(DATA, "avatars")
MAX_AVATAR = 5 * 1024 ** 2          # 5 MB profile picture
os.makedirs(UPLOADS, exist_ok=True)
os.makedirs(AVATARS, exist_ok=True)


def db():
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    return con


con = db()
con.executescript("""
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE COLLATE NOCASE,
  display TEXT, salt TEXT, hash TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS files(
  id TEXT PRIMARY KEY, owner INTEGER, title TEXT, description TEXT,
  file_name TEXT, type TEXT, kind TEXT, size INTEGER, added INTEGER);
CREATE TABLE IF NOT EXISTS history(
  user_id INTEGER, file_id TEXT, viewed INTEGER, PRIMARY KEY(user_id, file_id));
""")
_cols = [r["name"] for r in con.execute("PRAGMA table_info(users)")]
if "is_admin" not in _cols:
    con.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
if "avatar_type" not in _cols:
    con.execute("ALTER TABLE users ADD COLUMN avatar_type TEXT")
if "avatar_ver" not in _cols:
    con.execute("ALTER TABLE users ADD COLUMN avatar_ver INTEGER NOT NULL DEFAULT 0")
if "prefs" not in _cols:
    con.execute("ALTER TABLE users ADD COLUMN prefs TEXT")
con.commit()
con.close()

# Every file listing includes who uploaded it and their profile picture.
FILE_SELECT = ("SELECT files.*, users.display AS owner_name, users.avatar_type AS owner_avatar_type, "
               "users.avatar_ver AS owner_avatar_ver FROM files JOIN users ON users.id = files.owner ")


def avatar_url(user_id, avatar_type, ver):
    return f"/avatar/{user_id}?v={ver}" if avatar_type else None


def me_json(u):
    try:
        prefs = json.loads(u["prefs"]) if u["prefs"] else None
    except ValueError:
        prefs = None
    return {"user": u["display"], "admin": bool(u["is_admin"]),
            "avatar": avatar_url(u["id"], u["avatar_type"], u["avatar_ver"]),
            "prefs": prefs}


# Look-and-feel options people can pick, and the values allowed for each.
PREF_CHOICES = {
    "theme": {"dark", "light", "auto"},
    "textSize": {"small", "normal", "large"},
    "thumbSize": {"small", "medium", "large"},
}


def clean_prefs(data):
    out = {}
    for key, allowed in PREF_CHOICES.items():
        if data.get(key) in allowed:
            out[key] = data[key]
    accent = str(data.get("accent", ""))
    if re.fullmatch(r"#[0-9a-fA-F]{6}", accent):
        out["accent"] = accent.lower()
    return out


def looks_like_image(data, ctype):
    if ctype == "image/jpeg":
        return data[:3] == b"\xff\xd8\xff"
    if ctype == "image/png":
        return data[:8] == b"\x89PNG\r\n\x1a\n"
    if ctype == "image/webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return salt.hex(), digest.hex()


def kind_of(ctype):
    for k in ("video", "image", "audio"):
        if ctype.startswith(k + "/"):
            return k
    return "other"


def file_json(row, me):
    return {
        "id": row["id"], "title": row["title"], "description": row["description"],
        "fileName": row["file_name"], "type": row["type"], "kind": row["kind"],
        "size": row["size"], "added": row["added"], "owner": row["owner_name"],
        "ownerAvatar": avatar_url(row["owner"], row["owner_avatar_type"], row["owner_avatar_ver"]),
        "mine": row["owner"] == me["id"],
        "canDelete": row["owner"] == me["id"] or bool(me["is_admin"]),
    }


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "MediaVault/1.0"

    def log_message(self, fmt, *args):
        pass  # keep the console quiet; uploads are logged separately

    # ---------- response helpers ----------
    def send_json(self, obj, status=200, cookie=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def fail(self, status, msg):
        self.send_json({"error": msg}, status)

    def read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 100_000:
            raise ValueError("too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def session_token(self):
        try:
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            return None
        return c[COOKIE].value if COOKIE in c else None

    def current_user(self):
        token = self.session_token()
        if not token:
            return None
        con = db()
        row = con.execute(
            "SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id "
            "WHERE token = ? AND expires > ?", (token, int(time.time()))).fetchone()
        con.close()
        return row

    def start_session(self, user_id, remember):
        token = secrets.token_urlsafe(32)
        con = db()
        con.execute("DELETE FROM sessions WHERE expires < ?", (int(time.time()),))
        con.execute("INSERT INTO sessions VALUES (?,?,?)",
                    (token, user_id, int(time.time()) + SESSION_SECONDS))
        con.commit()
        con.close()
        cookie = f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax"
        if remember:
            cookie += f"; Max-Age={SESSION_SECONDS}"
        return cookie

    # Requests that change things must carry a custom header. Browsers won't let
    # other websites add it, which blocks cross-site request forgery.
    def from_our_page(self):
        if self.headers.get("X-Vault") != "1":
            self.fail(403, "Forbidden")
            return False
        return True

    # ---------- GET ----------
    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        path = url.path

        if path in ("/", "/index.html"):
            with open(os.path.join(ROOT, "index.html"), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/me":
            u = self.current_user()
            return self.send_json(me_json(u) if u else {"user": None})

        user = self.current_user()

        if path == "/api/files":
            if not user:
                return self.fail(401, "Please log in.")
            con = db()
            rows = con.execute(FILE_SELECT + "ORDER BY added DESC").fetchall()
            con.close()
            return self.send_json({"files": [file_json(r, user) for r in rows]})

        if path == "/api/history":
            if not user:
                return self.fail(401, "Please log in.")
            con = db()
            rows = con.execute(
                FILE_SELECT.replace("SELECT files.*", "SELECT files.*, history.viewed")
                + "JOIN history ON history.file_id = files.id "
                  "WHERE history.user_id = ? ORDER BY history.viewed DESC LIMIT 200",
                (user["id"],)).fetchall()
            con.close()
            return self.send_json({"history": [dict(file_json(r, user), viewed=r["viewed"]) for r in rows]})

        m = re.fullmatch(r"/avatar/(\d+)", path)
        if m:
            if not user:
                return self.fail(401, "Please log in.")
            return self.serve_avatar(int(m.group(1)))

        m = re.fullmatch(r"/media/([0-9a-f]{24})", path)
        if m:
            if not user:
                return self.fail(401, "Please log in.")
            return self.serve_media(m.group(1), "download" in urllib.parse.parse_qs(url.query))

        self.fail(404, "Not found")

    def serve_avatar(self, uid):
        con = db()
        row = con.execute("SELECT avatar_type FROM users WHERE id = ?", (uid,)).fetchone()
        con.close()
        fpath = os.path.join(AVATARS, str(uid))
        if not row or not row["avatar_type"] or not os.path.exists(fpath):
            return self.fail(404, "No profile picture")
        with open(fpath, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", row["avatar_type"])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "private, max-age=604800")  # URL changes when the picture does
        self.end_headers()
        self.wfile.write(body)

    def serve_media(self, fid, download):
        con = db()
        row = con.execute("SELECT * FROM files WHERE id = ?", (fid,)).fetchone()
        con.close()
        fpath = os.path.join(UPLOADS, fid)
        if not row or not os.path.exists(fpath):
            return self.fail(404, "File not found")

        size = os.path.getsize(fpath)
        start, end, status = 0, size - 1, 200
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", self.headers.get("Range", "").strip())
        if m and (m.group(1) or m.group(2)):
            if m.group(1):
                start = int(m.group(1))
                end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
            else:
                start = max(0, size - int(m.group(2)))
            if start > end or start >= size:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status = 206

        inline = INLINE_OK.match(row["type"]) and not download
        quoted = urllib.parse.quote(row["file_name"])
        self.send_response(status)
        self.send_header("Content-Type", row["type"] if inline else "application/octet-stream")
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "private, max-age=3600")
        self.send_header("Content-Disposition",
                         f"{'inline' if inline else 'attachment'}; filename*=UTF-8''{quoted}")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        try:
            with open(fpath, "rb") as f:
                f.seek(start)
                remaining = end - start + 1
                while remaining > 0:
                    chunk = f.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except ConnectionError:
            pass  # viewer skipped ahead or closed the video

    # ---------- POST ----------
    def do_POST(self):
        if not self.from_our_page():
            return
        path = urllib.parse.urlparse(self.path).path

        if path in ("/api/signup", "/api/login"):
            try:
                data = self.read_json()
            except Exception:
                return self.fail(400, "Bad request")
            name = str(data.get("username", "")).strip()
            pw = str(data.get("password", ""))
            remember = bool(data.get("remember"))
            con = db()
            try:
                if path == "/api/signup":
                    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", name):
                        return self.fail(400, "Username: 3–24 letters, numbers, _ . or -")
                    if len(pw) < 6:
                        return self.fail(400, "Password must be at least 6 characters.")
                    salt, h = hash_password(pw)
                    try:
                        cur = con.execute(
                            "INSERT INTO users(username, display, salt, hash, created) VALUES (?,?,?,?,?)",
                            (name, name, salt, h, int(time.time())))
                        con.commit()
                    except sqlite3.IntegrityError:
                        return self.fail(409, "That username is taken.")
                    uid = cur.lastrowid
                    print(f"New account: {name}")
                else:
                    row = con.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()
                    if not row:
                        return self.fail(401, "No account with that username. Need to sign up?")
                    _, h = hash_password(pw, bytes.fromhex(row["salt"]))
                    if not hmac.compare_digest(h, row["hash"]):
                        return self.fail(401, "Wrong password.")
                    uid = row["id"]
                u = con.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            finally:
                con.close()
            return self.send_json(me_json(u), cookie=self.start_session(uid, remember))

        if path == "/api/logout":
            try:
                c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
                if COOKIE in c:
                    con = db()
                    con.execute("DELETE FROM sessions WHERE token = ?", (c[COOKIE].value,))
                    con.commit()
                    con.close()
            except cookies.CookieError:
                pass
            return self.send_json({"ok": True}, cookie=f"{COOKIE}=; Path=/; Max-Age=0")

        if path == "/api/upload":
            return self.handle_upload()

        user = self.current_user()
        if not user:
            return self.fail(401, "Please log in.")

        if path == "/api/avatar":
            return self.handle_avatar(user)

        if path == "/api/prefs":
            try:
                data = self.read_json()
            except Exception:
                return self.fail(400, "Bad request")
            con = db()
            con.execute("UPDATE users SET prefs = ? WHERE id = ?",
                        (json.dumps(clean_prefs(data if isinstance(data, dict) else {})), user["id"]))
            con.commit()
            con.close()
            return self.send_json({"ok": True})

        if path == "/api/password":
            try:
                data = self.read_json()
            except Exception:
                return self.fail(400, "Bad request")
            current, new = str(data.get("current", "")), str(data.get("new", ""))
            _, h = hash_password(current, bytes.fromhex(user["salt"]))
            if not hmac.compare_digest(h, user["hash"]):
                return self.fail(400, "Your current password is wrong.")
            if len(new) < 6:
                return self.fail(400, "New password must be at least 6 characters.")
            salt, h = hash_password(new)
            con = db()
            con.execute("UPDATE users SET salt = ?, hash = ? WHERE id = ?", (salt, h, user["id"]))
            # Log out every other device, keep this one logged in.
            con.execute("DELETE FROM sessions WHERE user_id = ? AND token != ?",
                        (user["id"], self.session_token()))
            con.commit()
            con.close()
            return self.send_json({"ok": True})

        m = re.fullmatch(r"/api/history/([0-9a-f]{24})", path)
        if m:
            con = db()
            if con.execute("SELECT 1 FROM files WHERE id = ?", (m.group(1),)).fetchone():
                con.execute("INSERT INTO history VALUES (?,?,?) ON CONFLICT(user_id, file_id) "
                            "DO UPDATE SET viewed = excluded.viewed",
                            (user["id"], m.group(1), int(time.time() * 1000)))
                con.commit()
            con.close()
            return self.send_json({"ok": True})

        self.fail(404, "Not found")

    def handle_avatar(self, user):
        length = int(self.headers.get("Content-Length") or -1)
        if length <= 0:
            return self.fail(411, "Missing picture")
        if length > MAX_AVATAR:
            return self.fail(413, "Picture is too big (5 MB max).")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        data = self.rfile.read(length)
        if len(data) != length:
            return self.fail(400, "Upload was interrupted.")
        if not looks_like_image(data, ctype):
            return self.fail(415, "Profile picture must be a JPG, PNG or WebP image.")
        tmp = os.path.join(AVATARS, f"{user['id']}.tmp")
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, os.path.join(AVATARS, str(user["id"])))
        con = db()
        con.execute("UPDATE users SET avatar_type = ?, avatar_ver = avatar_ver + 1 WHERE id = ?",
                    (ctype, user["id"]))
        con.commit()
        u = con.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        con.close()
        self.send_json(me_json(u))

    def handle_upload(self):
        user = self.current_user()
        if not user:
            return self.fail(401, "Please log in.")
        length = int(self.headers.get("Content-Length") or -1)
        if length < 0:
            return self.fail(411, "Missing file size")
        if length > MAX_UPLOAD:
            return self.fail(413, "File is too big (4 GB max).")

        name = urllib.parse.unquote(self.headers.get("X-Filename", "file"))
        name = os.path.basename(name.replace("\\", "/"))[:200] or "file"
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if not re.fullmatch(r"[\w.+-]+/[\w.+-]+", ctype) or ctype == "application/octet-stream":
            ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        if not ALLOWED_UPLOAD.match(ctype):
            return self.fail(415, "Only videos and photos can be uploaded.")

        fid = secrets.token_hex(12)
        fpath = os.path.join(UPLOADS, fid)
        remaining = length
        try:
            with open(fpath, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(1 << 20, remaining))
                    if not chunk:
                        raise ConnectionError("client went away")
                    f.write(chunk)
                    remaining -= len(chunk)
        except Exception:
            try:
                os.remove(fpath)
            except OSError:
                pass
            return self.fail(400, "Upload was interrupted.")

        title = re.sub(r"\.[^.]+$", "", name) or name
        con = db()
        con.execute("INSERT INTO files VALUES (?,?,?,?,?,?,?,?,?)",
                    (fid, user["id"], title, "", name, ctype, kind_of(ctype), length,
                     int(time.time() * 1000)))
        con.commit()
        row = con.execute(FILE_SELECT + "WHERE files.id = ?", (fid,)).fetchone()
        con.close()
        print(f"{user['display']} uploaded {name} ({length:,} bytes)")
        self.send_json({"file": file_json(row, user)})

    # ---------- edit (owner only) / delete (owner or admin) ----------
    def owned_file(self, admin_ok=False):
        user = self.current_user()
        if not user:
            self.fail(401, "Please log in.")
            return None, None
        m = re.fullmatch(r"/api/files/([0-9a-f]{24})", urllib.parse.urlparse(self.path).path)
        if not m:
            self.fail(404, "Not found")
            return None, None
        con = db()
        row = con.execute("SELECT * FROM files WHERE id = ?", (m.group(1),)).fetchone()
        con.close()
        if not row:
            self.fail(404, "File not found")
            return None, None
        if row["owner"] != user["id"] and not (admin_ok and user["is_admin"]):
            self.fail(403, "You can only change your own uploads.")
            return None, None
        return user, row

    def do_PATCH(self):
        if not self.from_our_page():
            return
        user, row = self.owned_file()
        if not row:
            return
        try:
            data = self.read_json()
        except Exception:
            return self.fail(400, "Bad request")
        title = str(data.get("title", row["title"])).strip()[:200] or row["file_name"]
        desc = str(data.get("description", row["description"]))[:5000]
        con = db()
        con.execute("UPDATE files SET title = ?, description = ? WHERE id = ?", (title, desc, row["id"]))
        con.commit()
        con.close()
        self.send_json({"ok": True})

    def do_DELETE(self):
        if not self.from_our_page():
            return
        path = urllib.parse.urlparse(self.path).path
        if path in ("/api/avatar", "/api/history"):
            me = self.current_user()
            if not me:
                return self.fail(401, "Please log in.")
            con = db()
            if path == "/api/avatar":
                con.execute("UPDATE users SET avatar_type = NULL, avatar_ver = avatar_ver + 1 WHERE id = ?",
                            (me["id"],))
                try:
                    os.remove(os.path.join(AVATARS, str(me["id"])))
                except OSError:
                    pass
            else:
                con.execute("DELETE FROM history WHERE user_id = ?", (me["id"],))
            con.commit()
            u = con.execute("SELECT * FROM users WHERE id = ?", (me["id"],)).fetchone()
            con.close()
            return self.send_json(me_json(u))

        user, row = self.owned_file(admin_ok=True)
        if not row:
            return
        con = db()
        con.execute("DELETE FROM history WHERE file_id = ?", (row["id"],))
        con.execute("DELETE FROM files WHERE id = ?", (row["id"],))
        con.commit()
        con.close()
        try:
            os.remove(os.path.join(UPLOADS, row["id"]))
        except OSError:
            pass
        who = "" if row["owner"] == user["id"] else " (as admin)"
        print(f"{user['display']} deleted {row['file_name']}{who}")
        self.send_json({"ok": True})


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))  # no packet is sent; just picks the Wi-Fi interface
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return None


def admin_command(args):
    """Usage:
  python server.py admin list
  python server.py admin add <username>          make an account an admin
  python server.py admin remove <username>       take admin away
  python server.py admin create <username> <password>    new admin account
  python server.py admin password <username> <new password>"""
    con = db()
    if len(args) == 3 and args[0] in ("create", "password"):
        name, pw = args[1], args[2]
        if len(pw) < 6:
            print("Password must be at least 6 characters.")
        elif args[0] == "create":
            if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", name):
                print("Username: 3-24 letters, numbers, _ . or -")
            else:
                salt, h = hash_password(pw)
                try:
                    con.execute("INSERT INTO users(username, display, salt, hash, created, is_admin) "
                                "VALUES (?,?,?,?,?,1)", (name, name, salt, h, int(time.time())))
                    con.commit()
                    print(f"Created admin account '{name}'.")
                except sqlite3.IntegrityError:
                    print(f"'{name}' already exists. Use 'admin password' to change its password.")
        else:
            row = con.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()
            if not row:
                print(f"No account called '{name}'.")
            else:
                salt, h = hash_password(pw)
                con.execute("UPDATE users SET salt = ?, hash = ? WHERE id = ?", (salt, h, row["id"]))
                con.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))  # log out everywhere
                con.commit()
                print(f"Password changed for '{name}'.")
    elif args[:1] == ["list"] or not args:
        for r in con.execute("SELECT display, is_admin FROM users ORDER BY id"):
            print(f"  {r['display']}{'   <- ADMIN' if r['is_admin'] else ''}")
    elif len(args) == 2 and args[0] in ("add", "remove"):
        cur = con.execute("UPDATE users SET is_admin = ? WHERE username = ?",
                          (1 if args[0] == "add" else 0, args[1]))
        con.commit()
        if cur.rowcount:
            print(f"{args[1]} is {'now an admin' if args[0] == 'add' else 'no longer an admin'}.")
        else:
            print(f"No account called '{args[1]}'.")
    else:
        print(admin_command.__doc__)
    con.close()


if __name__ == "__main__":
    import sys
    if sys.argv[1:2] == ["admin"]:
        admin_command(sys.argv[2:])
        sys.exit()
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("My Media Vault is running!")
    print(f"  On this computer:   http://localhost:{PORT}")
    ip = lan_ip()
    if ip:
        print(f"  On your network:    http://{ip}:{PORT}   (phones/laptops on the same Wi-Fi)")
    print("Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")

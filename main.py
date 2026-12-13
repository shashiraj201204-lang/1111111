#!/usr/bin/env python3
"""XIRUS Secure API Control Panel - Flask + MySQL.

    pip install -r requirements.txt
    python main.py

Every value in CONFIGURATION can also be set as an environment variable
(recommended on Render / any host) so secrets never need to live in the file.
"""
from __future__ import annotations

import atexit, hashlib, hmac, ipaddress, json, logging, os, queue, re, secrets
import tempfile, threading, time
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from urllib.parse import urlparse

import mysql.connector
import requests
from flask import Flask, jsonify, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

# ======================== CONFIGURATION ========================
def _env(name, default):
    return os.getenv(name, default)

ADMIN_PASSWORD = _env("ADMIN_PASSWORD", "shashi977")
SECRET_KEY = _env("SECRET_KEY", "XIRUS_9fK7mQ2vL8xR4pT6wN3zA5cH1jD0sB7eY")
DB_HOST = _env("DB_HOST", "mysql-xirusmodz.alwaysdata.net")
DB_PORT = int(_env("DB_PORT", "3306"))
DB_USER = _env("DB_USER", "xirusmodz")
DB_PASS = _env("DB_PASS", "XIRUS@123")
DB_NAME = _env("DB_NAME", "xirusmodz_krishnam")
DB_POOL_SIZE = int(_env("DB_POOL_SIZE", "1"))   # per process; keep small on shared/free MySQL

HOST = _env("HOST", "0.0.0.0")
PORT = int(_env("PORT", "10000"))
APP_VERSION = 1
TOKEN_TTL_SECONDS = int(_env("TOKEN_TTL_SECONDS", "300"))
MAX_REPO_BYTES = int(_env("MAX_REPO_MB", "150")) * 1024 * 1024
MAX_REQUESTS_PER_MINUTE = int(_env("MAX_REQUESTS_PER_MINUTE", "30"))
REPO_CACHE_TTL = int(_env("REPO_CACHE_TTL", "120"))        # seconds the GitHub archive is reused
MAX_CONCURRENT_DOWNLOADS = int(_env("MAX_CONCURRENT_DOWNLOADS", "3"))
AUTO_BLOCK_FAILS = int(_env("AUTO_BLOCK_FAILS", "8"))      # failures in 10 min before auto-block
AUTO_BLOCK_SECONDS = int(_env("AUTO_BLOCK_SECONDS", "1800"))
EVENT_RETENTION_DAYS = int(_env("EVENT_RETENTION_DAYS", "30"))
GITHUB_TOKEN = _env("GITHUB_TOKEN", "")                    # optional: private repos / higher limits
# Shared secret used by the Android app to sign requests. Leave empty and a strong
# one is generated once and stored in the DB (see dashboard -> Controls -> Signing key).
APP_SHARED_SECRET = _env("APP_SHARED_SECRET", "shashi977ultra")
ON_RENDER = bool(os.getenv("RENDER"))
COOKIE_SECURE = _env("COOKIE_SECURE", "1" if ON_RENDER else "0") == "1"
TRUST_PROXY = _env("TRUST_PROXY", "1" if ON_RENDER else "0") == "1"
# ===============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UTC = timezone.utc
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("xirus")

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.json.sort_keys = False
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=COOKIE_SECURE, PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
                  MAX_CONTENT_LENGTH=1024 * 1024)
if TRUST_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ---------------------------- shared state ----------------------------
runtime_settings = {
    "global_api": True, "download_api": True, "password_api": True, "maintenance": False,
    "browser_detection": True, "auto_ip_block": True, "testing_mode": False, "required_version": 1,
}
state = {"repo": "", "secret": ""}
db_pool = None
_booted = False
_boot_failed_at = 0.0
_boot_lock = threading.Lock()
jobs: "queue.Queue" = queue.Queue(maxsize=5000)      # async DB writes (logs, devices, tokens)
memory_tokens: dict = {}                              # sha256(token) -> {password, expires}
tok_lock = threading.Lock()
rate_state: dict = {}; fail_state: dict = {}; login_state: dict = {}
ip_rules: dict = {}                                   # ip -> (allow|deny, expires_ts|None)
revoked_devices: set = set()
repo_cache: dict = {}                                 # repo url -> {path, exp, name}
fetch_lock = threading.Lock()
dl_slots = threading.BoundedSemaphore(MAX_CONCURRENT_DOWNLOADS)

SCHEMA = """
CREATE TABLE IF NOT EXISTS xirus_settings (
  setting_key VARCHAR(80) PRIMARY KEY, setting_value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS xirus_events (
  id BIGINT AUTO_INCREMENT PRIMARY KEY, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  event_type VARCHAR(60) NOT NULL, ip VARCHAR(64), endpoint VARCHAR(120),
  method VARCHAR(12), user_agent VARCHAR(500), status_code INT,
  detail TEXT, INDEX idx_event_time(created_at), INDEX idx_event_type(event_type)
);
CREATE TABLE IF NOT EXISTS xirus_tokens (
  token_hash CHAR(64) PRIMARY KEY, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  expires_at DATETIME NOT NULL, used TINYINT(1) DEFAULT 0, ip VARCHAR(64)
);
CREATE TABLE IF NOT EXISTS xirus_devices (
  device_id VARCHAR(128) PRIMARY KEY, first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP, request_count BIGINT DEFAULT 0,
  revoked TINYINT(1) DEFAULT 0
);
CREATE TABLE IF NOT EXISTS xirus_ip_rules (
  ip VARCHAR(64) PRIMARY KEY, rule_type ENUM('allow','deny') NOT NULL,
  expires_at DATETIME NULL, reason VARCHAR(255), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS xirus_admin_audit (
  id BIGINT AUTO_INCREMENT PRIMARY KEY, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  action VARCHAR(120), detail TEXT, ip VARCHAR(64)
);
"""
Q_COUNTS = ("SELECT (SELECT COUNT(*) FROM xirus_events) requests,"
            "(SELECT COUNT(*) FROM xirus_events WHERE event_type='download') downloads,"
            "(SELECT COUNT(*) FROM xirus_events WHERE event_type='blocked') blocked,"
            "(SELECT COUNT(*) FROM xirus_devices) devices,"
            "(SELECT COUNT(*) FROM xirus_tokens WHERE used=0 AND expires_at>UTC_TIMESTAMP()) tokens")
Q_EVENTS = ("SELECT id,created_at,event_type,ip,endpoint,method,status_code,detail "
            "FROM xirus_events ORDER BY id DESC LIMIT %s")
Q_TOKENS = "SELECT token_hash,created_at,expires_at,used,ip FROM xirus_tokens ORDER BY created_at DESC LIMIT 100"
Q_DEVICES = ("SELECT device_id,first_seen,last_seen,request_count,revoked "
             "FROM xirus_devices ORDER BY last_seen DESC LIMIT 200")
Q_IPS = ("SELECT ip,rule_type,expires_at,reason,created_at FROM xirus_ip_rules "
         "WHERE expires_at IS NULL OR expires_at>UTC_TIMESTAMP() ORDER BY created_at DESC LIMIT 200")
Q_EVENT_INSERT = ("INSERT INTO xirus_events(event_type,ip,endpoint,method,user_agent,status_code,detail) "
                  "VALUES(%s,%s,%s,%s,%s,%s,%s)")
Q_IP_UPSERT = ("INSERT INTO xirus_ip_rules(ip,rule_type,reason,expires_at) VALUES(%s,%s,%s,%s) "
               "ON DUPLICATE KEY UPDATE rule_type=VALUES(rule_type),reason=VALUES(reason),expires_at=VALUES(expires_at)")

# ------------------------------ database ------------------------------
class LazyPool:
    """Opens connections only when needed (never more than `size`), unlike mysql's pool
    which opens all of them at start. Keeps us under max_user_connections."""
    def __init__(self, size):
        self.size, self.made = max(1, size), 0
        self.idle = queue.LifoQueue()
        self.lock = threading.Lock()

    def _new(self):
        return mysql.connector.connect(
            host=DB_HOST, port=DB_PORT, user=DB_USER, password=DB_PASS, database=DB_NAME,
            connection_timeout=8, autocommit=True, charset="utf8mb4", time_zone="+00:00")

    def _drop(self, raw):
        try: raw.close()
        except Exception: pass
        with self.lock:
            self.made -= 1

    def get(self):
        deadline = time.time() + 6
        while True:
            try:
                raw, t = self.idle.get_nowait()
            except queue.Empty:
                with self.lock:
                    make = self.made < self.size
                    if make: self.made += 1
                if make:
                    try:
                        return PooledConn(self, self._new())
                    except Exception:
                        with self.lock: self.made -= 1
                        raise
                try:
                    raw, t = self.idle.get(timeout=0.3)
                except queue.Empty:
                    if time.time() > deadline:
                        raise RuntimeError("database pool busy")
                    continue
            if time.time() - t > 20:                      # idle a while: make sure it is still alive
                try: raw.ping(reconnect=False)
                except Exception:
                    self._drop(raw); continue
            return PooledConn(self, raw)

    def release(self, raw, bad):
        if bad: self._drop(raw)
        else: self.idle.put((raw, time.time()))

class PooledConn:
    def __init__(self, pool, raw):
        self._pool, self.raw, self.bad, self._done = pool, raw, False, False
    def cursor(self, *a, **k):
        return self.raw.cursor(*a, **k)
    def close(self):
        if not self._done:
            self._done = True
            self._pool.release(self.raw, self.bad)

def get_conn():
    return db_pool.get()

def query(sql, params=(), fetch=False):
    conn = get_conn()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(sql, params)
        res = cur.fetchall() if fetch else cur.rowcount
        cur.close()
        return res
    except Exception:
        conn.bad = True
        raise
    finally:
        conn.close()

def multi(stmts):
    """Run several SELECTs on ONE connection (one pool checkout instead of many)."""
    conn = get_conn()
    try:
        cur = conn.cursor(dictionary=True)
        out = []
        for sql, params in stmts:
            cur.execute(sql, params)
            out.append(cur.fetchall())
        cur.close()
        return out
    except Exception:
        conn.bad = True
        raise
    finally:
        conn.close()

def enqueue(sql, params=()):
    """Fire-and-forget write: request threads never wait on MySQL for logging."""
    try:
        jobs.put_nowait((sql, params))
    except queue.Full:
        pass

def clean(v):
    if isinstance(v, datetime):
        return v.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")
    if isinstance(v, Decimal):
        return int(v)
    if isinstance(v, (bytes, bytearray)):
        return v.decode("utf-8", "replace")
    return v

def rows(res):
    return [{k: clean(v) for k, v in r.items()} for r in res]

def utc_dt(ts):
    return datetime.fromtimestamp(ts, UTC).replace(tzinfo=None)

def _drop_file(path, delay=120):
    def rm():
        try: os.unlink(path)
        except OSError: pass
    t = threading.Timer(delay, rm); t.daemon = True; t.start()

def _janitor():
    now = time.time()
    for store, win in ((rate_state, 60), (fail_state, 600), (login_state, 600)):
        for k in [k for k, v in list(store.items()) if not v or now - v[-1] > win]:
            store.pop(k, None)
    with tok_lock:
        for k in [k for k, v in memory_tokens.items() if v["expires"] < now]:
            memory_tokens.pop(k, None)
    for k, v in list(ip_rules.items()):
        if v[1] and v[1] < now:
            ip_rules.pop(k, None)
    for k, c in list(repo_cache.items()):
        if c["exp"] < now:
            repo_cache.pop(k, None); _drop_file(c["path"])

def _worker():
    last_clean = last_prune = 0.0
    while True:
        try: batch = [jobs.get(timeout=30)]
        except queue.Empty: batch = []
        while batch and len(batch) < 200:
            try: batch.append(jobs.get_nowait())
            except queue.Empty: break
        if batch:
            try:
                conn = get_conn()
                try:
                    cur = conn.cursor()
                    for sql, params in batch:
                        try: cur.execute(sql, params)
                        except mysql.connector.Error as exc:
                            log.warning("db job failed: %s", exc)
                            if isinstance(exc, (mysql.connector.OperationalError, mysql.connector.InterfaceError)):
                                conn.bad = True; break
                    cur.close()
                finally:
                    conn.close()
            except Exception as exc:
                log.warning("db worker: %s", exc)
        now = time.time()
        if now - last_clean > 30:
            last_clean = now
            try: _janitor()
            except Exception: log.exception("janitor")
        if now - last_prune > 3600:
            last_prune = now
            try:
                query("DELETE FROM xirus_events WHERE created_at < UTC_TIMESTAMP() - INTERVAL %s DAY", (EVENT_RETENTION_DAYS,))
                query("DELETE FROM xirus_tokens WHERE expires_at < UTC_TIMESTAMP() - INTERVAL 1 DAY")
            except Exception: log.exception("prune")

def bootstrap():
    global db_pool, _booted
    with _boot_lock:
        if _booted:
            return
        if not DB_HOST:
            raise RuntimeError("Set the MySQL configuration (DB_HOST etc.) before starting.")
        db_pool = LazyPool(DB_POOL_SIZE)
        conn = get_conn()
        try:
            cur = conn.cursor()
            for stmt in SCHEMA.split(";"):
                if stmt.strip():
                    cur.execute(stmt)
            cur.close()
        finally:
            conn.close()
        for r in query("SELECT setting_key,setting_value FROM xirus_settings", fetch=True):
            k, v = r["setting_key"], r["setting_value"]
            if k in runtime_settings: runtime_settings[k] = coerce(k, v)
            elif k == "active_repository": state["repo"] = v
            elif k == "app_secret": state["secret"] = v
        if APP_SHARED_SECRET and not APP_SHARED_SECRET.startswith("CHANGE_"):
            state["secret"] = APP_SHARED_SECRET
        elif not state["secret"]:
            state["secret"] = secrets.token_urlsafe(32)
            set_setting("app_secret", state["secret"])
        for r in query("SELECT ip,rule_type,expires_at FROM xirus_ip_rules", fetch=True):
            exp = r["expires_at"].replace(tzinfo=UTC).timestamp() if r["expires_at"] else None
            if not exp or exp > time.time():
                ip_rules[r["ip"]] = (r["rule_type"], exp)
        revoked_devices.update(r["device_id"] for r in query(
            "SELECT device_id FROM xirus_devices WHERE revoked=1", fetch=True))
        threading.Thread(target=_worker, name="xirus-db-worker", daemon=True).start()
        _booted = True
        log.info("XIRUS ready (repo=%s)", state["repo"] or "not set")

def coerce(key, value):
    if key == "required_version":
        return max(0, int(value))
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)

def get_setting(key, default=None):
    r = query("SELECT setting_value FROM xirus_settings WHERE setting_key=%s", (key,), True)
    return r[0]["setting_value"] if r else default

def set_setting(key, value):
    query("INSERT INTO xirus_settings(setting_key,setting_value) VALUES(%s,%s) "
          "ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)", (key, str(value)))

# ------------------------------ helpers ------------------------------
def client_ip():
    return request.remote_addr or "unknown"

def audit(action, detail=""):
    enqueue("INSERT INTO xirus_admin_audit(action,detail,ip) VALUES(%s,%s,%s)",
            (action, str(detail)[:4000], client_ip()))

def event(kind, status=200, detail=""):
    enqueue(Q_EVENT_INSERT, (kind, client_ip(), request.path[:120], request.method,
                             request.headers.get("User-Agent", "")[:500], status, str(detail)[:2000]))

def hit(store, key, window):
    now = time.time()
    b = [t for t in store.get(key, ()) if now - t < window]
    b.append(now)
    store[key] = b
    return len(b)

def recent(store, key, window):
    now = time.time()
    return sum(1 for t in store.get(key, ()) if now - t < window)

def body():
    d = request.get_json(silent=True)
    return d if isinstance(d, dict) else {}

def ip_rule_for(ip):
    r = ip_rules.get(ip)
    if not r:
        return None
    if r[1] and r[1] < time.time():
        ip_rules.pop(ip, None)
        return None
    return r[0]

def set_ip_rule(ip, rule, reason, expires_ts=None, sync=False):
    ip_rules[ip] = (rule, expires_ts)
    (query if sync else enqueue)(Q_IP_UPSERT, (ip, rule, reason[:255], utc_dt(expires_ts) if expires_ts else None))

def note_failure():
    """Count a failed/abusive request and auto-block the IP after repeated failures."""
    if not runtime_settings["auto_ip_block"] or runtime_settings["testing_mode"]:
        return
    ip = client_ip()
    if ip_rule_for(ip) == "allow":
        return
    if hit(fail_state, ip, 600) >= AUTO_BLOCK_FAILS:
        fail_state.pop(ip, None)
        set_ip_rule(ip, "deny", "auto-block: repeated failed requests", time.time() + AUTO_BLOCK_SECONDS)
        event("blocked", 403, "auto IP block")

def block(reason, code, error):
    event("blocked", code, reason)
    return jsonify(error=error), code

BROWSER_RE = re.compile(r"mozilla/|chrome/|safari/|firefox/|edg/|opera|gecko/", re.I)

def api_guard(kind):
    """Central request guard: IP rules, rate limit, kill-switches, browser detection, revoked devices."""
    ip = client_ip()
    rule = ip_rule_for(ip)
    if rule == "deny":
        return block("ip denied", 403, "forbidden")
    trusted = rule == "allow" or runtime_settings["testing_mode"]
    if not trusted and hit(rate_state, ip, 60) > MAX_REQUESTS_PER_MINUTE:
        return block("rate limited", 429, "rate_limited")
    if not runtime_settings["global_api"]:
        return jsonify(error="api_disabled"), 503
    if kind != "maintenance" and runtime_settings["maintenance"]:
        return jsonify(error="maintenance", message="Service temporarily unavailable"), 503
    if kind in ("download", "password"):
        ua = request.headers.get("User-Agent", "")
        if not trusted and runtime_settings["browser_detection"] and (not ua or BROWSER_RE.search(ua)):
            note_failure()
            return block("browser / empty user-agent", 403, "forbidden")
        dev = request.headers.get("X-Device-ID", "")[:128]
        if dev and dev in revoked_devices:
            return block("revoked device", 403, "device_revoked")
    return None

def app_auth_ok():
    supplied = request.headers.get("X-Xirus-Auth", "")
    expected = hmac.new(state["secret"].encode(), request.get_data() + request.path.encode(),
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(supplied.encode(), expected.encode())

def admin_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not session.get("admin"):
            return jsonify(error="admin_login_required"), 401
        return fn(*a, **kw)
    return wrapped

def github_repo_parts(url):
    p = urlparse(url.strip())
    if p.scheme != "https" or p.netloc.lower() not in ("github.com", "www.github.com"):
        raise ValueError("Only https://github.com/owner/repository URLs are accepted.")
    parts = [x for x in p.path.strip("/").split("/") if x]
    if len(parts) < 2 or not all(re.fullmatch(r"[A-Za-z0-9_.-]+", x) for x in parts[:2]):
        raise ValueError("Invalid GitHub repository URL.")
    return parts[0], parts[1].removesuffix(".git")

def gh_headers():
    h = {"Accept": "application/vnd.github+json", "User-Agent": "XIRUS-Secure-API"}
    if GITHUB_TOKEN:
        h["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return h

def get_source(repo_url):
    """Latest repo archive as a temp file; reused for REPO_CACHE_TTL s (one GitHub call per window)."""
    c = repo_cache.get(repo_url)
    if c and c["exp"] > time.time() and os.path.exists(c["path"]):
        return c
    with fetch_lock:
        c = repo_cache.get(repo_url)
        if c and c["exp"] > time.time() and os.path.exists(c["path"]):
            return c
        owner, repo = github_repo_parts(repo_url)
        # codeload + HEAD = default branch in a single request, and no GitHub API rate limit.
        r = requests.get(f"https://codeload.github.com/{owner}/{repo}/zip/HEAD",
                         headers=gh_headers(), stream=True, timeout=(5, 30))
        if r.status_code == 404:
            raise RuntimeError("repository not found (private repos need GITHUB_TOKEN)")
        r.raise_for_status()
        if int(r.headers.get("Content-Length") or 0) > MAX_REPO_BYTES:
            raise RuntimeError("repository archive exceeds size limit")
        fd, path = tempfile.mkstemp(prefix="xirus_src_", suffix=".zip")
        total = 0
        try:
            with os.fdopen(fd, "wb") as f:
                for chunk in r.iter_content(1 << 18):
                    total += len(chunk)
                    if total > MAX_REPO_BYTES:
                        raise RuntimeError("repository archive exceeds size limit")
                    f.write(chunk)
        except Exception:
            try: os.unlink(path)
            except OSError: pass
            raise
        finally:
            r.close()
        old = repo_cache.get(repo_url)
        entry = {"path": path, "exp": time.time() + REPO_CACHE_TTL, "name": repo}
        repo_cache[repo_url] = entry
        if old:
            _drop_file(old["path"])
        return entry

def clear_repo_cache():
    for k, c in list(repo_cache.items()):
        repo_cache.pop(k, None); _drop_file(c["path"], 30)

atexit.register(lambda: [os.path.exists(c["path"]) and os.unlink(c["path"]) for c in list(repo_cache.values())])

def encrypt_zip(src_path, inner_name):
    import pyzipper
    password = secrets.token_urlsafe(18)
    out = tempfile.TemporaryFile(prefix="xirus_out_")   # unlinked on creation, removed on close
    # STORED: the GitHub archive is already compressed, deflating it again only burns CPU.
    with pyzipper.AESZipFile(out, "w", compression=pyzipper.ZIP_STORED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(password.encode())
        zf.write(src_path, inner_name)
    out.seek(0)
    return out, password

# ------------------------------ hooks ------------------------------
@app.before_request
def ensure_boot():
    global _boot_failed_at
    if _booted or request.path in ("/", "/health"):
        return None
    if time.time() - _boot_failed_at < 5:
        return jsonify(error="database_unavailable"), 503
    try:
        bootstrap()
    except Exception:
        _boot_failed_at = time.time()
        log.exception("database bootstrap failed")
        return jsonify(error="database_unavailable"), 503
    return None

@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.path == "/":
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    elif request.path.startswith("/admin"):
        resp.headers["Cache-Control"] = "no-store"
    return resp

@app.errorhandler(Exception)
def on_error(exc):
    if isinstance(exc, HTTPException):
        return jsonify(error=(exc.name or "error").lower().replace(" ", "_")), exc.code
    if isinstance(exc, mysql.connector.Error) or "database pool busy" in str(exc):
        log.warning("database error: %s", exc)
        return jsonify(error="database_busy", message="Database is busy, retry in a few seconds"), 503, {"Retry-After": "3"}
    log.exception("unhandled error")
    return jsonify(error="server_error"), 500

# ------------------------------ public routes ------------------------------
@app.get("/")
def index():
    for p in (os.path.join(BASE_DIR, "index.html"), os.path.join(BASE_DIR, "static", "index.html")):
        if os.path.isfile(p):
            return send_file(p, mimetype="text/html", max_age=0, conditional=True)
    return jsonify(error="index_html_missing"), 404

@app.get("/health")
def health():
    return jsonify(status="online", service="XIRUS", version=APP_VERSION, database=_booted)

@app.get("/maintan")
def maintenance():
    g = api_guard("maintenance")
    if g: return g
    try: version = int(request.args.get("ver", "0"))
    except ValueError: return jsonify(error="invalid_version"), 400
    required = runtime_settings["required_version"]
    event("maintan", 200, f"ver={version}")
    if runtime_settings["maintenance"]:
        return jsonify(status="maintenance", message="Service temporarily unavailable"), 503
    if version < required:
        return jsonify(status="update_required", required_version=required, current_version=version), 426
    return jsonify(status="ok", version=required, message="App is working")

@app.get("/dow")
@app.get("/dow/stream")
def download_stream():
    g = api_guard("download")
    if g: return g
    if not runtime_settings["download_api"]:
        return jsonify(error="download_api_disabled"), 503
    if not app_auth_ok():
        event("auth_failed", 401, "download signature"); note_failure()
        return jsonify(error="unauthorized"), 401
    device = request.headers.get("X-Device-ID", "")[:128]
    if device:
        enqueue("INSERT INTO xirus_devices(device_id,request_count) VALUES(%s,1) "
                "ON DUPLICATE KEY UPDATE last_seen=CURRENT_TIMESTAMP,request_count=request_count+1", (device,))
    repo = state["repo"]
    if not repo:
        event("download_failed", 409, "repository not configured")
        return jsonify(error="repository_not_configured"), 409
    if not dl_slots.acquire(blocking=False):
        return jsonify(error="server_busy"), 503, {"Retry-After": "5"}
    try:
        src = get_source(repo)
        out, password = encrypt_zip(src["path"], f"{src['name']}-source.zip")
    except Exception as exc:
        log.exception("download failed")
        event("download_failed", 502, str(exc)[:300])
        return jsonify(error="download_failed", message="GitHub fetch or ZIP creation failed"), 502
    finally:
        dl_slots.release()
    raw = secrets.token_urlsafe(24)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    exp = time.time() + TOKEN_TTL_SECONDS
    with tok_lock:
        memory_tokens[digest] = {"password": password, "expires": exp}
    enqueue("INSERT INTO xirus_tokens(token_hash,expires_at,ip) VALUES(%s,%s,%s)", (digest, utc_dt(exp), client_ip()))
    event("download", 200, f"repo={src['name']}")
    resp = send_file(out, mimetype="application/zip", as_attachment=True, download_name=f"{src['name']}.zip",
                     max_age=0, conditional=False, etag=False)
    resp.headers["Content-Length"] = str(os.fstat(out.fileno()).st_size)   # lets the app show progress
    resp.headers["X-Xirus-Password-Token"] = raw
    resp.headers["X-Xirus-Token-TTL"] = str(TOKEN_TTL_SECONDS)
    resp.call_on_close(out.close)
    return resp

@app.post("/pass")
def get_password():
    g = api_guard("password")
    if g: return g
    if not runtime_settings["password_api"]:
        return jsonify(error="password_api_disabled"), 503
    if not app_auth_ok():
        event("auth_failed", 401, "password signature"); note_failure()
        return jsonify(error="unauthorized"), 401
    digest = hashlib.sha256(str(body().get("token", "")).encode()).hexdigest()
    with tok_lock:                                   # pop = atomic single use
        item = memory_tokens.pop(digest, None)
    if not item or item["expires"] < time.time():
        event("token_invalid", 401); note_failure()
        return jsonify(error="invalid_expired_or_used_token"), 401
    enqueue("UPDATE xirus_tokens SET used=1 WHERE token_hash=%s", (digest,))
    event("password_retrieved", 200)
    return jsonify(status="success", password=item["password"])

# ------------------------------ admin routes ------------------------------
@app.post("/admin/login")
def admin_login():
    ip = client_ip()
    if recent(login_state, ip, 600) >= 8:
        return jsonify(error="too_many_attempts"), 429
    data = request.get_json(silent=True) or request.form
    candidate = str(data.get("password", ""))
    if hmac.compare_digest(candidate.encode(), ADMIN_PASSWORD.encode()):
        login_state.pop(ip, None)
        session["admin"] = True
        session.permanent = True
        audit("admin_login", "success")
        return jsonify(status="success")
    hit(login_state, ip, 600)
    event("failed_login", 401, "invalid admin password")
    return jsonify(error="invalid_credentials"), 401

@app.post("/admin/logout")
def admin_logout():
    session.clear()
    return jsonify(status="success")

@app.get("/admin/api/dashboard")
@admin_required
def admin_dashboard():
    c, ev, tk, dv, ips = multi([(Q_COUNTS, ()), (Q_EVENTS, (150,)), (Q_TOKENS, ()), (Q_DEVICES, ()), (Q_IPS, ())])
    return jsonify(overview=rows(c)[0], repository=state["repo"], settings=runtime_settings,
                   events=rows(ev), tokens=rows(tk), devices=rows(dv), ip_rules=rows(ips))

@app.get("/admin/api/overview")
@admin_required
def admin_overview():
    return jsonify(**rows(query(Q_COUNTS, fetch=True))[0], repository=state["repo"], settings=runtime_settings)

@app.get("/admin/api/repository")
@admin_required
def repo_get():
    return jsonify(repository=state["repo"])

@app.post("/admin/api/repository")
@admin_required
def repo_replace():
    url = str(body().get("url", "")).strip()
    try:
        owner, repo = github_repo_parts(url)
        api = requests.get(f"https://api.github.com/repos/{owner}/{repo}", headers=gh_headers(), timeout=(5, 12))
    except ValueError as exc:
        return jsonify(error="validation_failed", message=str(exc)), 422
    except requests.RequestException:
        return jsonify(error="validation_failed", message="Could not reach GitHub. Try again."), 422
    if api.status_code != 200:
        msg = "GitHub rate limit reached, try later." if api.status_code in (403, 429) else \
              f"Repository not found or private (HTTP {api.status_code})."
        return jsonify(error="github_validation_failed", message=msg, http_status=api.status_code), 422
    info = api.json()
    if info.get("archived") or info.get("disabled"):
        return jsonify(error="repository_not_active", message="Repository is archived or disabled."), 422
    clean_url = f"https://github.com/{owner}/{repo}"
    set_setting("active_repository", clean_url)
    state["repo"] = clean_url
    clear_repo_cache()
    audit("repository_replaced", clean_url); event("repository_updated", 200, clean_url)
    return jsonify(status="success", repository=clean_url, default_branch=info.get("default_branch"))

@app.get("/admin/api/events")
@admin_required
def admin_events():
    limit = min(max(request.args.get("limit", 100, type=int), 1), 500)
    return jsonify(events=rows(query(Q_EVENTS, (limit,), True)))

@app.get("/admin/api/tokens")
@admin_required
def admin_tokens():
    return jsonify(tokens=rows(query(Q_TOKENS, fetch=True)))

@app.get("/admin/api/devices")
@admin_required
def admin_devices():
    return jsonify(devices=rows(query(Q_DEVICES, fetch=True)))

@app.get("/admin/api/ip-rules")
@admin_required
def admin_ip_rules():
    return jsonify(ip_rules=rows(query(Q_IPS, fetch=True)))

@app.post("/admin/api/settings")
@admin_required
def admin_settings():
    changed = {}
    for k, v in body().items():
        if k in runtime_settings:
            try: changed[k] = coerce(k, v)
            except (TypeError, ValueError): return jsonify(error="invalid_value", field=k), 400
    for k, v in changed.items():
        set_setting(k, int(v))
        runtime_settings[k] = v
    audit("settings_updated", json.dumps(changed))
    return jsonify(status="success", settings=runtime_settings)

@app.post("/admin/api/ip-rule")
@admin_required
def ip_rule():
    data = body()
    rule = str(data.get("rule", "deny"))
    try: ip = str(ipaddress.ip_address(str(data.get("ip", "")).strip()))
    except ValueError: return jsonify(error="invalid_ip", message="Enter a valid IPv4/IPv6 address."), 400
    if rule not in ("allow", "deny", "remove"):
        return jsonify(error="invalid_ip_rule"), 400
    if rule == "remove":
        ip_rules.pop(ip, None)
        query("DELETE FROM xirus_ip_rules WHERE ip=%s", (ip,))
    else:
        set_ip_rule(ip, rule, str(data.get("reason") or "admin action"), None, sync=True)
    audit("ip_rule", f"{ip}:{rule}")
    return jsonify(status="success")

@app.post("/admin/api/device")
@admin_required
def admin_device():
    data = body()
    dev = str(data.get("device_id", "")).strip()[:128]
    if not dev:
        return jsonify(error="invalid_device"), 400
    revoked = bool(data.get("revoked", True))
    query("INSERT INTO xirus_devices(device_id,revoked) VALUES(%s,%s) ON DUPLICATE KEY UPDATE revoked=VALUES(revoked)",
          (dev, int(revoked)))
    (revoked_devices.add if revoked else revoked_devices.discard)(dev)
    audit("device_revoked" if revoked else "device_restored", dev)
    return jsonify(status="success")

@app.get("/admin/api/app-secret")
@admin_required
def admin_app_secret():
    audit("secret_viewed")
    return jsonify(secret=state["secret"])

@app.post("/admin/api/reset")
@admin_required
def admin_reset():
    data = body()
    if data.get("confirm") != "DELETE":
        return jsonify(error="confirmation_required", required="DELETE"), 400
    tables = {"events": "xirus_events", "tokens": "xirus_tokens", "devices": "xirus_devices",
              "audit": "xirus_admin_audit", "ip_rules": "xirus_ip_rules"}
    scope = data.get("scope")
    if scope not in tables:
        return jsonify(error="invalid_scope"), 400
    query(f"DELETE FROM {tables[scope]}")
    if scope == "tokens":
        with tok_lock: memory_tokens.clear()
    elif scope == "ip_rules": ip_rules.clear()
    elif scope == "devices": revoked_devices.clear()
    audit("data_reset", scope)
    return jsonify(status="success", deleted=scope)

# ------------------------------ entry point ------------------------------
if __name__ == "__main__":
    if ADMIN_PASSWORD == "shashi977":
        log.warning("Using the default ADMIN_PASSWORD - set the ADMIN_PASSWORD environment variable.")
    bootstrap()
    try:
        from waitress import serve
    except ImportError:
        serve = None
    if serve:
        serve(app, host=HOST, port=PORT, threads=16, connection_limit=300, channel_timeout=120, ident="xirus")
    else:
        app.run(host=HOST, port=PORT, threaded=True, debug=False)
else:
    try: bootstrap()                  # warm start under gunicorn; retried lazily if the DB is down
    except Exception: log.exception("initial bootstrap failed (will retry on first request)")

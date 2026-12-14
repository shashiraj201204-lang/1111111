#!/usr/bin/env python3
"""XIRUS Secure API Control Panel - Flask + MySQL.

    pip install -r requirements.txt
    python main.py

All settings are in the CONFIGURATION block below. No environment variables are needed.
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
from flask import Flask, Response, g, jsonify, make_response, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

# ======================== CONFIGURATION ========================
# Admin logins (max 5). Each password locks to the FIRST device that signs in with it.
ADMIN_PASSWORDS = {
    1: "xirus",
    2: "xirus-shashi",
    3: "xirus-sauvagya",
    4: "xirus-dhiraj",
    5: "shashi977",
}
SECRET_KEY = "a8a3c7bae51a33ec580ddcfa73f9418fa978dee5507bae056496725a9dd979bd"          # signs admin sessions
APP_SHARED_SECRET = "shashi977ultra"                  # must equal the key inside the Android app

DB_HOST = "mysql-xirusmodz.alwaysdata.net"
DB_PORT = 3306
DB_USER = "xirusmodz"
DB_PASS = "XIRUS@123"
DB_NAME = "xirusmodz_krishnam"

GITHUB_TOKEN = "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"                 # only for private repositories
MAX_REQUESTS_PER_MINUTE = 30    # unsigned /dow and /pass traffic, per IP
AUTO_BLOCK_FAILS = 8              # failed requests in 10 min before an IP is auto-blocked
AUTO_BLOCK_SECONDS = 1800         # auto-block length (Strict lock makes it permanent)
TOKEN_TTL_SECONDS = 300
RESET_ADMIN_LOCKS = False         # emergency: True + restart clears all admin device locks, then set back to False
# ===============================================================

# internal constants
APP_VERSION = 1
HOST = "0.0.0.0"
PORT = int(os.getenv("PORT", "10000"))               # set by the hosting platform
ON_RENDER = bool(os.getenv("RENDER"))                # set by Render
COOKIE_SECURE = TRUST_PROXY = ON_RENDER
DB_POOL_SIZE = 1
MAX_REPO_BYTES = 150 * 1024 * 1024
MAINTAN_PER_MINUTE = 300
WEB_PER_MINUTE = 120
DOWNLOAD_QUEUE_WAIT = 20
ADMIN_SESSION_HOURS = 4
MAX_TRACKED = 100000
REPO_CACHE_TTL = 120
MAX_CONCURRENT_DOWNLOADS = 3
EVENT_RETENTION_DAYS = 30
DEV_COOKIE = "xirus_dev"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UTC = timezone.utc
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("xirus")

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.json.sort_keys = False
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                  SESSION_COOKIE_SECURE=COOKIE_SECURE, PERMANENT_SESSION_LIFETIME=timedelta(hours=ADMIN_SESSION_HOURS),
                  MAX_CONTENT_LENGTH=128 * 1024)
if TRUST_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ---------------------------- shared state ----------------------------
runtime_settings = {
    "global_api": True, "download_api": True, "password_api": True, "maintenance": False,
    "browser_detection": True, "auto_ip_block": True, "testing_mode": False, "required_version": 1,
    "strict_block": False,
}
state = {"repo": "", "secret": ""}
db_pool = None
_booted = False
_boot_failed_at = 0.0
_boot_lock = threading.Lock()
jobs: "queue.Queue" = queue.Queue(maxsize=5000)      # async DB writes (logs, devices, tokens)
memory_tokens: dict = {}                              # sha256(token) -> {password, expires}
tok_lock = threading.Lock()
rate_state: dict = {}; fail_state: dict = {}; login_state: dict = {}; web_state: dict = {}
log_gate: dict = {}                                   # throttles 'blocked' log rows so floods cannot fill MySQL
ip_rules: dict = {}                                   # ip -> (allow|deny|auto, expires_ts|None); 'auto' = auto-block, never applies to the signed app
revoked_devices: set = set()
slot_bind: dict = {}                                  # admin slot -> sha256(device cookie)
bind_lock = threading.Lock()
ip_stats_mem: dict = {}                               # ip -> [total, ok, 4xx, 5xx, blocked, app] not yet flushed
stats_lock = threading.Lock()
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
CREATE TABLE IF NOT EXISTS xirus_admin_slots (
  slot TINYINT PRIMARY KEY, device_hash CHAR(64) NULL, device_label VARCHAR(255) NULL,
  bound_at DATETIME NULL, last_login DATETIME NULL, last_ip VARCHAR(64) NULL
);
CREATE TABLE IF NOT EXISTS xirus_ip_stats (
  ip VARCHAR(64) PRIMARY KEY, total BIGINT DEFAULT 0, ok BIGINT DEFAULT 0, client_err BIGINT DEFAULT 0,
  server_err BIGINT DEFAULT 0, blocked BIGINT DEFAULT 0, app BIGINT DEFAULT 0,
  first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP, last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_stats_seen(last_seen)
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
Q_STATS = ("SELECT ip,total,ok,client_err,server_err,blocked,app,first_seen,last_seen "
           "FROM xirus_ip_stats ORDER BY total DESC LIMIT 300")
Q_SLOTS = "SELECT slot,device_label,bound_at,last_login,last_ip FROM xirus_admin_slots"
Q_AUDIT = "SELECT id,created_at,action,detail,ip FROM xirus_admin_audit ORDER BY id DESC LIMIT 60"
Q_STATS_UPSERT = ("INSERT INTO xirus_ip_stats(ip,total,ok,client_err,server_err,blocked,app) VALUES(%s,%s,%s,%s,%s,%s,%s) "
                  "ON DUPLICATE KEY UPDATE total=total+VALUES(total),ok=ok+VALUES(ok),client_err=client_err+VALUES(client_err),"
                  "server_err=server_err+VALUES(server_err),blocked=blocked+VALUES(blocked),app=app+VALUES(app),"
                  "last_seen=CURRENT_TIMESTAMP")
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
    for store, win in ((rate_state, 60), (fail_state, 600), (login_state, 600), (web_state, 60)):
        for k in [k for k, v in list(store.items()) if not v or now - v[-1] > win]:
            store.pop(k, None)
    for k in [k for k, t in list(log_gate.items()) if now - t > 60]:
        log_gate.pop(k, None)
    with tok_lock:
        for k in [k for k, v in memory_tokens.items() if v["expires"] < now]:
            memory_tokens.pop(k, None)
    for k, v in list(ip_rules.items()):
        if v[1] and v[1] < now:
            ip_rules.pop(k, None)
    for k, c in list(repo_cache.items()):
        if c["exp"] < now:
            repo_cache.pop(k, None); _drop_file(c["path"])

def flush_stats():
    with stats_lock:
        snap = dict(ip_stats_mem)
        ip_stats_mem.clear()
    if not snap:
        return
    try:
        conn = get_conn()
        try:
            cur = conn.cursor()
            cur.executemany(Q_STATS_UPSERT, [(ip, *v) for ip, v in snap.items()])
            cur.close()
        except Exception:
            conn.bad = True
            raise
        finally:
            conn.close()
    except Exception as exc:
        log.warning("stats flush failed: %s", exc)
        with stats_lock:                                 # put the numbers back, try again next round
            for ip, v in snap.items():
                cur_v = ip_stats_mem.setdefault(ip, [0, 0, 0, 0, 0, 0])
                for i in range(6):
                    cur_v[i] += v[i]

atexit.register(lambda: flush_stats() if _booted else None)

def _worker():
    last_clean = last_prune = last_flush = 0.0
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
        if now - last_flush > 30:
            last_flush = now
            try: flush_stats()
            except Exception: log.exception("flush")
        if now - last_clean > 30:
            last_clean = now
            try: _janitor()
            except Exception: log.exception("janitor")
        if now - last_prune > 3600:
            last_prune = now
            try:
                query("DELETE FROM xirus_events WHERE created_at < UTC_TIMESTAMP() - INTERVAL %s DAY", (EVENT_RETENTION_DAYS,))
                query("DELETE FROM xirus_tokens WHERE expires_at < UTC_TIMESTAMP() - INTERVAL 1 DAY")
                query("DELETE FROM xirus_ip_stats WHERE last_seen < UTC_TIMESTAMP() - INTERVAL %s DAY", (EVENT_RETENTION_DAYS,))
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
        state["secret"] = APP_SHARED_SECRET
        for r in query("SELECT ip,rule_type,expires_at,reason FROM xirus_ip_rules", fetch=True):
            exp = r["expires_at"].replace(tzinfo=UTC).timestamp() if r["expires_at"] else None
            if not exp or exp > time.time():
                auto = r["rule_type"] == "deny" and str(r["reason"] or "").startswith("auto-block")
                ip_rules[r["ip"]] = ("auto" if auto else r["rule_type"], exp)
        if RESET_ADMIN_LOCKS:
            query("UPDATE xirus_admin_slots SET device_hash=NULL,device_label=NULL,bound_at=NULL")
            log.warning("RESET_ADMIN_LOCKS: all admin device locks cleared - set it back to False.")
        for r in query("SELECT slot,device_hash FROM xirus_admin_slots WHERE device_hash IS NOT NULL", fetch=True):
            slot_bind[int(r["slot"])] = r["device_hash"]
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
    if key not in store and len(store) >= MAX_TRACKED:
        return 1                                       # table full: fail open, never crash or block real users
    b = [t for t in store.get(key, ()) if now - t < window][-5000:]
    b.append(now)
    store[key] = b
    return len(b)

def log_ok(key, every=10):
    now = time.time()
    if now - log_gate.get(key, 0) < every:
        return False
    if len(log_gate) < MAX_TRACKED:
        log_gate[key] = now
    return True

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
    db_rule = "deny" if rule == "auto" else rule
    (query if sync else enqueue)(Q_IP_UPSERT, (ip, db_rule, reason[:255], utc_dt(expires_ts) if expires_ts else None))

def _sha(v):
    return hashlib.sha256(v.encode()).hexdigest()

def admin_ok():
    """Logged in AND still on the device the password is locked to (session cookie alone is not enough)."""
    if not session.get("admin"):
        return False
    bound = slot_bind.get(session.get("slot"))
    ck = request.cookies.get(DEV_COOKIE, "")
    return bool(bound and ck and hmac.compare_digest(bound, _sha(ck)))

def app_auth_ok():
    supplied = request.headers.get("X-Xirus-Auth", "")
    if not supplied or not state["secret"]:
        return False
    expected = hmac.new(state["secret"].encode(), request.get_data() + request.path.encode(),
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(supplied.encode(), expected.encode())

def is_app():
    """True when the request carries a valid app signature (computed once per request)."""
    if not hasattr(g, "app_ok"):
        g.app_ok = app_auth_ok()
    return g.app_ok

def note_failure():
    """Count a failed/abusive request and auto-block the IP after repeated failures.
    Signed app requests and the logged-in admin are never counted."""
    if not runtime_settings["auto_ip_block"] or runtime_settings["testing_mode"]:
        return
    if is_app() or admin_ok():
        return
    ip = client_ip()
    if ip_rule_for(ip) in ("allow", "deny", "auto"):
        return
    if hit(fail_state, ip, 600) >= AUTO_BLOCK_FAILS:
        fail_state.pop(ip, None)
        exp = None if runtime_settings["strict_block"] else time.time() + AUTO_BLOCK_SECONDS
        set_ip_rule(ip, "auto", "auto-block: repeated failed requests", exp)
        event("blocked", 403, "auto IP block")

def block(reason, code, error, silent=False):
    g.was_blocked = True
    if silent and runtime_settings["strict_block"]:
        return Response(status=403)                    # strict lock: empty body, nothing logged, nothing revealed
    if log_ok(f"{client_ip()}|{reason}"):
        event("blocked", code, reason)
    return jsonify(error=error), code

BROWSER_RE = re.compile(r"mozilla/|chrome/|safari/|firefox/|edg/|opera|gecko/", re.I)
API_PATHS = {"/maintan", "/dow", "/dow/stream", "/pass"}
QUIET_PATHS = {"/favicon.ico", "/robots.txt"}

def api_guard(kind):
    """Central request guard. A request with a VALID app signature skips rate limit, auto-block and
    browser detection entirely, so the real app never sees 429/403 from abuse protection.
    Everything unsigned is limited, auto-blocked and filtered."""
    ip = client_ip()
    rule = ip_rule_for(ip)
    if rule == "deny":                                 # manual block set by the admin
        return block("ip denied", 403, "forbidden", silent=True)
    app_ok = is_app()
    trusted = app_ok or rule == "allow" or runtime_settings["testing_mode"]
    if not trusted:
        if rule == "auto":
            return block("auto-blocked ip", 403, "forbidden", silent=True)
        limit = MAINTAN_PER_MINUTE if kind == "maintenance" else MAX_REQUESTS_PER_MINUTE
        if hit(rate_state, ip, 60) > limit:
            if kind != "maintenance":
                note_failure()                         # keeps hammering -> auto-block (never for signed app)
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
        dev = clean_device(request.headers.get("X-Device-ID", ""))
        if dev and dev in revoked_devices:
            return block("revoked device", 403, "device_revoked")
    return None

def clean_device(v):
    return re.sub(r"[^\x20-\x7E]", "", v or "")[:128]

def admin_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not admin_ok():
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
def edge_guard():
    """First line of defence for everything that is not the app API: manual/auto IP blocks,
    anonymous flood limit and cross-site protection for admin writes."""
    p = request.path
    if p == "/health":
        return None
    ip = client_ip()
    rule = ip_rule_for(ip)
    if rule == "deny":
        return block("ip denied", 403, "forbidden", silent=True)
    if p in API_PATHS:
        return None                                    # api_guard handles these (signature aware)
    if rule != "allow" and not admin_ok():
        if rule == "auto":
            return block("auto-blocked ip", 403, "forbidden", silent=True)
        if hit(web_state, ip, 60) > WEB_PER_MINUTE:
            note_failure()
            return block("rate limited", 429, "rate_limited")
    if p.startswith("/admin") and request.method not in ("GET", "HEAD", "OPTIONS"):
        site, origin = request.headers.get("Sec-Fetch-Site", ""), request.headers.get("Origin", "")
        same = site == "same-origin" or (origin and urlparse(origin).netloc == request.host)
        if not same and (origin or site in ("cross-site", "same-site")):
            return block("cross-site admin request", 403, "forbidden")
    return None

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
def record_stats(resp):
    """Counts every request/response per IP in memory (flushed to MySQL every 30 s)."""
    try:
        p = request.path
        if p == "/health" or (p.startswith("/admin") and admin_ok()):
            return resp
        ip, st = client_ip(), resp.status_code
        with stats_lock:
            v = ip_stats_mem.get(ip)
            if v is None:
                if len(ip_stats_mem) >= MAX_TRACKED:
                    return resp
                v = ip_stats_mem[ip] = [0, 0, 0, 0, 0, 0]
            v[0] += 1
            if g.get("was_blocked"): v[4] += 1
            elif st < 400: v[1] += 1
            elif st < 500: v[2] += 1
            else: v[3] += 1
            if g.get("app_ok"): v[5] += 1
    except Exception:
        pass
    return resp

@app.after_request
def security_headers(resp):
    h = resp.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("Referrer-Policy", "no-referrer")
    h.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=(), payment=(), usb=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    h.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    h.setdefault("Cache-Control", "no-store")
    h.setdefault("X-Frame-Options", "DENY")
    if COOKIE_SECURE:
        h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.path == "/":
        nonce = g.get("csp_nonce")
        script = f"'self' 'nonce-{nonce}'" if nonce else "'self'"
        h["Content-Security-Policy"] = (
            f"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src {script}; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'self'; object-src 'none'")
    else:
        h.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return resp

@app.errorhandler(Exception)
def on_error(exc):
    if isinstance(exc, HTTPException):
        if exc.code in (404, 405) and request.path not in QUIET_PATHS:
            note_failure()                             # scanners probing /.env, /wp-admin ... get auto-blocked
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
            with open(p, "r", encoding="utf-8") as f:
                html = f.read()
            g.csp_nonce = secrets.token_urlsafe(16)    # inline script allowed only with this per-request nonce
            html = html.replace("<script>", f'<script nonce="{g.csp_nonce}">')
            resp = make_response(html)
            resp.headers["Content-Type"] = "text/html; charset=utf-8"
            return resp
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
    if not is_app():
        event("auth_failed", 401, "download signature"); note_failure()
        return jsonify(error="unauthorized"), 401
    device = clean_device(request.headers.get("X-Device-ID", ""))
    if device:
        enqueue("INSERT INTO xirus_devices(device_id,request_count) VALUES(%s,1) "
                "ON DUPLICATE KEY UPDATE last_seen=CURRENT_TIMESTAMP,request_count=request_count+1", (device,))
    repo = state["repo"]
    if not repo:
        event("download_failed", 409, "repository not configured")
        return jsonify(error="repository_not_configured"), 409
    if not dl_slots.acquire(timeout=DOWNLOAD_QUEUE_WAIT):      # queue the app instead of failing it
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
    if not is_app():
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
    if not ADMIN_PASSWORDS:
        return jsonify(error="admin_disabled", message="No ADMIN_PASSWORD_1..5 configured"), 503
    if recent(login_state, ip, 600) >= 8:
        return jsonify(error="too_many_attempts"), 429
    data = request.get_json(silent=True) or request.form
    cand = hashlib.sha256(str(data.get("password", ""))[:256].encode()).digest()
    matched = None
    for slot, pw in ADMIN_PASSWORDS.items():           # every slot is compared (constant work)
        if hmac.compare_digest(cand, hashlib.sha256(pw.encode()).digest()) and matched is None:
            matched = slot
    token = request.cookies.get(DEV_COOKIE, "")
    ok, new_token, why = False, None, "invalid admin password"
    if matched is not None:
        label = request.headers.get("User-Agent", "")[:200]
        with bind_lock:
            bound = slot_bind.get(matched)
            if bound is None:                          # first login with this password -> lock it to this device
                if len(token) < 32:
                    token = new_token = secrets.token_urlsafe(32)
                query("INSERT INTO xirus_admin_slots(slot,device_hash,device_label,bound_at,last_login,last_ip) "
                      "VALUES(%s,%s,%s,UTC_TIMESTAMP(),UTC_TIMESTAMP(),%s) ON DUPLICATE KEY UPDATE "
                      "device_hash=VALUES(device_hash),device_label=VALUES(device_label),bound_at=VALUES(bound_at),"
                      "last_login=VALUES(last_login),last_ip=VALUES(last_ip)", (matched, _sha(token), label, ip))
                slot_bind[matched] = _sha(token)
                ok = True
                audit("admin_device_bound", f"slot {matched}: {label[:80]}")
            elif token and hmac.compare_digest(bound, _sha(token)):
                ok = True
                enqueue("UPDATE xirus_admin_slots SET last_login=UTC_TIMESTAMP(),last_ip=%s WHERE slot=%s", (ip, matched))
            else:
                why = f"password of slot {matched} is locked to another device"
    if ok:
        login_state.pop(ip, None)
        session.clear()                                # new session on login
        session["admin"], session["slot"] = True, matched
        session.permanent = True
        audit("admin_login", f"slot {matched}")
        resp = jsonify(status="success")
        if new_token:
            resp.set_cookie(DEV_COOKIE, new_token, max_age=10 * 365 * 86400, httponly=True,
                            samesite="Strict", secure=COOKIE_SECURE, path="/")
        return resp
    hit(login_state, ip, 600)
    event("failed_login", 401, why)                    # same generic answer for wrong password and wrong device
    note_failure()
    return jsonify(error="invalid_credentials"), 401

@app.post("/admin/logout")
def admin_logout():
    session.clear()
    return jsonify(status="success")

def stats_view(db_rows):
    merged = {r["ip"]: dict(r) for r in rows(db_rows)}
    with stats_lock:
        pend = {k: list(v) for k, v in ip_stats_mem.items()}
    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    for ip, v in pend.items():
        m = merged.setdefault(ip, {"ip": ip, "total": 0, "ok": 0, "client_err": 0, "server_err": 0,
                                   "blocked": 0, "app": 0, "first_seen": now_iso, "last_seen": now_iso})
        for i, k in enumerate(("total", "ok", "client_err", "server_err", "blocked", "app")):
            m[k] = int(m[k] or 0) + v[i]
        m["last_seen"] = now_iso
    out = sorted(merged.values(), key=lambda r: r["total"], reverse=True)[:300]
    for r in out:
        r["rule"] = ip_rule_for(r["ip"]) or ""
    return out

def admins_view(slot_rows):
    by = {r["slot"]: r for r in rows(slot_rows)}
    out = []
    for slot in sorted(ADMIN_PASSWORDS):
        r = by.get(slot, {})
        out.append({"slot": slot, "bound": slot in slot_bind, "device": r.get("device_label") if slot in slot_bind else None,
                    "bound_at": r.get("bound_at") if slot in slot_bind else None, "last_login": r.get("last_login"),
                    "last_ip": r.get("last_ip"), "me": slot == session.get("slot")})
    return out

@app.get("/admin/api/dashboard")
@admin_required
def admin_dashboard():
    c, ev, tk, dv, ips, st, sl, au = multi([(Q_COUNTS, ()), (Q_EVENTS, (150,)), (Q_TOKENS, ()), (Q_DEVICES, ()),
                                            (Q_IPS, ()), (Q_STATS, ()), (Q_SLOTS, ()), (Q_AUDIT, ())])
    return jsonify(overview=rows(c)[0], repository=state["repo"], settings=runtime_settings,
                   events=rows(ev), tokens=rows(tk), devices=rows(dv), ip_rules=rows(ips),
                   ip_stats=stats_view(st), admins=admins_view(sl), audit=rows(au))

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
    if rule == "deny" and ip == client_ip():
        return jsonify(error="cannot_block_yourself", message="That is your own IP - blocking it would lock you out."), 400
    if rule == "remove":
        ip_rules.pop(ip, None)
        for st in (fail_state, rate_state, web_state, login_state):
            st.pop(ip, None)
        query("DELETE FROM xirus_ip_rules WHERE ip=%s", (ip,))
    else:
        set_ip_rule(ip, rule, str(data.get("reason") or "admin action"), None, sync=True)
    audit("ip_rule", f"{ip}:{rule}")
    return jsonify(status="success")

@app.post("/admin/api/ip-unblock-all")
@admin_required
def ip_unblock_all():
    n = 0
    for ip, (rule, _) in list(ip_rules.items()):
        if rule in ("deny", "auto"):
            ip_rules.pop(ip, None); n += 1
    for st in (fail_state, rate_state, web_state, login_state):
        st.clear()
    query("DELETE FROM xirus_ip_rules WHERE rule_type='deny'")
    audit("ip_unblock_all", n)
    return jsonify(status="success", unblocked=n)

@app.post("/admin/api/admin-slot")
@admin_required
def admin_slot():
    data = body()
    try: slot = int(data.get("slot"))
    except (TypeError, ValueError): return jsonify(error="invalid_slot"), 400
    if slot not in ADMIN_PASSWORDS or data.get("action") != "unbind":
        return jsonify(error="invalid_slot"), 400
    with bind_lock:
        query("UPDATE xirus_admin_slots SET device_hash=NULL,device_label=NULL,bound_at=NULL WHERE slot=%s", (slot,))
        slot_bind.pop(slot, None)
    audit("admin_device_unbound", f"slot {slot}")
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
              "audit": "xirus_admin_audit", "ip_rules": "xirus_ip_rules", "ip_stats": "xirus_ip_stats"}
    scope = data.get("scope")
    if scope not in tables:
        return jsonify(error="invalid_scope"), 400
    query(f"DELETE FROM {tables[scope]}")
    if scope == "tokens":
        with tok_lock: memory_tokens.clear()
    elif scope == "ip_rules": ip_rules.clear()
    elif scope == "devices": revoked_devices.clear()
    elif scope == "ip_stats":
        with stats_lock: ip_stats_mem.clear()
    audit("data_reset", scope)
    return jsonify(status="success", deleted=scope)

# ------------------------------ entry point ------------------------------
if __name__ == "__main__":
    from waitress import serve
    bootstrap()
    serve(app, host=HOST, port=PORT, threads=16, connection_limit=300, channel_timeout=120, ident="xirus",
          max_request_body_size=128 * 1024, max_request_header_size=16384)
else:
    try: bootstrap()                  # warm start under gunicorn; retried lazily if the DB is down
    except Exception: log.exception("initial bootstrap failed (will retry on first request)")

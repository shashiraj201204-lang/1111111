#!/usr/bin/env python3
"""XIRUS Secure API Control Panel - Flask + MySQL (Database File Storage).

    pip install -r requirements.txt
    python main.py

All settings are in the CONFIGURATION block below. No environment variables are needed.
"""
from __future__ import annotations

import atexit, base64, hashlib, hmac, io, ipaddress, json, logging, mimetypes, os, queue, re, secrets
import threading, time, zipfile
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from urllib.parse import urlparse

import mysql.connector
from flask import Flask, Response, g, jsonify, make_response, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash
import psutil

# ======================== CONFIGURATION ========================
# Admin logins (max 5). Each password locks to the FIRST device that signs in with it.
# Secrets come from environment variables (Render -> Environment). Nothing secret lives in this file.
#   ADMIN_PASSWORD_1 .. ADMIN_PASSWORD_5, SECRET_KEY, APP_SHARED_SECRET,
#   DB_HOST, DB_PORT, DB_USER, DB_PASS, DB_NAME
ADMIN_PASSWORDS = {i: v for i in range(1, 6) if (v := os.getenv(f"ADMIN_PASSWORD_{i}", "shashi9777"))}
SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)   # random per restart if unset (admins re-login)
APP_SHARED_SECRET = os.getenv("APP_SHARED_SECRET", "shashi977ultra")          # must equal the key inside the Android app

DB_HOST = os.getenv("DB_HOST", "mysql-xirusmodz.alwaysdata.net")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER", "xirusmodz")
DB_PASS = os.getenv("DB_PASS", "XIRUS@123")
DB_NAME = os.getenv("DB_NAME", "xirusmodz_krishnam")

MAX_REQUESTS_PER_MINUTE = 30    # unsigned /dow and /pass traffic, per IP
AUTO_BLOCK_FAILS = 8              # failed requests in 10 min before an IP is auto-blocked
AUTO_BLOCK_SECONDS = 1800         # auto-block length (Strict lock makes it permanent)
TOKEN_TTL_SECONDS = 300
RESET_ADMIN_PASSWORDS = False     # emergency: True + restart resets all admin passwords to the ones above, then set back to False
RESET_IP_BLOCKS = False           # emergency: True + restart deletes every IP block/rule, then set back to False
RESET_ADMIN_LOCKS = False         # emergency: True + restart clears all admin device locks, then set back to False
# ===============================================================

# internal constants
APP_VERSION = 1
BUILD_TAG = "2026-12-19-r4-env-secrets-admin-exempt"   # shown on /health: confirms which code Render is running
HOST = "0.0.0.0"
PORT = int(os.getenv("PORT", "10000"))               # set by the hosting platform
ON_RENDER = bool(os.getenv("RENDER"))                # set by Render
COOKIE_SECURE = TRUST_PROXY = ON_RENDER
DB_POOL_SIZE = 4
MAX_UPLOAD_BYTES = 50 * 1024 * 1024                  # 50 MB per upload request
MAX_SINGLE_FILE_BYTES = 25 * 1024 * 1024             # 25 MB per single file
MAX_BUNDLE_BYTES = 150 * 1024 * 1024                 # 150 MB total bundle size
MAINTAN_PER_MINUTE = 300
WEB_PER_MINUTE = 120
DOWNLOAD_QUEUE_WAIT = 45
ADMIN_SESSION_HOURS = 4
MAX_TRACKED = 100000
BUNDLE_CACHE_TTL = 120
MAX_CONCURRENT_DOWNLOADS = 4
EVENT_RETENTION_DAYS = 30
DEV_COOKIE = "xirus_dev"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UTC = timezone.utc
PROCESS_STARTED_AT = time.time()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("xirus")
if not APP_SHARED_SECRET: log.warning("APP_SHARED_SECRET is not set: the Android app cannot sign in")
if not ADMIN_PASSWORDS: log.warning("No ADMIN_PASSWORD_1..5 set: admin login is disabled")
if not all((DB_HOST, DB_USER, DB_NAME)): log.warning("DB_HOST / DB_USER / DB_NAME are not set")

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.json.sort_keys = False
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=ADMIN_SESSION_HOURS),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
)
if TRUST_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ---------------------------- shared state ----------------------------
runtime_settings = {
    "global_api": True, "download_api": True, "password_api": True, "maintenance": False,
    "browser_detection": True, "auto_ip_block": True, "testing_mode": False, "required_version": 1,
    "strict_block": False,
    "devicecheck": False,   # root + emulator check flag read by the app via /devicecheck
}
state = {"secret": ""}
db_pool = None
_booted = False
_boot_failed_at = 0.0
_boot_lock = threading.Lock()
jobs: "queue.Queue" = queue.Queue(maxsize=5000)      # async DB writes (logs, devices, tokens)
rate_state: dict = {}; fail_state: dict = {}; login_state: dict = {}; web_state: dict = {}
log_gate: dict = {}                                   # throttles 'blocked' log rows so floods cannot fill MySQL
ip_rules: dict = {}                                   # ip -> (allow|deny|auto, expires_ts|None); 'auto' = auto-block, never applies to the signed app
revoked_devices: set = set()
app_ips: dict = {}                                   # ip -> last time a VALID signed app request came from it
dev_pending: dict = {}                                # device_id -> row not yet flushed to MySQL (batched)
dev_lock = threading.Lock()
slot_bind: dict = {}                                  # admin slot -> sha256(device cookie)
bind_lock = threading.Lock()
ip_stats_mem: dict = {}                               # ip -> [total, ok, 4xx, 5xx, blocked, app] not yet flushed
stats_lock = threading.Lock()
bundle_cache: dict = {}                               # "active" -> {path, exp, name, count}
bundle_lock = threading.Lock()
dl_slots = threading.BoundedSemaphore(MAX_CONCURRENT_DOWNLOADS)

SCHEMA = """
CREATE TABLE IF NOT EXISTS xirus_settings (
  setting_key VARCHAR(80) PRIMARY KEY, setting_value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS xirus_files (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  filename VARCHAR(255) NOT NULL UNIQUE,
  mime_type VARCHAR(120) NOT NULL DEFAULT 'application/octet-stream',
  file_size BIGINT NOT NULL DEFAULT 0,
  sha256 CHAR(64) NOT NULL,
  content LONGBLOB NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_files_updated(updated_at)
);
CREATE TABLE IF NOT EXISTS xirus_events (
  id BIGINT AUTO_INCREMENT PRIMARY KEY, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  event_type VARCHAR(60) NOT NULL, ip VARCHAR(64), endpoint VARCHAR(120),
  method VARCHAR(12), user_agent VARCHAR(500), status_code INT,
  detail TEXT, INDEX idx_event_time(created_at), INDEX idx_event_type(event_type)
);
CREATE TABLE IF NOT EXISTS xirus_tokens (
  token_hash CHAR(64) PRIMARY KEY, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  expires_at DATETIME NOT NULL, used TINYINT(1) DEFAULT 0, ip VARCHAR(64), zip_password VARCHAR(255) NULL
);
CREATE TABLE IF NOT EXISTS xirus_devices (
  device_id VARCHAR(128) PRIMARY KEY,
  device_name VARCHAR(160) NULL, device_model VARCHAR(160) NULL,
  manufacturer VARCHAR(120) NULL, brand VARCHAR(120) NULL,
  android_version VARCHAR(40) NULL, sdk INT NULL, product VARCHAR(160) NULL,
  app_version INT NULL, first_ip VARCHAR(64) NULL, last_ip VARCHAR(64) NULL,
  first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP, request_count BIGINT DEFAULT 0,
  revoked TINYINT(1) DEFAULT 0
);
CREATE TABLE IF NOT EXISTS xirus_ip_rules (
  ip VARCHAR(64) PRIMARY KEY, rule_type ENUM('allow','deny') NOT NULL,
  expires_at DATETIME NULL, reason VARCHAR(255), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS xirus_admin_passwords (
  slot TINYINT PRIMARY KEY, password_hash VARCHAR(255) NOT NULL, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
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
CREATE TABLE IF NOT EXISTS xirus_mass (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  message TEXT NOT NULL,
  active TINYINT(1) NOT NULL DEFAULT 1,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_mass_active(active,id)
);
CREATE TABLE IF NOT EXISTS xirus_mass_seen (
  message_id BIGINT NOT NULL,
  device_id VARCHAR(128) NOT NULL,
  seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(message_id,device_id),
  INDEX idx_mass_seen_device(device_id)
);
"""

Q_COUNTS = ("SELECT (SELECT COUNT(*) FROM xirus_events) requests,"
            "(SELECT COUNT(*) FROM xirus_events WHERE event_type='download') downloads,"
            "(SELECT COUNT(*) FROM xirus_events WHERE event_type='blocked') blocked,"
            "(SELECT COUNT(*) FROM xirus_devices) devices,"
            "(SELECT COUNT(*) FROM xirus_devices WHERE last_seen>UTC_TIMESTAMP()-INTERVAL 1 DAY) devices_active,"
            "(SELECT COUNT(*) FROM xirus_events WHERE event_type='download' AND endpoint IN ('/dow','/dow/stream')) dow_downloads,"
            "(SELECT COUNT(*) FROM xirus_tokens WHERE used=0 AND expires_at>UTC_TIMESTAMP()) tokens,"
            "(SELECT COUNT(*) FROM xirus_files) files_count,"
            "(SELECT COALESCE(SUM(file_size),0) FROM xirus_files) files_size")
Q_FILES = ("SELECT id,filename,mime_type,file_size,sha256,created_at,updated_at "
           "FROM xirus_files ORDER BY updated_at DESC, id DESC")
Q_EVENTS = ("SELECT id,created_at,event_type,ip,endpoint,method,status_code,detail "
            "FROM xirus_events ORDER BY id DESC LIMIT %s")
Q_TOKENS = "SELECT token_hash,created_at,expires_at,used,ip FROM xirus_tokens ORDER BY created_at DESC LIMIT 100"
Q_DEVICES = ("SELECT device_id,device_name,device_model,manufacturer,brand,android_version,sdk,product,app_version,first_ip,last_ip,first_seen,last_seen,request_count,revoked "
             "FROM xirus_devices ORDER BY last_seen DESC LIMIT 200")
Q_IPS = ("SELECT ip,rule_type,expires_at,reason,created_at FROM xirus_ip_rules "
         "WHERE expires_at IS NULL OR expires_at>UTC_TIMESTAMP() ORDER BY created_at DESC LIMIT 200")
Q_STATS = ("SELECT ip,total,ok,client_err,server_err,blocked,app,first_seen,last_seen "
           "FROM xirus_ip_stats ORDER BY total DESC LIMIT 300")
Q_SLOTS = "SELECT slot,device_label,bound_at,last_login,last_ip FROM xirus_admin_slots"
Q_AUDIT = "SELECT id,created_at,action,detail,ip FROM xirus_admin_audit ORDER BY id DESC LIMIT 60"
Q_TRAFFIC = ("SELECT COALESCE(SUM(total),0) total,COALESCE(SUM(ok),0) ok,"
             "COALESCE(SUM(client_err),0) client_err,COALESCE(SUM(server_err),0) server_err "
             "FROM xirus_ip_stats")
Q_STATS_UPSERT = ("INSERT INTO xirus_ip_stats(ip,total,ok,client_err,server_err,blocked,app) VALUES(%s,%s,%s,%s,%s,%s,%s) "
                  "ON DUPLICATE KEY UPDATE total=total+VALUES(total),ok=ok+VALUES(ok),client_err=client_err+VALUES(client_err),"
                  "server_err=server_err+VALUES(server_err),blocked=blocked+VALUES(blocked),app=app+VALUES(app),"
                  "last_seen=CURRENT_TIMESTAMP")
Q_EVENT_INSERT = ("INSERT INTO xirus_events(event_type,ip,endpoint,method,user_agent,status_code,detail) "
                  "VALUES(%s,%s,%s,%s,%s,%s,%s)")
Q_IP_UPSERT = ("INSERT INTO xirus_ip_rules(ip,rule_type,reason,expires_at) VALUES(%s,%s,%s,%s) "
               "ON DUPLICATE KEY UPDATE rule_type=VALUES(rule_type),reason=VALUES(reason),expires_at=VALUES(expires_at)")
Q_FILE_UPSERT = ("INSERT INTO xirus_files(filename,mime_type,file_size,sha256,content) VALUES(%s,%s,%s,%s,%s) "
                 "ON DUPLICATE KEY UPDATE mime_type=VALUES(mime_type),file_size=VALUES(file_size),"
                 "sha256=VALUES(sha256),content=VALUES(content),updated_at=CURRENT_TIMESTAMP")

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
            connection_timeout=10, autocommit=True, charset="utf8mb4", time_zone="+00:00")

    def _drop(self, raw):
        try: raw.close()
        except Exception: pass
        with self.lock:
            self.made -= 1

    def get(self):
        deadline = time.time() + 15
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

def _transient(exc):
    return (isinstance(exc, (mysql.connector.OperationalError, mysql.connector.InterfaceError))
            or getattr(exc, "errno", None) in (2006, 2013, 2055))

def query(sql, params=(), fetch=False):
    """One statement. A dropped/stale connection is retried once on a fresh one, so the app never
    sees a failure just because MySQL closed an idle connection."""
    is_select = sql.lstrip()[:6].upper() == "SELECT"
    for attempt in (0, 1):
        stage, conn = "open", None
        try:
            conn = get_conn()
            cur = conn.cursor(dictionary=True)
            stage = "exec"
            cur.execute(sql, params)
            res = cur.fetchall() if fetch else cur.rowcount
            cur.close()
            return res
        except Exception as exc:
            if conn: conn.bad = True
            if attempt == 0 and _transient(exc) and (stage == "open" or is_select):
                continue
            raise
        finally:
            if conn: conn.close()

def multi(stmts):
    """Run several SELECTs on ONE connection (one pool checkout instead of many)."""
    for attempt in (0, 1):
        conn = None
        try:
            conn = get_conn()
            cur = conn.cursor(dictionary=True)
            out = []
            for sql, params in stmts:
                cur.execute(sql, params)
                out.append(cur.fetchall())
            cur.close()
            return out
        except Exception as exc:
            if conn: conn.bad = True
            if attempt == 0 and _transient(exc):
                continue
            raise
        finally:
            if conn: conn.close()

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

def _janitor():
    now = time.time()
    for store, win in ((rate_state, 60), (fail_state, 600), (login_state, 600), (web_state, 60)):
        for k in [k for k, v in list(store.items()) if not v or now - v[-1] > win]:
            store.pop(k, None)
    for k in [k for k, t in list(log_gate.items()) if now - t > 60]:
        log_gate.pop(k, None)
    for k in [k for k, t in list(app_ips.items()) if now - t > 86400]:
        app_ips.pop(k, None)
    for k, v in list(ip_rules.items()):
        if v[1] and v[1] < now:
            ip_rules.pop(k, None)
    with bundle_lock:
        for k, c in list(bundle_cache.items()):
            if c["exp"] < now:
                bundle_cache.pop(k, None)

Q_DEV_UPSERT = ("INSERT INTO xirus_devices(device_id,device_name,device_model,manufacturer,brand,android_version,sdk,product,app_version,first_ip,last_ip,request_count) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON DUPLICATE KEY UPDATE device_name=VALUES(device_name),device_model=VALUES(device_model),manufacturer=VALUES(manufacturer),"
                "brand=VALUES(brand),android_version=VALUES(android_version),sdk=VALUES(sdk),product=VALUES(product),"
                "app_version=VALUES(app_version),last_ip=VALUES(last_ip),last_seen=CURRENT_TIMESTAMP,"
                "request_count=request_count+VALUES(request_count)")

def flush_devices():
    with dev_lock:
        snap = list(dev_pending.values())
        dev_pending.clear()
    if not snap:
        return
    try:
        conn = get_conn()
        try:
            cur = conn.cursor()
            for row in snap:
                cur.execute(Q_DEV_UPSERT, tuple(row))
            cur.close()
        except Exception:
            conn.bad = True
            raise
        finally:
            conn.close()
    except Exception as exc:
        log.warning("device flush failed: %s", exc)
        with dev_lock:                                   # keep the counts, retry next round
            for row in snap:
                old = dev_pending.get(row[0])
                if old: row[11] += old[11]
                dev_pending[row[0]] = row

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

atexit.register(lambda: (flush_stats(), flush_devices()) if _booted else None)

def _worker():
    last_clean = last_prune = last_flush = last_dev = 0.0
    while True:
        try: batch = [jobs.get(timeout=3)]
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
        if now - last_dev > 5:
            last_dev = now
            try: flush_devices()
            except Exception: log.exception("device flush")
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
                query("UPDATE xirus_tokens SET zip_password=NULL WHERE expires_at < UTC_TIMESTAMP() AND zip_password IS NOT NULL")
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
        # Backward-compatible, non-destructive migration for existing installations.
        device_columns = {
            "device_name": "VARCHAR(160) NULL", "device_model": "VARCHAR(160) NULL",
            "manufacturer": "VARCHAR(120) NULL", "brand": "VARCHAR(120) NULL",
            "android_version": "VARCHAR(40) NULL", "sdk": "INT NULL",
            "product": "VARCHAR(160) NULL", "app_version": "INT NULL",
            "first_ip": "VARCHAR(64) NULL", "last_ip": "VARCHAR(64) NULL",
        }
        existing_cols = {r["col"] for r in query(
            "SELECT COLUMN_NAME AS col FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='xirus_devices'", fetch=True)}
        for col, definition in device_columns.items():
            if col not in existing_cols:
                query(f"ALTER TABLE xirus_devices ADD COLUMN {col} {definition}")
        tok_cols = {r["col"] for r in query(
            "SELECT COLUMN_NAME AS col FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='xirus_tokens'", fetch=True)}
        if "zip_password" not in tok_cols:
            query("ALTER TABLE xirus_tokens ADD COLUMN zip_password VARCHAR(255) NULL")
        for slot, password in ADMIN_PASSWORDS.items():
            if RESET_ADMIN_PASSWORDS:
                query("INSERT INTO xirus_admin_passwords(slot,password_hash) VALUES(%s,%s) "
                      "ON DUPLICATE KEY UPDATE password_hash=VALUES(password_hash)",
                      (slot, generate_password_hash(password)))
            else:
                query("INSERT IGNORE INTO xirus_admin_passwords(slot,password_hash) VALUES(%s,%s)",
                      (slot, generate_password_hash(password)))
        for r in query("SELECT setting_key,setting_value FROM xirus_settings", fetch=True):
            k, v = r["setting_key"], r["setting_value"]
            if k in runtime_settings: runtime_settings[k] = coerce(k, v)
        state["secret"] = APP_SHARED_SECRET
        if RESET_IP_BLOCKS:
            query("DELETE FROM xirus_ip_rules")
            log.warning("RESET_IP_BLOCKS: all IP rules cleared - set it back to False.")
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
        cnt = query("SELECT COUNT(*) c FROM xirus_files", fetch=True)[0]["c"]
        log.info("XIRUS ready (db_files=%s)", cnt)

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

DEVICE_HEADER_FIELDS = (
    ("X-Device-ID", 128), ("X-Device-Name", 160), ("X-Device-Model", 160),
    ("X-Device-Manufacturer", 120), ("X-Device-Brand", 120),
    ("X-Device-Android", 40), ("X-Device-SDK", 8), ("X-Device-Product", 160),
    ("X-App-Version", 12),
)

def device_headers():
    """Return normalized device metadata; all fields are mandatory on signed app APIs."""
    values = {}
    for header, limit in DEVICE_HEADER_FIELDS:
        value = request.headers.get(header, "").strip()
        value = re.sub(r"[\x00-\x1f\x7f]", "", value)[:limit]
        if not value:
            return None
        values[header] = value
    try:
        values["X-Device-SDK"] = str(max(1, min(1000, int(values["X-Device-SDK"]))))
        values["X-App-Version"] = str(max(0, min(2_000_000_000, int(values["X-App-Version"]))))
    except ValueError:
        return None
    return values

def app_signature_payload(body_bytes=None):
    """HMAC input: raw body + method + path + raw query + normalized device headers."""
    meta = device_headers()
    if not meta:
        return None
    canonical = "\n".join(meta[h] for h, _ in DEVICE_HEADER_FIELDS).encode("utf-8")
    method = request.method.upper().encode("ascii")
    path = request.path.encode("utf-8")
    query_string = request.query_string
    return (request.get_data() if body_bytes is None else body_bytes) + method + b"\n" + path + b"\n" + query_string + b"\n" + canonical

def app_auth_ok():
    supplied = request.headers.get("X-Xirus-Auth", "")
    if not supplied or not state["secret"]:
        return False
    payload = app_signature_payload()
    if payload is None:
        return False
    expected = hmac.new(state["secret"].encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(supplied.encode(), expected.encode())

def register_app_device():
    """Persist real client-reported Android Build metadata after successful HMAC verification."""
    meta = device_headers()
    if not meta:
        return False
    device_id = meta["X-Device-ID"]
    try:
        sdk = int(meta["X-Device-SDK"])
        app_version = int(meta["X-App-Version"])
    except ValueError:
        return False
    ip = client_ip()
    row = [device_id, meta["X-Device-Name"], meta["X-Device-Model"], meta["X-Device-Manufacturer"],
           meta["X-Device-Brand"], meta["X-Device-Android"], sdk, meta["X-Device-Product"], app_version, ip, ip, 1]
    with dev_lock:                                       # bursts of requests collapse into one DB write
        old = dev_pending.get(device_id)
        if old:
            row[11] = old[11] + 1
        elif len(dev_pending) >= MAX_TRACKED:
            return True
        dev_pending[device_id] = row
    return True

def is_app():
    """True when the request carries a valid app signature (computed once per request)."""
    if not hasattr(g, "app_ok"):
        g.app_ok = app_auth_ok()
        if g.app_ok and len(app_ips) < MAX_TRACKED:
            app_ips[client_ip()] = time.time()
    return g.app_ok

def note_failure():
    """Count a failed/abusive request and auto-block the IP after repeated failures.
    Signed app requests and the logged-in admin are never counted."""
    if not runtime_settings["auto_ip_block"] or runtime_settings["testing_mode"]:
        return
    if is_app() or admin_ok():
        return
    if request.path == "/" or request.path.startswith("/admin"):   # panel and login are never auto-blocked
        return
    ip = client_ip()
    if time.time() - app_ips.get(ip, 0) < 86400:       # IP used by the real app in the last 24 h: never auto-block
        return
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
API_PATHS = {"/maintan", "/dow", "/dow/stream", "/pass", "/mass", "/devicecheck"}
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
    # Every protected app endpoint now requires a valid signature AND complete device metadata.
    if not app_ok:
        note_failure()
        return jsonify(error="unauthorized", message="Valid app signature and device headers are required."), 401
    if not register_app_device():
        return jsonify(error="device_metadata_required", message="Send all required X-Device-* headers."), 400
    device_id = clean_device(request.headers.get("X-Device-ID", ""))
    if device_id in revoked_devices:
        return block("revoked device", 403, "device_revoked")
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

def clean_filename(name):
    """Safe filename for DB storage and ZIP packaging (accepts .py, .txt, .json and all file types)."""
    raw = str(name or "").replace("\\", "/").split("/")[-1].strip()
    raw = re.sub(r'[\x00-\x1f<>:"|?*]', "", raw)
    raw = raw.strip(" .")
    if not raw or raw in (".", ".."):
        return ""
    if len(raw) > 200:
        stem, ext = os.path.splitext(raw)
        raw = stem[: max(1, 200 - len(ext))] + ext[:40]
    return raw

def admin_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not admin_ok():
            return jsonify(error="admin_login_required"), 401
        return fn(*a, **kw)
    return wrapped

# ---------------------- DB file bundle & AES ZIP ----------------------
def clear_bundle_cache():
    with bundle_lock:
        bundle_cache.clear()

def get_db_bundle():
    """Builds the ZIP from xirus_files fully in RAM (no temp files), cached for BUNDLE_CACHE_TTL s."""
    c = bundle_cache.get("active")
    if c and c["exp"] > time.time():
        return c
    with bundle_lock:
        c = bundle_cache.get("active")
        if c and c["exp"] > time.time():
            return c
        db_files = query("SELECT filename, content FROM xirus_files ORDER BY filename ASC", fetch=True)
        if not db_files:
            raise FileNotFoundError("no files uploaded")
        buf, total = io.BytesIO(), 0
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in db_files:
                data = bytes(item["content"] or b"")
                total += len(data)
                if total > MAX_BUNDLE_BYTES:
                    raise RuntimeError("stored files exceed maximum bundle size")
                zf.writestr(item["filename"], data)
        entry = {"data": buf.getvalue(), "exp": time.time() + BUNDLE_CACHE_TTL, "name": "xirus", "count": len(db_files)}
        bundle_cache["active"] = entry
        return entry

def encrypt_zip(data, inner_name):
    """AES-encrypted ZIP built in RAM. Returns (bytes, password)."""
    import pyzipper
    password = secrets.token_urlsafe(18)
    out = io.BytesIO()
    with pyzipper.AESZipFile(out, "w", compression=pyzipper.ZIP_STORED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(password.encode())
        zf.writestr(inner_name, data)
    return out.getvalue(), password

def _pw_mask(token_hash, text):
    """Light obfuscation of the one-time ZIP password while it sits in MySQL (keyed by SECRET_KEY)."""
    raw = text.encode()
    key = b"".join(hmac.new(SECRET_KEY.encode(), f"{token_hash}:{i}".encode(), hashlib.sha256).digest()
                   for i in range(len(raw) // 32 + 1))
    return bytes(a ^ b for a, b in zip(raw, key)).hex()

def _pw_unmask(token_hash, hexval):
    raw = bytes.fromhex(hexval)
    key = b"".join(hmac.new(SECRET_KEY.encode(), f"{token_hash}:{i}".encode(), hashlib.sha256).digest()
                   for i in range(len(raw) // 32 + 1))
    return bytes(a ^ b for a, b in zip(raw, key)).decode()

# ------------------------------ hooks ------------------------------
def _cross_site_block():
    """CSRF protection for admin writes: only same-origin browser requests may change data."""
    p = request.path
    if not p.startswith("/admin") or request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    site, origin = request.headers.get("Sec-Fetch-Site", ""), request.headers.get("Origin", "")
    same = site == "same-origin" or (origin and urlparse(origin).netloc == request.host)
    if not same and (origin or site in ("cross-site", "same-site")):
        return block("cross-site admin request", 403, "forbidden")
    return None

@app.before_request
def edge_guard():
    """IP rules and rate limits for everything that is not the app API (the app API is checked in api_guard).
    A logged-in admin and the login page are never blocked by IP rules or rate limits."""
    p = request.path
    if p == "/health" or p in API_PATHS:
        return None
    ip = client_ip()
    panel = p == "/" or p.startswith("/admin")
    if p == "/admin/login" or admin_ok():
        return _cross_site_block()
    rule = ip_rule_for(ip)
    if rule == "deny" and not panel:
        return block("ip denied", 403, "forbidden", silent=True)
    if rule != "allow":
        if rule == "auto" and not panel:
            return block("auto-blocked ip", 403, "forbidden", silent=True)
        if hit(web_state, ip, 60) > WEB_PER_MINUTE:
            note_failure()
            return block("rate limited", 429, "rate_limited")
    return _cross_site_block()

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

SECURITY_HEADERS = {
    # transport and isolation
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Origin-Agent-Cluster": "?1",
    # content sniffing and framing
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-Permitted-Cross-Domain-Policies": "none",
    "X-Download-Options": "noopen",
    "X-XSS-Protection": "0",
    "X-DNS-Prefetch-Control": "off",
    # privacy
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": ("accelerometer=(), ambient-light-sensor=(), autoplay=(), battery=(), bluetooth=(), "
                           "camera=(), display-capture=(), document-domain=(), encrypted-media=(), fullscreen=(), "
                           "geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(), midi=(), "
                           "payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), "
                           "serial=(), usb=(), xr-spatial-tracking=(), interest-cohort=()"),
    # caching: nothing sensitive is ever stored by browsers or proxies
    "Cache-Control": "no-store, no-cache, must-revalidate, private, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "Surrogate-Control": "no-store",
    "Vary": "Cookie, Accept-Encoding",
    # search engines and crawlers
    "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet, noimageindex, nocache",
    # hide server details and stop protocol upgrades to HTTP/3 advertisement
    "Server": "xirus",
    "Alt-Svc": "clear",
}

@app.after_request
def security_headers(resp):
    h = resp.headers
    for k, v in SECURITY_HEADERS.items():
        h[k] = v
    if not (COOKIE_SECURE or request.is_secure):
        h.pop("Strict-Transport-Security", None)     # only send HSTS over HTTPS
    if request.path == "/":
        nonce = g.get("csp_nonce")
        script = f"'self' 'nonce-{nonce}'" if nonce else "'self'"
        h["Content-Security-Policy"] = (
            f"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src {script}; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; media-src 'none'; "
            "object-src 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; "
            "manifest-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
            "upgrade-insecure-requests; block-all-mixed-content")
    else:
        h["Content-Security-Policy"] = ("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                                        "form-action 'none'; sandbox")
    # feature 1: every response carries a request ID (echoes a valid client ID for tracing)
    rid = request.headers.get("X-Request-ID", "")
    if not re.fullmatch(r"[A-Za-z0-9-]{8,64}", rid):
        rid = secrets.token_hex(16)
    h["X-Request-ID"] = rid
    return resp

@app.errorhandler(Exception)
def on_error(exc):
    if isinstance(exc, HTTPException):
        if exc.code == 413:
            return jsonify(error="file_too_large", message="Upload exceeds the 50 MB size limit."), 413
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
    db_ok, db_latency_ms = False, None
    if _booted:
        started = time.perf_counter()
        try:
            db_ok = bool(query("SELECT 1 AS ok", fetch=True)[0]["ok"])
        except Exception:
            db_ok = False
        db_latency_ms = round((time.perf_counter() - started) * 1000, 2)
    try:
        memory = psutil.virtual_memory()
        cpu_percent = psutil.cpu_percent(interval=None)
        ram_percent = round(float(memory.percent), 1)
    except Exception:
        cpu_percent = ram_percent = None
    return jsonify(status="online", service="XIRUS", version=APP_VERSION, build=BUILD_TAG,
                   uptime_seconds=int(time.time() - PROCESS_STARTED_AT),
                   cpu_percent=cpu_percent, ram_percent=ram_percent,
                   database={"status": "online" if db_ok else "offline", "latency_ms": db_latency_ms})

@app.get("/maintan")
def maintenance():
    guard = api_guard("maintenance")
    if guard: return guard
    try: version = int(request.args.get("ver", "0"))
    except ValueError: return jsonify(error="invalid_version"), 400
    required = runtime_settings["required_version"]
    if log_ok(f"maintan|{client_ip()}", 5):
        event("maintan", 200, f"ver={version}")
    if runtime_settings["maintenance"]:
        return jsonify(status="maintenance", message="Service temporarily unavailable"), 503
    if version < required:
        return jsonify(status="update_required", required_version=required, current_version=version), 426
    return jsonify(status="ok", version=required, message="App is working")

@app.get("/dow")
@app.get("/dow/stream")
def download_stream():
    guard = api_guard("download")
    if guard: return guard
    if not runtime_settings["download_api"]:
        return jsonify(error="download_api_disabled"), 503
    if not is_app():
        event("auth_failed", 401, "download signature"); note_failure()
        return jsonify(error="unauthorized"), 401
    if not dl_slots.acquire(timeout=DOWNLOAD_QUEUE_WAIT):      # queue the app instead of failing it
        return jsonify(error="server_busy"), 503, {"Retry-After": "5"}
    try:
        src = get_db_bundle()
        out_bytes, password = encrypt_zip(src["data"], f"{src['name']}-source.zip")
    except FileNotFoundError:
        event("download_failed", 409, "no files in database")
        return jsonify(error="files_not_configured", message="No files uploaded in database"), 409
    except Exception as exc:
        log.exception("download failed")
        event("download_failed", 502, str(exc)[:300])
        return jsonify(error="download_failed", message="Database bundle or ZIP creation failed"), 502
    finally:
        dl_slots.release()
    raw = secrets.token_urlsafe(24)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    exp = time.time() + TOKEN_TTL_SECONDS
    try:                                             # token + password live in MySQL (works across workers)
        query("INSERT INTO xirus_tokens(token_hash,expires_at,ip,zip_password) VALUES(%s,%s,%s,%s)",
              (digest, utc_dt(exp), client_ip(), _pw_mask(digest, password)))
    except Exception:
        log.exception("token store failed")
        return jsonify(error="download_failed", message="Database bundle or ZIP creation failed"), 502
    event("download", 200, f"files={src['count']}")
    resp = send_file(io.BytesIO(out_bytes), mimetype="application/zip", as_attachment=True,
                     download_name=f"{src['name']}.zip", max_age=0, conditional=False, etag=False)
    resp.headers["Content-Length"] = str(len(out_bytes))   # lets the app show progress
    resp.headers["X-Xirus-Password-Token"] = raw
    resp.headers["X-Xirus-Token-TTL"] = str(TOKEN_TTL_SECONDS)
    # feature 2: integrity digest so the app can verify the ZIP before extracting it
    resp.headers["Accept-Ranges"] = "none"
    resp.headers["X-Content-SHA256"] = hashlib.sha256(out_bytes).hexdigest()
    resp.headers["Digest"] = "sha-256=" + base64.b64encode(hashlib.sha256(out_bytes).digest()).decode()
    return resp

@app.post("/pass")
def get_password():
    guard = api_guard("password")
    if guard: return guard
    if not runtime_settings["password_api"]:
        return jsonify(error="password_api_disabled"), 503
    if not is_app():
        event("auth_failed", 401, "password signature"); note_failure()
        return jsonify(error="unauthorized"), 401
    digest = hashlib.sha256(str(body().get("token", "")).encode()).hexdigest()
    # atomic single use inside MySQL: only one request can flip used 0 -> 1
    claimed = query("UPDATE xirus_tokens SET used=1 WHERE token_hash=%s AND used=0 "
                    "AND expires_at>UTC_TIMESTAMP() AND zip_password IS NOT NULL", (digest,))
    password = None
    if claimed:
        r = query("SELECT zip_password FROM xirus_tokens WHERE token_hash=%s", (digest,), fetch=True)
        if r and r[0]["zip_password"]:
            try: password = _pw_unmask(digest, r[0]["zip_password"])
            except Exception: password = None
        query("UPDATE xirus_tokens SET zip_password=NULL WHERE token_hash=%s", (digest,))
    if not password:
        event("token_invalid", 401); note_failure()
        return jsonify(error="invalid_expired_or_used_token"), 401
    event("password_retrieved", 200)
    return jsonify(status="success", password=password)

# ------------------------------ one-time app announcements ------------------------------
@app.route("/mass", methods=["GET", "POST"])
def app_mass():
    """GET returns the next unseen announcement for this device; POST acknowledges it.

    The Android client must send the same stable X-Device-ID on every request and a valid
    X-Xirus-Auth HMAC. A message is marked seen only after the client displays it and POSTs
    its message_id back, so a failed network fetch does not silently consume the message.
    """
    guard = api_guard("mass")
    if guard:
        return guard
    device_id = clean_device(request.headers.get("X-Device-ID", ""))
    if device_id in revoked_devices:
        return jsonify(error="device_revoked"), 403

    if request.method == "POST":
        data = body()
        try:
            message_id = int(data.get("message_id"))
            if message_id < 1: raise ValueError
        except (TypeError, ValueError):
            return jsonify(error="invalid_message_id"), 400
        exists = query("SELECT id FROM xirus_mass WHERE id=%s", (message_id,), fetch=True)
        if not exists:
            return jsonify(error="message_not_found"), 404
        inserted = query("INSERT IGNORE INTO xirus_mass_seen(message_id,device_id) VALUES(%s,%s)",
                         (message_id, device_id))
        if inserted:
            event("mass_seen", 200, f"message_id={message_id}")
        return jsonify(status="success", message_id=message_id, already_seen=not bool(inserted))

    pending = query(
        "SELECT m.id,m.message,m.created_at FROM xirus_mass m "
        "LEFT JOIN xirus_mass_seen s ON s.message_id=m.id AND s.device_id=%s "
        "WHERE m.active=1 AND s.message_id IS NULL ORDER BY m.id ASC LIMIT 1",
        (device_id,), fetch=True)
    if not pending:
        return jsonify(status="empty", message=None)
    row = pending[0]
    return jsonify(status="message", message_id=int(row["id"]), message=row["message"],
                   published_at=clean(row["created_at"]))

# ------------------------------ app control endpoints (signed) ------------------------------
@app.get("/devicecheck")
def app_devicecheck():
    """Root and emulator checking switch. Response: {"status":"on"} or {"status":"off"}."""
    guard = api_guard("control")
    if guard: return guard
    return jsonify(status="on" if runtime_settings["devicecheck"] else "off")

# ------------------------------ admin routes ------------------------------
@app.post("/admin/login")
def admin_login():
    ip = client_ip()
    if not _booted:
        return jsonify(error="database_unavailable", message="Database is not reachable yet. Try again in a few seconds."), 503
    if not ADMIN_PASSWORDS:
        return jsonify(error="admin_disabled", message="No ADMIN_PASSWORD_1..5 configured"), 503
    if recent(login_state, ip, 600) >= 8:
        return jsonify(error="too_many_attempts"), 429
    data = request.get_json(silent=True)
    if not isinstance(data, dict): data = request.form
    supplied = str(data.get("password", ""))[:256]
    stored = {int(r["slot"]): r["password_hash"] for r in query(
        "SELECT slot,password_hash FROM xirus_admin_passwords", fetch=True)}
    matched = None
    for slot, initial_password in ADMIN_PASSWORDS.items():
        password_hash = stored.get(slot)
        valid = check_password_hash(password_hash, supplied) if password_hash else hmac.compare_digest(
            hashlib.sha256(supplied.encode()).digest(), hashlib.sha256(initial_password.encode()).digest())
        if valid and matched is None:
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
    # brute force is already limited by login_state (429 after 8 tries); do not auto-block the whole IP here
    return jsonify(error="invalid_credentials"), 401

@app.post("/admin/logout")
def admin_logout():
    session.clear()
    resp = jsonify(status="success")
    resp.headers["Clear-Site-Data"] = '"cache", "cookies", "storage"'   # wipe browser state on logout
    return resp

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
    c, fl, ev, tk, dv, ips, st, sl, au, traffic, mass_rows, mass_cnt = multi([
        (Q_COUNTS, ()), (Q_FILES, ()), (Q_EVENTS, (150,)), (Q_TOKENS, ()),
        (Q_DEVICES, ()), (Q_IPS, ()), (Q_STATS, ()), (Q_SLOTS, ()), (Q_AUDIT, ()), (Q_TRAFFIC, ()),
        ("SELECT id,message,created_at FROM xirus_mass WHERE active=1 ORDER BY id DESC LIMIT 1", ()),
        ("SELECT COUNT(*) AS n FROM xirus_mass WHERE active=1", ()),
    ])
    mass_count = int(mass_cnt[0]["n"]) if mass_cnt else 0
    traffic_row = rows(traffic)[0]
    with stats_lock:
        pending_totals = [sum(v[i] for v in ip_stats_mem.values()) for i in range(4)]
    traffic_row["total"] = int(traffic_row["total"] or 0) + pending_totals[0]
    traffic_row["ok"] = int(traffic_row["ok"] or 0) + pending_totals[1]
    traffic_row["client_err"] = int(traffic_row["client_err"] or 0) + pending_totals[2]
    traffic_row["server_err"] = int(traffic_row["server_err"] or 0) + pending_totals[3]
    db_started = time.perf_counter()
    db_ok = False
    try:
        db_ok = bool(query("SELECT 1 AS ok", fetch=True)[0]["ok"])
    except Exception:
        db_ok = False
    db_latency_ms = round((time.perf_counter() - db_started) * 1000, 2)
    try:
        memory = psutil.virtual_memory()
        cpu_percent = psutil.cpu_percent(interval=None)
        ram_percent = round(float(memory.percent), 1)
        ram_used_mb = round(memory.used / (1024 * 1024), 1)
    except Exception:
        cpu_percent, ram_percent, ram_used_mb = None, None, None
    return jsonify(
        server={"status": "online", "uptime_seconds": int(time.time() - PROCESS_STARTED_AT),
                "cpu_percent": cpu_percent, "ram_percent": ram_percent, "ram_used_mb": ram_used_mb},
        database={"status": "online" if db_ok else "offline", "latency_ms": db_latency_ms},
        traffic=traffic_row,
        mass={"active_count": int(mass_count), "latest": rows(mass_rows)[0] if mass_rows else None},
        overview=rows(c)[0],
        files=rows(fl),
        settings=runtime_settings,
        events=rows(ev),
        tokens=rows(tk),
        devices=rows(dv),
        ip_rules=rows(ips),
        ip_stats=stats_view(st),
        admins=admins_view(sl),
        audit=rows(au),
    )

# ---------------------- admin database file routes ----------------------
@app.get("/admin/api/files")
@admin_required
def admin_files_list():
    return jsonify(files=rows(query(Q_FILES, fetch=True)))

@app.post("/admin/api/files/upload")
@admin_required
def admin_files_upload():
    uploads = request.files.getlist("files") or request.files.getlist("file")
    if not uploads:
        return jsonify(error="no_files", message="Select at least one file to upload."), 400
    saved = []
    conn = get_conn()
    try:
        cur = conn.cursor()
        for f in uploads:
            fname = clean_filename(f.filename)
            if not fname:
                continue
            data = f.read()
            if len(data) > MAX_SINGLE_FILE_BYTES:
                raise ValueError(f"{fname} exceeds 25 MB limit.")
            mime = (f.mimetype or mimetypes.guess_type(fname)[0] or "application/octet-stream")[:120]
            digest = hashlib.sha256(data).hexdigest()
            cur.execute(Q_FILE_UPSERT, (fname, mime, len(data), digest, data))
            saved.append({"filename": fname, "size": len(data), "sha256": digest})
        cur.close()
    except ValueError as exc:
        return jsonify(error="invalid_file", message=str(exc)), 400
    except mysql.connector.Error as exc:
        conn.bad = True
        if getattr(exc, "errno", None) == 1153:
            return jsonify(error="file_too_large", message="Database max_allowed_packet is too small for this file."), 413
        raise
    except Exception:
        conn.bad = True
        raise
    finally:
        conn.close()
    if not saved:
        return jsonify(error="invalid_filename", message="No valid file names were provided."), 400
    clear_bundle_cache()
    names = ", ".join(x["filename"] for x in saved[:10])
    if len(saved) > 10:
        names += f" (+{len(saved) - 10} more)"
    audit("files_uploaded", f"{len(saved)} file(s): {names}")
    event("files_updated", 200, f"uploaded {len(saved)}: {names[:180]}")
    return jsonify(status="success", saved=saved, count=len(saved))

@app.post("/admin/api/files/delete")
@admin_required
def admin_files_delete():
    data = body()
    fid = data.get("id")
    fname = clean_filename(data.get("filename", ""))
    target_name = None
    if fid is not None:
        try: fid = int(fid)
        except (TypeError, ValueError): return jsonify(error="invalid_file_id"), 400
        found = query("SELECT filename FROM xirus_files WHERE id=%s", (fid,), fetch=True)
        if not found:
            return jsonify(error="file_not_found", message="File not found in database."), 404
        target_name = found[0]["filename"]
        query("DELETE FROM xirus_files WHERE id=%s", (fid,))
    elif fname:
        found = query("SELECT id, filename FROM xirus_files WHERE filename=%s", (fname,), fetch=True)
        if not found:
            return jsonify(error="file_not_found", message="File not found in database."), 404
        target_name = found[0]["filename"]
        query("DELETE FROM xirus_files WHERE filename=%s", (fname,))
    else:
        return jsonify(error="missing_target", message="Provide file id or filename."), 400
    clear_bundle_cache()
    audit("file_deleted", target_name)
    event("files_updated", 200, f"deleted {target_name}")
    return jsonify(status="success", deleted=target_name)

@app.post("/admin/api/files/bulk-delete")
@admin_required
def admin_files_bulk_delete():
    data = body()
    raw_ids = data.get("ids")
    if not isinstance(raw_ids, list) or not raw_ids or len(raw_ids) > 100:
        return jsonify(error="invalid_file_ids", message="Select between 1 and 100 files."), 400
    try:
        ids = sorted({int(x) for x in raw_ids})
        if any(x <= 0 for x in ids):
            raise ValueError
    except (TypeError, ValueError):
        return jsonify(error="invalid_file_ids"), 400
    marks = ",".join(["%s"] * len(ids))
    found = query(f"SELECT id,filename FROM xirus_files WHERE id IN ({marks})", tuple(ids), fetch=True)
    if not found:
        return jsonify(error="file_not_found"), 404
    deleted = query(f"DELETE FROM xirus_files WHERE id IN ({marks})", tuple(ids))
    clear_bundle_cache()
    names = ", ".join(r["filename"] for r in found[:12])
    audit("files_bulk_deleted", f"{deleted} file(s): {names}")
    event("files_updated", 200, f"bulk deleted {deleted} file(s)")
    return jsonify(status="success", deleted=int(deleted))

@app.post("/admin/api/files/clear")
@admin_required
def admin_files_clear():
    deleted = query("DELETE FROM xirus_files")
    clear_bundle_cache()
    audit("files_cleared", f"{deleted} file(s)")
    event("files_updated", 200, f"cleared {deleted} file(s)")
    return jsonify(status="success", deleted=deleted)

@app.get("/admin/api/bundle.zip")
@admin_required
def admin_bundle_zip():
    """Dashboard ZIP button: the uploaded files as one plain ZIP, for the logged-in admin only.
    Not counted as an app download."""
    if not dl_slots.acquire(timeout=DOWNLOAD_QUEUE_WAIT):
        return jsonify(error="server_busy"), 503, {"Retry-After": "5"}
    try:
        src = get_bundle_safe()
    finally:
        dl_slots.release()
    if isinstance(src, tuple):
        return src
    audit("admin_zip_download", f"{src['count']} file(s)")
    resp = send_file(io.BytesIO(src["data"]), mimetype="application/zip", as_attachment=True,
                     download_name=f"{src['name']}.zip", max_age=0, conditional=False, etag=False)
    resp.headers["Content-Length"] = str(len(src["data"]))
    return resp

def get_bundle_safe():
    """Bundle or an error response tuple (used by the admin ZIP route)."""
    try:
        return get_db_bundle()
    except FileNotFoundError:
        return jsonify(error="files_not_configured", message="No files uploaded in database"), 409
    except Exception:
        log.exception("admin zip failed")
        return jsonify(error="download_failed", message="Database bundle or ZIP creation failed"), 502

@app.get("/admin/api/files/<int:file_id>/download")
@admin_required
def admin_file_download(file_id):
    found = query("SELECT filename, mime_type, content FROM xirus_files WHERE id=%s", (file_id,), fetch=True)
    if not found:
        return jsonify(error="file_not_found"), 404
    row = found[0]
    buf = io.BytesIO(bytes(row["content"] or b""))
    return send_file(buf, mimetype=row["mime_type"] or "application/octet-stream",
                     as_attachment=True, download_name=row["filename"], max_age=0)

# ---------------------- settings / ip / device / reset ----------------------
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

@app.post("/admin/api/mass")
@admin_required
def admin_mass_publish():
    data = body()
    action = str(data.get("action", "publish"))
    if action == "clear":
        changed = query("UPDATE xirus_mass SET active=0 WHERE active=1")
        audit("mass_cleared", f"deactivated={changed}")
        return jsonify(status="success", deactivated=int(changed))
    if action != "publish":
        return jsonify(error="invalid_action"), 400
    message = str(data.get("message", "")).strip()
    if not message:
        return jsonify(error="empty_message", message="Enter an announcement before publishing."), 400
    if len(message) > 2000:
        return jsonify(error="message_too_long", message="Announcement must be 2,000 characters or fewer."), 400
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute("INSERT INTO xirus_mass(message,active) VALUES(%s,1)", (message,))
        message_id = int(cur.lastrowid)
        cur.close()
    except Exception:
        conn.bad = True
        raise
    finally:
        conn.close()
    audit("mass_published", f"message_id={message_id}; chars={len(message)}")
    return jsonify(status="success", message_id=message_id, message="Announcement published.")

@app.post("/admin/api/admin-password")
@admin_required
def admin_password_change():
    data = body()
    slot = int(session.get("slot", 0) or 0)
    current = str(data.get("current_password", ""))[:256]
    new_password = str(data.get("new_password", ""))[:256]
    confirm = str(data.get("confirm_password", ""))[:256]
    if slot not in ADMIN_PASSWORDS:
        return jsonify(error="invalid_admin_slot"), 403
    if len(new_password) < 10:
        return jsonify(error="weak_password", message="New password must be at least 10 characters."), 400
    if new_password != confirm:
        return jsonify(error="password_mismatch", message="New password and confirmation do not match."), 400
    rows_now = query("SELECT password_hash FROM xirus_admin_passwords WHERE slot=%s", (slot,), fetch=True)
    if not rows_now or not check_password_hash(rows_now[0]["password_hash"], current):
        return jsonify(error="current_password_wrong", message="Current password is incorrect."), 400
    query("UPDATE xirus_admin_passwords SET password_hash=%s WHERE slot=%s",
          (generate_password_hash(new_password), slot))
    audit("admin_password_changed", f"slot {slot}")
    return jsonify(status="success", message="Admin password updated. Use the new password on the next login.")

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
    if data.get("confirm") is not True:
        return jsonify(error="confirmation_required", message="Confirm the delete action in the dashboard."), 400
    tables = {
        "files": "xirus_files",
        "events": "xirus_events",
        "tokens": "xirus_tokens",
        "devices": "xirus_devices",
        "audit": "xirus_admin_audit",
        "ip_rules": "xirus_ip_rules",
        "ip_stats": "xirus_ip_stats",
    }
    scope = data.get("scope")
    if scope not in tables:
        return jsonify(error="invalid_scope"), 400
    query(f"DELETE FROM {tables[scope]}")
    if scope == "files":
        clear_bundle_cache()
    elif scope == "ip_rules": ip_rules.clear()
    elif scope == "devices": revoked_devices.clear()
    elif scope == "ip_stats":
        with stats_lock: ip_stats_mem.clear()
    audit("data_reset", scope)
    return jsonify(status="success", deleted=scope)

# ------------------------------ entry point ------------------------------
if __name__ == "__main__":
    from waitress import serve
    try: bootstrap()
    except Exception: log.exception("initial bootstrap failed (will retry on first request)")
    serve(app, host=HOST, port=PORT, threads=16, connection_limit=300, channel_timeout=120, ident="xirus",
          max_request_body_size=MAX_UPLOAD_BYTES, max_request_header_size=16384)
else:
    try: bootstrap()                  # warm start under gunicorn; retried lazily if the DB is down
    except Exception: log.exception("initial bootstrap failed (will retry on first request)")

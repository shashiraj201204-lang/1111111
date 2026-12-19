# XIRUS — Secure API Control Panel

Flask + MySQL backend that stores uploaded files in the database, serves them to the signed Android app as a password-protected ZIP, and provides an admin dashboard.

**Live server:** `https://xirusdb.onrender.com`

Contents: [Setup](#setup) · [Authentication for the app](#authentication-for-the-app) · [App endpoints](#app-endpoints) · [Admin endpoints](#admin-endpoints) · [Headers](#headers) · [Errors](#errors) · [Removed endpoints](#removed-endpoints)

---

## Setup

```bash
pip install -r requirements.txt
python main.py          # local, port 10000 (or PORT env var)
```

Configuration lives in the `CONFIGURATION` block at the top of `main.py` (admin passwords, DB settings, limits, emergency reset flags). No environment variables are required.

Files are stored in MySQL as plain bytes. Each download is a ZIP that is protected by a one-time AES password (see `/dow` and `/pass`).

---

## Authentication for the app

Every protected app endpoint (`/dow`, `/pass`, `/mass`, `/devicecheck`, `/maintan`) requires:

1. **Eight device headers** describing the phone (all mandatory, all non-empty):

| Header | Example | Limit |
|---|---|---|
| `X-Device-ID` | `a1b2c3d4e5f6` | 128 chars (stable per install) |
| `X-Device-Name` | `Pixel 8` | 160 |
| `X-Device-Model` | `Pixel 8` | 160 |
| `X-Device-Manufacturer` | `Google` | 120 |
| `X-Device-Brand` | `google` | 120 |
| `X-Device-Android` | `14` | 40 |
| `X-Device-SDK` | `34` | integer 1–1000 |
| `X-Device-Product` | `husky` | 160 |
| `X-App-Version` | `3` | integer 0–2000000000 |

2. **`X-Xirus-Auth`**: HMAC-SHA256 (hex) signature of the request.

### How the signature is built

The HMAC key is the shared app secret. The signed payload is the concatenation of:

```
raw_body + METHOD + "\n" + path + "\n" + raw_query_string + "\n" + device_values_joined_by_newline
```

- `raw_body`: the exact request body bytes (empty for GET).
- `METHOD`: uppercase, e.g. `GET` or `POST`.
- `path`: e.g. `/dow` (no host).
- `raw_query_string`: e.g. `ver=3`, or empty.
- `device_values_joined_by_newline`: the 9 device header values in the table order, joined with `\n`.

### Python example

```python
import hmac, hashlib, requests

BASE = "https://xirusdb.onrender.com"
SECRET = b"YOUR_APP_SHARED_SECRET"          # same value as in the Android app

DEVICE = {
    "X-Device-ID": "a1b2c3d4e5f6",
    "X-Device-Name": "Pixel 8",
    "X-Device-Model": "Pixel 8",
    "X-Device-Manufacturer": "Google",
    "X-Device-Brand": "google",
    "X-Device-Android": "14",
    "X-Device-SDK": "34",
    "X-Device-Product": "husky",
    "X-App-Version": "3",
}
ORDER = list(DEVICE.keys())

def signed_headers(method, path, query="", body=b""):
    canonical = "\n".join(DEVICE[h] for h in ORDER).encode()
    payload = body + method.upper().encode() + b"\n" + path.encode() + b"\n" + query.encode() + b"\n" + canonical
    sig = hmac.new(SECRET, payload, hashlib.sha256).hexdigest()
    return {**DEVICE, "X-Xirus-Auth": sig}

# Check the update version
r = requests.get(f"{BASE}/maintan", params={"ver": 3},
                 headers=signed_headers("GET", "/maintan", "ver=3"))
print(r.status_code, r.json())
```

Java helper is the same algorithm (`Mac` with `HmacSHA256`, hex-encode the output). Build the payload byte-for-byte as above.

> The signature proves the request came from the app. It does not prove the phone is genuine. Device headers are self-reported.

---

## App endpoints

Base URL: `https://xirusdb.onrender.com`

### `GET /health` (public)

No auth. Used for uptime checks.

```bash
curl https://xirusdb.onrender.com/health
```

```json
{
  "status": "online",
  "service": "XIRUS",
  "version": 1,
  "uptime_seconds": 5421,
  "cpu_percent": 3.2,
  "ram_percent": 41.5,
  "database": {"status": "online", "latency_ms": 12.4}
}
```

### `GET /maintan?ver=<n>` (signed)

Maintenance and version check. Send your current app version in `ver`.

- `200` `{"status":"ok","version":1,"message":"App is working"}`
- `426` `{"status":"update_required","required_version":2,"current_version":1}`
- `503` `{"status":"maintenance","message":"Service temporarily unavailable"}`
- `400` if `ver` is not a number.

### `GET /dow` or `GET /dow/stream` (signed)

Downloads the current bundle as one AES-encrypted ZIP. Both paths do the same thing.

Response: `200 application/zip` (attachment `xirus.zip`) with these extra headers:

| Header | Meaning |
|---|---|
| `X-Xirus-Password-Token` | One-time token. Send it to `POST /pass` to get the ZIP password. |
| `X-Xirus-Token-TTL` | Token lifetime in seconds (300). |
| `Digest` | `sha-256=<base64>` of the ZIP bytes. Verify before extracting. |
| `X-Content-SHA256` | Hex SHA-256 of the ZIP bytes (same value, hex form). |

Flow:

1. `GET /dow` with signed headers. Save the ZIP and read `X-Xirus-Password-Token`.
2. Verify the ZIP against `X-Content-SHA256`.
3. `POST /pass` with that token to get the password.
4. Extract the ZIP with the password.

Errors: `409 files_not_configured` (no files uploaded), `502 download_failed`, `503 download_api_disabled` / `server_busy`.

```bash
curl -H "X-Xirus-Auth: <sig>" -H "X-Device-ID: ..." ... \
     -D headers.txt -o xirus.zip https://xirusdb.onrender.com/dow
grep -i x-xirus-password-token headers.txt
```

### `POST /pass` (signed)

Exchanges a download token for the ZIP password. **Single use**, expires after 5 minutes.

Request body:
```json
{"token": "the value of X-Xirus-Password-Token"}
```

- `200` `{"status":"success","password":"..."}`
- `401` `{"error":"invalid_expired_or_used_token"}` if the token is wrong, used, or expired.

### `GET /mass` (signed, needs `X-Device-ID`)

Returns the next announcement this device has not seen.

```json
{"status": "message", "message_id": 12, "message": "Update tonight at 10 PM", "published_at": "2026-12-19 07:00:00"}
```
or `{"status": "empty", "message": null}`.

### `POST /mass` (signed, needs `X-Device-ID`)

Acknowledge a message **after the app has displayed it**. Each device sees each message once.

```json
{"message_id": 12}
```

Response: `{"status":"success","message_id":12,"already_seen":false}`.

### `GET /devicecheck` (signed)

Root and emulator detection switch.

```json
{"status": "on"}
```
or `{"status": "off"}`.

---

## Admin endpoints

These are for the web dashboard at `https://xirusdb.onrender.com/` and need a logged-in session cookie.

Login uses one of the 5 admin passwords. Each password locks to the first device that signs in with it.

```bash
# login (saves the session cookie)
curl -c cookies.txt -H "Content-Type: application/json" \
     -d '{"password":"YOUR_ADMIN_PASSWORD"}' \
     https://xirusdb.onrender.com/admin/login

# dashboard data
curl -b cookies.txt https://xirusdb.onrender.com/admin/api/dashboard
```

| Method | Path | Body / notes |
|---|---|---|
| POST | `/admin/login` | `{"password": "..."}` (8 failed tries in 10 min → locked for 10 min) |
| POST | `/admin/logout` | Clears session and browser cache, cookies, storage |
| GET | `/admin/api/dashboard` | Stats, devices, IPs, events, settings |
| GET | `/admin/api/files` | List uploaded files |
| POST | `/admin/api/files/upload` | multipart form, field `files` (repeatable), max 25 MB each, 50 MB per request |
| POST | `/admin/api/files/delete` | `{"id": 3}` |
| POST | `/admin/api/files/bulk-delete` | `{"ids": [3, 4]}` |
| POST | `/admin/api/files/clear` | Deletes all files |
| GET | `/admin/api/bundle.zip` | Plain (unencrypted) ZIP of all files, for the admin |
| GET | `/admin/api/files/<id>/download` | One file |
| POST | `/admin/api/settings` | Toggle flags, e.g. `{"maintenance": true}` or `{"required_version": 2}` |
| POST | `/admin/api/ip-rule` | `{"ip": "1.2.3.4", "rule": "allow" \| "deny" \| "remove", "reason": "..."}` |
| POST | `/admin/api/ip-unblock-all` | Removes all denies and auto-blocks |
| POST | `/admin/api/mass` | Publish: `{"action":"publish","message":"..."}` (max 2000 chars). Clear: `{"action":"clear"}` |
| POST | `/admin/api/admin-password` | `{"current_password","new_password","confirm_password"}` (min 10 chars) |
| POST | `/admin/api/admin-slot` | `{"slot": 2, "action": "unbind"}` frees a device lock |
| POST | `/admin/api/device` | `{"device_id": "...", "revoked": true}` revokes or restores a device |
| GET | `/admin/api/app-secret` | Shows the app secret (audited) |
| POST | `/admin/api/reset` | `{"scope": "files" \| "events" \| "tokens" \| "devices" \| "audit" \| "ip_rules" \| "ip_stats", "confirm": true}` |

Settings keys you can toggle: `global_api`, `download_api`, `password_api`, `maintenance`, `browser_detection`, `auto_ip_block`, `testing_mode`, `strict_block`, `devicecheck` (booleans), and `required_version` (integer).

---

## Headers

### Request headers the server reads

| Header | Used by |
|---|---|
| `X-Device-*` and `X-App-Version` | All signed app endpoints (see table above) |
| `X-Xirus-Auth` | HMAC signature for app endpoints |
| `X-Request-ID` | Optional. Send 8–64 letters, digits or `-`. The server echoes it back. If missing or invalid, the server creates one. |
| `Sec-Fetch-Site`, `Origin` | Admin POST/PUT/DELETE requests must be same-origin (CSRF protection) |

### Response headers on every request

| Header | Value | Why |
|---|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` | Forces HTTPS (sent only over HTTPS) |
| `Content-Security-Policy` | `default-src 'self'; …; upgrade-insecure-requests; block-all-mixed-content` (dashboard), `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox` (API) | Blocks injected scripts and framing |
| `Cross-Origin-Opener-Policy` | `same-origin` | Isolates the window |
| `Cross-Origin-Embedder-Policy` | `require-corp` | Only same-origin or opted-in resources load |
| `Cross-Origin-Resource-Policy` | `same-origin` | Other sites cannot read responses |
| `Origin-Agent-Cluster` | `?1` | Separate process for each origin |
| `X-Content-Type-Options` | `nosniff` | No MIME sniffing |
| `X-Frame-Options` | `DENY` | No framing |
| `X-Permitted-Cross-Domain-Policies` | `none` | Blocks Flash/PDF cross-domain policy |
| `X-Download-Options` | `noopen` | IE won't open downloads in the browser |
| `X-XSS-Protection` | `0` | Browser XSS filter off (CSP is used instead) |
| `X-DNS-Prefetch-Control` | `off` | No DNS prefetch leaks |
| `Referrer-Policy` | `no-referrer` | No referrer sent |
| `Permissions-Policy` | Most browser features disabled (camera, mic, geolocation, USB, etc.) | Blocks device APIs |
| `Cache-Control` | `no-store, no-cache, must-revalidate, private, max-age=0` | Nothing is cached |
| `Pragma` | `no-cache` | Old-browser cache off |
| `Expires` | `0` | Already expired |
| `Surrogate-Control` | `no-store` | CDN and proxy cache off |
| `Vary` | `Cookie, Accept-Encoding` | Correct caching behavior |
| `X-Robots-Tag` | `noindex, nofollow, noarchive, nosnippet, noimageindex, nocache` | Search engines ignore the site |
| `Server` | `xirus` | Hides server software |
| `Alt-Svc` | `clear` | Stops HTTP/3 advertising |
| `X-Request-ID` | 8–64 chars | Trace a request in logs |

Count: about 25 headers on normal responses over HTTPS. `/dow` adds `Digest`, `X-Content-SHA256`, `Accept-Ranges: none`, `Content-Disposition`, `X-Xirus-Password-Token` and `X-Xirus-Token-TTL`.

Admin logout also sends `Clear-Site-Data: "cache", "cookies", "storage"`.

---

## Errors

Errors are JSON, `{"error": "<code>", "message": "<optional text>"}`.

| Status | Meaning |
|---|---|
| `400` | Bad input (`invalid_version`, `empty_message`, `invalid_ip`, ...) |
| `401` | Missing or invalid signature (`unauthorized`), or admin not logged in (`admin_login_required`) |
| `403` | Blocked IP, revoked device, or cross-site admin request |
| `404` | Not found (also used for unknown paths that scanners probe, which can auto-block the IP) |
| `409` | `files_not_configured` |
| `413` | Upload too large |
| `426` | App update required |
| `429` | Rate limited (30 unsigned requests per minute per IP) |
| `500` | `server_error` |
| `502` | `download_failed` |
| `503` | Maintenance, API disabled, database busy (retry after `Retry-After`) |

Signed app requests skip rate limits and auto-blocks.

---

## Removed endpoints

- `GET /cmd` and `POST /admin/api/cmd` (build/start commands) were removed. Calls to them now return `404`.

---

## Security notes

- The app secret, database credentials and admin passwords are currently written in `main.py`. Anyone with the source can read them. Rotate them and move them to environment variables before sharing the code.
- Admin sessions use a signed cookie (`HttpOnly`, `SameSite=Strict`, `Secure` on Render).
- Failed admin logins are limited, and repeated bad requests auto-block the IP for 30 minutes.

# XIRUS MODZ — Flask + MySQL API and Android integration

This ZIP contains the Flask backend, the animated pink/glass admin panel, the Android request-auth helper, and this API reference. Existing MySQL data is preserved. On startup, `main.py` creates missing tables and adds missing Android device metadata columns to the existing `xirus_devices` table.

## Contents

- `main.py` — Flask API, MySQL schema/bootstrap, authentication, device registry, downloads, one-time announcements, admin routes.
- `index.html` — responsive animated glass/pink admin dashboard.
- `requirements.txt` — Python dependencies.
- `android_example/XirusDeviceAuth.java` — Android Java helper to generate stable app-scoped device ID, real Android Build metadata, and HMAC headers.
- `README.md` — complete app API request/response contract.

## Setup

1. Configure the MySQL connection and secrets in the configuration section of `main.py` before deploying. Do not publish the shared HMAC secret or database password.
2. Install dependencies: `pip install -r requirements.txt`.
3. Start locally with `python main.py`, or use your hosting provider's WSGI configuration for `main:app`.
4. Keep `main.py` and `index.html` in the same directory.
5. Back up the database before production upgrades. The device-column migration is additive and does not delete existing rows.

## Protected Android request authentication

Every app endpoint below requires all of these headers:

| Header | Source in Android | Required |
|---|---|---|
| `X-Device-ID` | Random UUID generated once and persisted in app SharedPreferences | Yes |
| `X-Device-Name` | `Settings.Global` device name, fallback to `Build.MODEL` | Yes |
| `X-Device-Model` | `Build.MODEL` | Yes |
| `X-Device-Manufacturer` | `Build.MANUFACTURER` | Yes |
| `X-Device-Brand` | `Build.BRAND` | Yes |
| `X-Device-Android` | `Build.VERSION.RELEASE` | Yes |
| `X-Device-SDK` | `Build.VERSION.SDK_INT` | Yes |
| `X-Device-Product` | `Build.PRODUCT` | Yes |
| `X-App-Version` | App's integer version code | Yes |
| `X-Xirus-Auth` | HMAC-SHA256 signature described below | Yes |

### Exact HMAC input

The HMAC key is the same `APP_SHARED_SECRET` configured by the server and Android app. The HMAC-SHA256 input bytes are concatenated in this exact order:

```text
raw_request_body
HTTP_METHOD + "\\n"
URL_PATH + "\\n"
RAW_QUERY_STRING + "\\n"
X-Device-ID + "\\n"
X-Device-Name + "\\n"
X-Device-Model + "\\n"
X-Device-Manufacturer + "\\n"
X-Device-Brand + "\\n"
X-Device-Android + "\\n"
X-Device-SDK + "\\n"
X-Device-Product + "\\n"
X-App-Version
```

The line breaks above are literal LF (`0x0A`) bytes. `raw_request_body` is the exact body byte array sent over HTTP; GET requests use an empty body. `URL_PATH` excludes the query string. `RAW_QUERY_STRING` is the exact URL-encoded query without `?` (empty when absent). The HMAC output is lowercase hexadecimal. Do not reserialize JSON after signing; sign and send the same byte array.

`XirusDeviceAuth.java` implements this format. Call `headers(...)` for every request, then attach every returned header to the HTTP request. For `/maintan?ver=1`, pass method `GET`, path `/maintan`, query `ver=1`, and an empty body. For `/mass` GET, use empty query/body. For `/mass` POST, sign the exact JSON bytes.

### Device identity and authenticity limits

The UUID is an app-scoped installation identifier stored in SharedPreferences. It normally survives app restarts, but clearing app data or reinstalling may create a new ID. Device name/model/manufacturer/brand/Android release/SDK/product are read from Android framework APIs, not guessed from the User-Agent. These values are useful device inventory metadata, but they are not hardware attestation: a modified client can falsify them. HMAC proves the request was signed with the configured app secret, not that the physical phone model is genuine. Do not collect IMEI, phone number, or hardware serial for this feature.

## App endpoints

Base URL example: `https://YOUR-SERVICE.onrender.com`. All endpoints below except `/health` require the complete signed device headers above. The server records the latest reported device metadata, IP, app version, last-seen time, and request count in `xirus_devices`. Revoked device IDs are rejected.

### 1. `GET /health` — optional public server health

No authentication required. This is intended for a basic online/status indicator, not private diagnostics.

Success `200`:

```json
{
  "status": "online",
  "service": "XIRUS",
  "version": 1,
  "uptime_seconds": 1234,
  "cpu_percent": 12.5,
  "ram_percent": 42.1,
  "database": {"status": "online", "latency_ms": 4.2}
}
```

Some metrics may be `null` if unavailable. Do not use this endpoint to decide whether protected operations are authorized.

### 2. `GET /maintan?ver=1` — maintenance and version check

Headers: all protected headers. Body: empty. Sign the exact query string, e.g. `ver=1`.

Normal success `200`:

```json
{"status":"ok","version":1,"message":"App is working"}
```

Maintenance `503`:

```json
{"status":"maintenance","message":"Service temporarily unavailable"}
```

Update required `426`:

```json
{"status":"update_required","required_version":2,"current_version":1}
```

Invalid version `400`: `{"error":"invalid_version"}`. The app should stop normal API work when maintenance is returned, and prompt for an update when `426` is returned.

### 3. `GET /dow` or `GET /dow/stream` — download current ZIP bundle

Headers: all protected headers. Body: empty. Both paths return the same ZIP download. Read the response as binary bytes, not JSON.

Success `200` response headers include:

- `Content-Type: application/zip`
- `Content-Length: <byte count>` — use for progress when present.
- `X-Xirus-Password-Token: <one-time token>` — keep temporarily for `/pass`.
- `X-Xirus-Token-TTL: <seconds>` — token lifetime.

Possible JSON errors:

| HTTP | Example |
|---|---|
| `401` | `{"error":"unauthorized"}` |
| `403` | `{"error":"device_revoked"}` or forbidden IP |
| `409` | `{"error":"files_not_configured","message":"No files uploaded in database"}` |
| `503` | API disabled, maintenance, or server busy (may include `Retry-After`) |
| `502` | `{"error":"download_failed","message":"Database bundle or ZIP creation failed"}` |

The app should save the ZIP to its intended private/download location and show progress using bytes received vs `Content-Length`.

### 4. `POST /pass` — retrieve ZIP extraction password

Headers: all protected headers plus `Content-Type: application/json`. Body must be UTF-8 JSON; sign the exact bytes:

```json
{"token":"TOKEN_FROM_X-XIRUS-PASSWORD-TOKEN"}
```

Success `200`:

```json
{"status":"success","password":"one-time-zip-password"}
```

Invalid, expired, or already-used token `401`:

```json
{"error":"invalid_expired_or_used_token"}
```

The token is single-use and short-lived. Do not log the token or returned ZIP password. Use the password only to extract the downloaded archive.

### 5. `GET /mass` — fetch next unseen announcement

Headers: all protected headers. Body: empty. Each device receives active messages in publish order, one at a time.

When a message is pending `200`:

```json
{
  "status":"message",
  "message_id":12,
  "message":"Your announcement text",
  "published_at":"2026-12-15T00:00:00Z"
}
```

When there is no pending message `200`:

```json
{"status":"empty","message":null}
```

Display `message` as plain text, not HTML. Only after the message is actually shown to the user should the app send the acknowledgement below. Poll on app launch/foreground and at a modest interval while foreground (for example, every 60 seconds); avoid aggressive background polling.

### 6. `POST /mass` — acknowledge displayed announcement

Headers: all protected headers plus `Content-Type: application/json`. Body:

```json
{"message_id":12}
```

Success `200`:

```json
{"status":"success","message_id":12,"already_seen":false}
```

If already acknowledged, success remains idempotent and returns `already_seen:true`. Invalid ID returns `400`; unknown message returns `404`. Acknowledgement is per stable `X-Device-ID`. If app data is cleared/reinstalled and a new ID is generated, the server treats it as a new installation.

## Common protected API errors

- `401 unauthorized`: missing/invalid HMAC or missing device metadata. Check the shared secret, exact body bytes, HTTP method, path, raw query and canonical header order.
- `403 device_revoked`: an administrator revoked this device. The app should stop retrying and show an access-revoked notice.
- `403 forbidden`: IP policy denied the request.
- `429 rate_limited`: retry later with backoff.
- `503 api_disabled`: global API is switched off.
- `503 maintenance`: service maintenance is enabled (except the maintenance-check endpoint itself).
- `503 database_busy`: retry after the indicated delay.

## Admin panel actions

The Android app does not call `/admin/...` endpoints. Those are browser-dashboard routes protected by the admin session. The dashboard includes file upload/download/delete, bulk delete, IP rules, device revoke/restore, settings, admin password change, and one-time announcement publishing. Destructive dashboard actions use an explicit confirmation dialog/button; no `DELETE` word needs to be typed.

## Device inventory fields in dashboard

For each installation the dashboard can show device name, model, manufacturer, brand, Android release, SDK level, product, app version, first/last IP, first/last seen, request count, and revoke status. Data is based on Android framework values reported by the signed client and should be treated as client-reported metadata rather than independent hardware proof.

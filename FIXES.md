# Fixes in this version
1. Login ("Could not sign in."): /admin/api/dashboard crashed (NameError mass_rows/mass_count) -> fixed; mass queries now run inside the dashboard.
2. /health no longer runs unused xirus_mass queries (crashed before DB boot).
3. Login screen now shows the real error instead of a generic message.
4. DB pool 1 -> 3 (worker thread no longer starves requests); information_schema column lookup works on MySQL and MariaDB.
5. App no longer crashes at startup if the DB is briefly down; /admin/login returns a clear 503 until DB is up.
6. /mass is blocked during maintenance mode (as documented).
7. Upload of file larger than DB max_allowed_packet returns a clear 413 message.
8. New optional flag RESET_ADMIN_PASSWORDS (set True once + restart to reset stored admin passwords to the ones in main.py).
Endpoint request/response formats are unchanged.
9. No files on the server: the download ZIP is built in RAM (no temp files) and the one-time ZIP password/token now lives in MySQL (xirus_tokens.zip_password, auto-added on startup, cleared after use/expiry). Only index.html is read from disk to show the page.
10. New UI theme: dark "Purple Brownie" (deep chocolate-plum surfaces, purple accents, cream text). Danger/delete actions stay red, status badges keep green/amber.

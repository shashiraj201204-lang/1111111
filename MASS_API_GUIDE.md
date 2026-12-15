# XIRUS MODZ — One-time announcement API

The `/mass` GET and POST endpoints are protected by the same mandatory Android device headers and HMAC signature documented in `README.md`. GET returns the next active unseen announcement for the stable `X-Device-ID`. After the app actually displays it, POST `{"message_id": 123}` to acknowledge it. Each message is delivered once per installation ID. Admin publishing/clearing is performed in the web dashboard, not by the Android app.

See `README.md` for exact request signing, all response shapes, errors, and the Java helper.

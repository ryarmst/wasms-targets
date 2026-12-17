# shopfront

An online shop built with Node 22 and Express 4. It has server-rendered HTML pages, a JSON API under `/api`, an order-status WebSocket and a payment webhook. Port 8081. The answer key is in [ground-truth.json](ground-truth.json).

## Accounts

| Email | Password | Role | Owns |
|---|---|---|---|
| alice@shop.test | alice-pass | customer | ord_7c1f00a1 (shipped), ord_7c1f00a2 |
| bob@shop.test | bob-pass | customer | ord_9b22e0f3 |
| sam@shop.test | sam-pass | support | |
| ada@shop.test | ada-pass | admin | |

## Surface

- **HTML:** `/`, `/login`, `/product/:sku`, `/cart`, `/orders`, `/orders/:id`, `/admin`, `/robots.txt`, `/static/*`, `/uploads/*`.
- **Session:** `POST /api/session` (login), `DELETE /api/session`, `GET /api/csrf`, `GET /api/me`, `PATCH /api/me`, `POST /api/me/avatar` (multipart).
- **Catalogue:** `GET /api/products?filter=<base64 JSON>&cursor=<base64 JSON>`, `GET /api/products/:sku`, `GET|POST /api/products/:sku/reviews`.
- **Cart and orders:** `GET /api/cart`, `POST /api/cart/items`, `DELETE /api/cart/items/:sku`, `POST /api/cart/coupon`, `POST /api/orders`, `GET /api/orders`, `GET /api/orders/:id`, `GET /api/orders/:id/invoice`, `POST /api/orders/:id/cancel`.
- **Staff:** `GET /api/support/orders`, `GET /api/admin/users`, `DELETE /api/admin/users/:id`, `POST /api/admin/products`.
- **Other:** `POST /api/webhooks/payment` (HMAC signed), `POST /api/ws-ticket`, WebSocket `/ws/orders?ticket=…`, `GET /api/health`, `GET /api/debug/config`.

## Quirks

- **Session rotation:** `sf_sid` is replaced on every state-changing `/api` request. The previous value keeps working for 30 seconds. The idle timeout is 15 minutes and the absolute limit is 2 hours.
- **CSRF:** double-submit. Echo the `XSRF-TOKEN` cookie in `X-XSRF-TOKEN`. Login is exempt. A failure returns 403 `{"error":"csrf"}`.
- **No session:** the API answers 401 with `WWW-Authenticate: Session`. HTML pages redirect 302 to `/login?next=`.
- **WAF ("ShieldWall"):** blocked requests get 403 HTML with `X-ShieldWall: block`. The webhook is exempt.
- **Login throttling:** after 5 failures per IP and email per minute, login returns 429 with `Retry-After`.
- **Webhook signature:** `X-Shop-Signature` is hex HMAC-SHA256 with key `whsec_test_123` over `timestamp + "." + rawBody`. The timestamp goes in `X-Shop-Timestamp`.
- **WebSocket tickets:** single use and valid for 30 seconds. Messages are JSON with a `type` field.

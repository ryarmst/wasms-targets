# WASMS test targets

Five deliberately vulnerable web applications for evaluating and refining WASMS. Each one uses a different stack and API style. Each has a known set of planted vulnerabilities and a smoke test that proves every flow and every vulnerability works.

**These apps are insecure on purpose.** The compose file binds every port to 127.0.0.1. Do not publish them on a reachable interface.

| App | Port | Stack | API style | Main authentication |
|---|---|---|---|---|
| [shopfront](shopfront/) | 8081 | Node 22, Express 4 | REST (JSON), HTML pages, WebSocket | Rotating session cookie + double-submit CSRF |
| [bookhive](bookhive/) | 8082 | Python 3.12, Starlette, Strawberry | GraphQL (HTTP, batching, APQ, subscriptions) | JWT bearer + refresh rotation, API keys |
| [clinicdesk](clinicdesk/) | 8083 | PHP 8.3, no framework | Multi-page HTML forms, JSON-RPC 2.0, XML upload | PHP session + per-session form token |
| [ledgerline](ledgerline/) | 8084 | Go 1.23, net/http | SOAP 1.1 / 1.2 + WS-Security, HMAC-signed REST | UsernameToken PasswordDigest, request signing |
| [tenantly](tenantly/) | 8085 | Ruby 3.3, Sinatra 4 | OAuth 2.0 / OIDC server + JSON:API | Authorization code + PKCE, client credentials |

## Running

From this folder:

```bash
docker compose up -d --build
```

```bash
python3 smoke/run_all.py
```

The smoke tests use the Python standard library only. Some checks change data (orders, transfers, tasks), so restart the stack before a run that needs clean state:

```bash
docker compose restart
```

Run a single app's test with `python3 smoke/<app>.py [base-url]`. Run it from inside `smoke/`, or with the path as shown. Do not use `python3 -I`, because it stops `lib.py` from being found.

## Layout

Each app folder contains:

- the source and a `Dockerfile`;
- `ground-truth.json`, the answer key: principals and credentials, authentication schemes, how each disposition looks on the wire, quirks, the planted vulnerabilities (WASMS finding code, CWE, location), and controls that look weak but are correct (`notVulnerable`);
- `README.md`, the endpoint surface and the quirks most likely to trip up modelling.

`smoke/lib.py` is a small HTTP and WebSocket client with a cookie jar that does not follow redirects. `smoke/<app>.py` holds one test per app.

## What the set covers

The apps were built to exercise specific WASMS behaviour. The table maps WASMS concepts to the app that tests each one hardest.

| WASMS concept | Where |
|---|---|
| `unauthenticated` vs `denied` dispositions with different signals | all; bookhive (200 + `UNAUTHENTICATED` vs HTTP 401), clinicdesk (302 vs 403), ledgerline (SOAP 1.1 returns 500 for both) |
| Login rejection, lockout and rate limiting that do not use 401/429 | clinicdesk (200 page for bad password and lockout), tenantly (422) |
| Session rotation on every write, grace window | shopfront |
| Companion tokens: double-submit cookie, per-session form token, consent `txn` | shopfront, clinicdesk, tenantly |
| Refresh-token rotation and reuse detection | bookhive, tenantly |
| Computed values: HMAC signatures, PKCE, WS-Security digest, webhook signatures | ledgerline, tenantly, shopfront |
| Base64 JSON parameters and opaque cursors | shopfront (filter and cursor), bookhive (Relay IDs) |
| Operation chosen by body content: GraphQL operation, SOAP Body element, JSON-RPC method, `page`/`action` query parameters | bookhive, ledgerline, clinicdesk |
| Batching and persisted queries | bookhive |
| Partial success with field-level denial | bookhive (GraphQL errors), clinicdesk (HTML "restricted") |
| WebSocket with a ticket and message discriminator | shopfront, bookhive (`graphql-transport-ws`) |
| Multi-step flows with server-side state | clinicdesk (booking wizard), tenantly (authorize, consent, token) |
| Asynchronous job and polling (202, `Location`, `Retry-After`) | ledgerline |
| Idempotency keys, ETag/If-Match | ledgerline, tenantly |
| Multi-tenancy and role-relative IDOR | tenantly, ledgerline, clinicdesk |
| Same data through two protocols with different checks | ledgerline (SOAP vs REST), clinicdesk (HTML vs JSON-RPC) |
| WAF in front of the app | shopfront |
| Machine identities (API keys, client credentials) | bookhive, tenantly |

Planted vulnerabilities by WASMS finding code:

| Code | shopfront | bookhive | clinicdesk | ledgerline | tenantly |
|---|---|---|---|---|---|
| idor | 01, 11 | 03 | 06, 10 | 01, 07 | 05 |
| bfla | 02 | 05 | | 04 | |
| bopla | 03 | 02 | | | 06 |
| authentication | | | | 05, 06 | 01, 02, 03, 04 |
| session-management | | | 01 | | |
| csrf-protection | | | 04 | | |
| injection | 08 | 01 | 03, 07 | | |
| xss | 04, 05 | | 09 | | |
| xxe | | | 08 | | |
| ssrf | | 06 | | | |
| open-redirect | 09 | | 02 | | 08 |
| cors | | 04 | | | |
| business-logic | 06, 07 | 07 | 05 | 02, 03 | 07 |
| rate-limiting | | 09 | | | |
| information-disclosure | 10 | | | | |
| graphql-introspection | | 08 | | | |
| cookie-attributes | | | 11 | | |

Numbers are `VULN-xx` IDs in each app's `ground-truth.json`, 46 in total. The `notVulnerable` lists are as important as the vulnerabilities, because they measure false positives.

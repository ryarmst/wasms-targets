# tenantly

A multi-tenant project tracker in Ruby 3.3 and Sinatra 4. It is its own OAuth 2.0 / OpenID Connect provider and serves a JSON:API resource server. Port 8085. The answer key is in [ground-truth.json](ground-truth.json).

## Accounts

| Email | Password | Tenants |
|---|---|---|
| olivia@acme.test | olivia-pass | acme: owner |
| marco@acme.test | marco-pass | acme: member |
| sam@both.test | sam-pass | acme: admin, globex: member |
| greta@globex.test | greta-pass | globex: owner |

| Client | Type | Secret | Redirect URI |
|---|---|---|---|
| tenantly-web | public, first party, PKCE | | http://127.0.0.1:8085/app/callback |
| reportly | confidential, third party (consent) | reportly-secret-9d2 | https://reportly.example |
| ci-bot | client_credentials (acme only) | cibot-secret-41f | |

Tenant `acme` is on the pro plan. Tenant `globex` is on the beta plan, which enables automations.

## Surface

**Authorization server:**

- `GET /.well-known/openid-configuration`
- `GET /oauth/jwks.json`
- `GET|POST /login`
- `GET /logout`
- `GET /oauth/authorize`, then `POST /oauth/authorize/consent`
- `POST /oauth/token` (grant types `authorization_code`, `refresh_token`, `client_credentials`)
- `POST /oauth/revoke`
- `GET /oauth/userinfo`

**Resource server:** paths start with `/api/t/{tenant}` and need a bearer token:

| Path | Methods | Scope |
|---|---|---|
| `` (the tenant itself) | GET | `projects:read` |
| `/projects`, `/projects/{id}` | GET | `projects:read` |
| `/projects` | POST | `projects:write` |
| `/projects/{id}/tasks` | GET | `tasks:read` |
| `/tasks`, `/tasks/{id}` | GET | `tasks:read` |
| `/tasks` | POST | `tasks:write` |
| `/tasks/{id}` | PATCH, DELETE | `tasks:write` |
| `/members` | GET | `members:admin` |
| `/members/{id}` | PATCH | `members:admin` |
| `/automations` | GET | `projects:read` |
| `/automations` | POST | `projects:write` |

**Browser:** `/app` is a small single-page app that runs the PKCE flow in the browser.

## Quirks

- **Redirect status:** form POSTs redirect with 303 and GETs with 302. `Location` is always absolute.
- **Signing key:** generated at boot. A restart invalidates every token.
- **JSON:API:** requests need `Content-Type: application/vnd.api+json`. Supported parameters are `fields[projects]`, `fields[tasks]`, `include=tasks`, `filter[status]`, `sort`, `page[number]` and `page[size]`.
- **Task updates:** `PATCH` on a task needs `If-Match` with the current `ETag` (428 without it, 412 if stale).
- **Denials:** errors are told apart by `errors[0].code`: `insufficient_scope`, `not_a_member`, `forbidden` or `feature_not_enabled`.
- **Token endpoint:** accepts form-encoded bodies only. It allows 30 requests per minute per IP and client and reports this in `RateLimit-*` headers.

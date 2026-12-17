# bookhive

A library lending service with a GraphQL API, built on Python 3.12, Starlette and Strawberry. Port 8082. The answer key is in [ground-truth.json](ground-truth.json).

## Accounts

| Credential | Secret | Role |
|---|---|---|
| mira@bookhive.test | mira-pass | member (owns Loan:101) |
| leo@bookhive.test | leo-pass | member (owns Loan:102, Loan:103) |
| lena@bookhive.test | lena-pass | librarian |
| API key `bh_svc_catalog_7f3a` | | service, `catalog:write` |
| API key `bh_svc_readonly_1c9e` | | service, no scopes |

Get a token with `mutation { login(email:, password:) { accessToken refreshToken } }` and send it as `Authorization: Bearer …`. API keys go in `X-Api-Key`.

## Surface

Everything runs through `/graphql`:

- **HTTP POST:** a single JSON operation, or an array of up to 25.
- **HTTP GET:** queries only.
- **WebSocket:** `graphql-transport-ws`. Put credentials in the `connection_init` payload.

The schema has these operations:

- **Query:** `me`, `book(id)`, `books(first, after, filter)`, `search(term)` (a union of Book and Author), `user(id)`, `loans(userId)`, `loan(id)`.
- **Mutation:** `login`, `refresh`, `borrowBook`, `returnBook`, `addBook(input)`, `updateProfile(input)`, `importCatalog(url)`.
- **Subscription:** `loanEvents`.

Other routes: `/` (an HTML page), `/healthz`, and `/internal/metrics` (answers 127.0.0.1 only).

## Quirks

- **Missing credentials:** 200 with a per-field `UNAUTHENTICATED` error. A bad or expired token gets HTTP 401 with `WWW-Authenticate: Bearer error="invalid_token"`.
- **Partial results:** `User.email` and `Book.librarianNotes` can return null with a `FORBIDDEN` error while sibling fields resolve.
- **Automatic persisted queries:** use `extensions.persistedQuery.sha256Hash`. `CatalogSearch` is pre-registered.
- **IDs and cursors:** Relay global IDs are base64 of `Kind:n`.
- **Introspection** is disabled unless `X-Debug: 1` is sent. Query depth is limited to 6.
- **Refresh tokens** are single use.

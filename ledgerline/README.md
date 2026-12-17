# ledgerline

A banking integration backend in Go, using only the standard library. The same accounts are reachable through SOAP 1.1, SOAP 1.2 and an HMAC-signed REST API. Port 8084. The answer key is in [ground-truth.json](ground-truth.json).

## Accounts

| SOAP user | SOAP password | REST key id | REST secret | Role | Accounts |
|---|---|---|---|---|---|
| carla | carla-soap-pw | AKLL-CARLA-01 | s3cr3t-carla | customer | ACC-1001, ACC-1002 |
| dev | dev-soap-pw | AKLL-DEV-02 | s3cr3t-dev | customer | ACC-2001 |
| tom | tom-soap-pw | AKLL-TOM-03 | s3cr3t-tom | teller | reads all |

## Surface

- **SOAP 1.1:** `POST /soap/AccountService` with `text/xml`. The WSDL is at `GET /soap/AccountService?wsdl`.
- **SOAP 1.2:** `POST /soap12/AccountService` with `application/soap+xml`.
- **SOAP operations:** `GetBalance`, `ListTransactions`, `Transfer`, `AdminAdjustBalance`, in namespace `urn:ledgerline:accounts:v1`.
- **REST, all signed:**
  - `GET /api/v2/me`
  - `GET /api/v2/accounts`, `/accounts/{id}`, `/accounts/{id}/transactions?limit=&before=`
  - `POST /api/v2/transfers` (requires `Idempotency-Key`), `GET /api/v2/transfers/{id}`
  - `POST /api/v2/statements/exports`, then poll `GET /api/v2/jobs/{id}` and fetch `GET /api/v2/jobs/{id}/download`
- **Unsigned:** `GET /api/v2/health`.

## Signing

**WS-Security PasswordDigest** is `Base64(SHA1(nonceBytes + Created + password))`. Send the nonce Base64-encoded in `wsse:Nonce`, and `Created` in `wsu:Created` (RFC 3339, within 5 minutes). Each nonce works once.

**REST** requests need `X-LL-Key`, `X-LL-Timestamp` (Unix seconds) and `X-LL-Signature`:

```
hex(HMAC-SHA256(secret, METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + hex(SHA256(body))))
```

`PATH` excludes the query string. That is VULN-06.

## Quirks

- **SOAP 1.1 faults** are all HTTP 500, including authentication failures (`wsse:FailedAuthentication`) and authorization failures (`<ll:AccessDenied/>` in the detail).
- **SOAP 1.2 faults:** client faults are 400 with `soap:Sender`, and `wsse:*` appears as the subcode.
- **Operation selection:** the first Body child picks the operation. `SOAPAction` is ignored.
- **Content type:** a mismatch with the envelope version returns 415.
- **Rate limit:** 120 REST requests per key per minute, reported in `X-RateLimit-*` headers. A replayed idempotent request returns the stored response with `Idempotent-Replayed: true`.
- **Reset:** state lives in memory. Restart the container to reset it.

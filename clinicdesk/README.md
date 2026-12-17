# clinicdesk

A clinic patient portal built as a classic PHP 8.3 multi-page app, with no framework. Pages are rendered on the server and change state through form posts. It also has a legacy JSON-RPC endpoint and an XML export. Port 8083. The answer key is in [ground-truth.json](ground-truth.json).

## Accounts

| Email | Password | Role | Scope |
|---|---|---|---|
| pat.ng@clinic.test | pat-pass | patient | patient 1, appointment 1 |
| ravi@clinic.test | ravi-pass | patient | patient 2, appointment 2 |
| rita@clinic.test | rita-pass | receptionist | everyone, no clinical fields |
| dr.okafor@clinic.test | okafor-pass | doctor | patients 1 and 3 |
| dr.lind@clinic.test | lind-pass | doctor | patient 2 |
| admin@clinic.test | admin-pass | admin | everything |

To sign in, take `_token` from `GET /login.php`, then `POST /login.php` with `_token`, `email`, `password` and an optional `next`.

## Surface

- **Front controller:** `/index.php?page=…&action=…` with these pages:
  - `dashboard`
  - `appointments`: `list`, `view&id=`, `cancel`
  - `book&step=1..3`: the booking wizard
  - `records&patient=`, and `action=print`
  - `search&q=&sort=`
  - `messages`
  - `profile`
  - `admin&action=users|unlock`
- **Downloads:** `/download.php?file=lab-results/…`.
- **XML export:** `POST /export.php` with an XML body (doctor or admin). It returns CSV.
- **JSON-RPC 2.0:** `POST /api.php`, authenticated with `X-Clinic-Token` (shown on the profile page). Methods: `profile.get`, `appointments.list`, `appointments.get`, `slots.available`.
- **Sign out:** `/logout.php`.

## Quirks

- **Bad login and lockout:** both return 200 pages. Only a successful login redirects. The account locks for 10 minutes after 5 failures. An admin can unlock it.
- **Wrong form token:** 403 "Form expired".
- **Session:** `PHPSESSID` has a 20-minute idle timeout.
- **Reset:** the database is created in the container's `/tmp` on first request. Recreate the container to reset it (`docker compose up -d --force-recreate clinicdesk`).

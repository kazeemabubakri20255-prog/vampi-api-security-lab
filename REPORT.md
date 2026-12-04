# VAmPI API Security Assessment

**Target:** VAmPI (Vulnerable API) — [`erev0s/vampi`](https://github.com/erev0s/VAmPI), run locally via Docker
**Environment:** `http://localhost:5000`, container started with `-e tokentimetolive=3600`
**Date:** December 2026
**Tester:** Kazeem Abubakri

> **Authorization.** VAmPI is a deliberately vulnerable API published for security training. All testing was
> done against my own local Docker container. No external or third-party systems were touched.

---

## Contents

1. [Scope and method](#1-scope-and-method)
2. [Findings summary](#2-findings-summary)
3. [Finding 1 — Account takeover via unauthorized password change](#3-finding-1--account-takeover-via-unauthorized-password-change)
4. [Finding 2 — Mass assignment: self-granted admin at registration](#4-finding-2--mass-assignment-self-granted-admin-at-registration)
5. [Finding 3 — BOLA: reading another user's object](#5-finding-3--bola-reading-another-users-object)
6. [Finding 4 — Excessive data exposure via the debug endpoint](#6-finding-4--excessive-data-exposure-via-the-debug-endpoint)
7. [Finding 5 — Username enumeration](#7-finding-5--username-enumeration)
8. [Automating the BOLA check with bola-probe](#8-automating-the-bola-check-with-bola-probe)
9. [Remediation summary](#9-remediation-summary)

---

## 1. Scope and method

The goal was to assess VAmPI's REST API for authorization and data-handling flaws, mapped to the
[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).

```bash
docker run -d -p 5000:5000 -e tokentimetolive=3600 erev0s/vampi:latest
curl http://localhost:5000/createdb      # loads the seeded users and books
```

The seeded accounts (`name1:pass1`, `name2:pass2`, `admin:pass1`) and their books were taken from the
application's own `/createdb` data. All testing was manual, with `curl`, comparing responses across
identities. Findings were confirmed against the vulnerable build only; VAmPI's secure mode
(`-e vulnerable=0`) was not tested.

## 2. Findings summary

| # | Finding | OWASP API Top 10 (2023) | Severity |
|---|---------|-------------------------|----------|
| 1 | Account takeover via unauthorized password change | API1 / API5 — Broken Object & Function Level Authorization | Critical |
| 2 | Mass assignment: self-granted admin at registration | API3 — Broken Object Property Level Authorization | Critical |
| 3 | BOLA: reading another user's private object | API1 — Broken Object Level Authorization | High |
| 4 | Excessive data exposure via `/_debug` | API3 — Broken Object Property Level Authorization | High |
| 5 | Username enumeration via distinct login errors | API2 — Broken Authentication | Low |

A supporting issue runs through several of these: **passwords are stored and returned in plaintext**, which
turns every read-access flaw into an immediate credential compromise.

---

## 3. Finding 1 — Account takeover via unauthorized password change

**Severity:** Critical · **OWASP:** API1:2023 (BOLA) / API5:2023 (Broken Function Level Authorization)

**Endpoint:** `PUT /users/v1/{username}/password`

### Description
Any authenticated user can change *any other user's* password. The endpoint takes the target username from
the URL but never checks that it matches the identity in the token. Changing a victim's password is a
complete account takeover, and it does not even require reading the old one.

### Proof of concept
Logged in as the ordinary user `name1`, I set `name2`'s password, then logged in as `name2` with it:

```bash
# name1's token is in $T1
curl -X PUT http://localhost:5000/users/v1/name2/password \
  -H "Authorization: Bearer $T1" \
  -H "Content-Type: application/json" \
  -d '{"password":"hacked"}'

curl -X POST http://localhost:5000/users/v1/login \
  -H "Content-Type: application/json" \
  -d '{"username":"name2","password":"hacked"}'
```

Response to the login:

```json
{"auth_token": "eyJhbGciOiJIUzI1NiIs...", "message": "Successfully logged in.", "status": "success"}
```

`name1` now holds a valid session for `name2`.

![name1 reads name2's book secret, registers an admin account, and takes over name2's account](images/bola-and-takeover.png)

### Impact
Full account takeover of any user, including the admin, by any logged-in account. This is the most severe
finding: it combines with username enumeration (Finding 5) to let an attacker take over named targets.

### Root cause
The handler authorizes on *authentication* (a valid token) but not on *ownership* (token identity ==
`{username}`).

### Remediation
Derive the target user from the authenticated token, not the URL, or verify that
`token.user == {username}` before changing the password. Require the current password for a self-service
change, and restrict changing another user's password to an admin role checked server-side.

---

## 4. Finding 2 — Mass assignment: self-granted admin at registration

**Severity:** Critical · **OWASP:** API3:2023 (Broken Object Property Level Authorization)

**Endpoint:** `POST /users/v1/register`

### Description
The registration endpoint binds the whole request body to the user object, including the `admin` field,
which should be server-controlled. A user can register as an administrator simply by adding `"admin": true`.

### Proof of concept
```bash
curl -X POST http://localhost:5000/users/v1/register \
  -H "Content-Type: application/json" \
  -d '{"username":"hacker","password":"pass123","email":"h@h.com","admin":true}'
```

The account is created, and the debug listing confirms it has admin rights:

```json
{ "admin": true, "email": "h@h.com", "password": "pass123", "username": "hacker" }
```

### Impact
Privilege escalation to administrator at sign-up, with no approval step. An admin account would have
access to the API's admin-only functions (not tested further here).

### Root cause
Client-supplied input is mass-assigned onto the model. The client controls a field (`admin`) that only the
server should set.

### Remediation
Never bind privileged fields from the request body. Accept an explicit allow-list of fields
(`username`, `email`, `password`) and set `admin = false` server-side. Role changes should be a separate,
admin-only, audited action.

---

## 5. Finding 3 — BOLA: reading another user's object

**Severity:** High · **OWASP:** API1:2023 (Broken Object Level Authorization)

**Endpoint:** `GET /books/v1/{book_title}`

### Description
A book and its `secret` are returned to any authenticated user, not only the owner. The endpoint checks
that the caller is logged in but not that the object belongs to them.

### Proof of concept
`GET /books/v1` lists books with their owners. Logged in as `name1`, I requested a book owned by `name2`:

```bash
curl http://localhost:5000/books/v1/bookTitle34 -H "Authorization: Bearer $T1"
```

```json
{"book_title": "bookTitle34", "owner": "name2", "secret": "secret for bookTitle34"}
```

`name1` received `name2`'s private secret. Because object identifiers are listed openly and predictable,
an attacker can enumerate every object.

### Impact
Any user can read every other user's private objects. The seeded objects are small, but the pattern is the
classic BOLA data breach.

### Root cause
No ownership check: the handler does not compare the object's `owner` against the authenticated identity.

### Remediation
On every object fetch, confirm `object.owner == token.user` (or an explicit shared-access rule) before
returning it. Return `403`/`404` otherwise. Predictable identifiers make enumeration easier, but
non-guessable IDs are not a substitute for the ownership check.

---

## 6. Finding 4 — Excessive data exposure via the debug endpoint

**Severity:** High · **OWASP:** API3:2023 (Broken Object Property Level Authorization)

**Endpoint:** `GET /users/v1/_debug`

### Description
An **unauthenticated** endpoint returns the full user table, including every user's **plaintext password**
and `admin` flag.

### Proof of concept
```bash
curl http://localhost:5000/users/v1/_debug
```

```json
{ "admin": false, "email": "mail1@mail.com", "password": "pass1", "username": "name1" }
{ "admin": true,  "email": "admin@mail.com", "password": "pass1", "username": "admin" }
```

![Unauthenticated /_debug returns every user's plaintext password and admin flag](images/debug-endpoint-passwords.png)

### Impact
Immediate, unauthenticated compromise of every account, administrators included. Passwords are in
plaintext, so there is nothing to crack; the credentials are usable directly.

### Root cause
A debug route was left exposed and unauthenticated, and it serializes sensitive object properties that
should never leave the server.

### Remediation
Remove debug endpoints from any build that can be reached by clients. Never store or return passwords in
plaintext — hash them with a modern algorithm (argon2id or bcrypt). An API response should carry only the
fields the client needs; never the password field.

---

## 7. Finding 5 — Username enumeration

**Severity:** Low · **OWASP:** API2:2023 (Broken Authentication)

**Endpoint:** `POST /users/v1/login`

### Description
Login returns different messages depending on whether the username exists, so an attacker can confirm valid
usernames without a password.

### Proof of concept
```bash
# existing user, wrong password
{"status": "fail", "message": "Password is not correct for the given username."}

# non-existing user
{"status": "fail", "message": "Username does not exist"}
```

### Impact
On its own, low. But a confirmed list of valid usernames makes credential stuffing and targeted attacks
(including Finding 1) far more efficient.

### Root cause
Authentication failures are reported with distinct messages for "no such user" and "wrong password".

### Remediation
Return a single generic failure — "Invalid username or password" — for every failed login, with the same
status code and similar timing.

---

## 8. Automating the BOLA check with bola-probe

Finding 3 was found by hand. The same test can be automated with
[bola-probe](https://github.com/kazeemabubakri20255-prog/bola-probe), a tool I wrote that replays each
object request as every identity and compares the responses. This config describes the VAmPI setup used
here; it was **not** run as part of this assessment, so no output is shown.

`config.yaml` (tokens read from the environment):

```yaml
base_url: http://localhost:5000
identities:
  name1: { headers: { Authorization: "Bearer ${T1}" } }
  name2: { headers: { Authorization: "Bearer ${T2}" } }
  anonymous: {}
endpoints:
  - method: GET
    path: /books/v1/{id}
    objects:
      - { id: bookTitle1,  owner: name1 }
      - { id: bookTitle34, owner: name2 }
```

```bash
bola-probe config.yaml
```

Based on the manual results, the cross-user reads would be expected to come back **vulnerable** and the
anonymous requests **enforced**. Running it against both the vulnerable and the secure build
(`-e vulnerable=0`) is a planned follow-up.

> Replace the example titles with those from `GET /books/v1`; VAmPI reshuffles them each time `/createdb` runs.

---

## 9. Remediation summary

| Theme | Action |
|-------|--------|
| Object authorization | Check ownership (`object.owner == token.user`) on every object read, update and delete |
| Function authorization | Verify role server-side for admin actions; never trust the URL for identity |
| Mass assignment | Bind only an allow-list of fields; set `admin` server-side |
| Secret handling | Hash passwords (argon2id/bcrypt); never return them; remove debug endpoints from reachable builds |
| Authentication | One generic login-failure message; consider rate limiting |

**Overall:** VAmPI fails primarily on *authorization* — it repeatedly confirms that a caller is
authenticated but not that they are allowed to act on a specific object or function. Authentication without
per-object authorization is the single pattern behind four of the five findings.

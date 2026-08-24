# Authentication workflows

Every flow the library supports, as the HTTP request sequence a client
actually performs. Bodies are `application/json` — the only media type
the server accepts, forced by
[`buildServerConfig`](../Endpoints.md#ctguserbasehttpbuildserverconfig--array-string---array)
— and every response is the api-server envelope:

```json
{ "success": true, "result": … }
```

A failure is `{"success": false, "result": …}` where the result is a map
of `type` and `message`, except for the thirteen authentication types,
whose whole result is the plain string `"Authorization token required"`.
The mapping from error type to status is tabulated in
[Endpoints](../Endpoints.md#constants).

> A runnable demo application exercising these sequences end to end is
> planned; until it lands, the closest executable form is the conformance
> suite under `tests/` and [the testing guide](testing-your-app.md).

## The two credentials

* **The access token** is a bearer token in `Authorization`. It carries
  the caller's resolved grants, expires in `access_ttl` seconds (900 by
  default), and is never stored by the server.
* **The refresh token** is an `HttpOnly; Secure; SameSite=Strict` cookie
  named `refresh_token`, scoped to `Path=/auth`. The browser attaches it
  to the two endpoints that read it — `POST /auth/refresh` and
  `POST /auth/logout` — and to nothing outside `/auth`, and JavaScript
  cannot read it. It is **rotated on every use**.
* Because the cookie is `SameSite=Strict`, a browser withholds it on
  cross-site requests, so **a client served from a different origin than
  this service cannot refresh** — its `POST /auth/refresh` arrives with
  no cookie and is answered 401. Serve the client and the service
  same-site.

---

## Register → verify → log in

### 1. Register

```http
POST /auth/register
Content-Type: application/json

{ "email": "ada@example.com", "password": "correcthorsebatterystaple", "name": "Ada" }
```

```json
{ "success": true, "result": { "status": "verification_sent" } }
```

The same answer comes back whether the address was free, already pending,
already active or locked — and the collision branches write no
credential. An `EMAIL_VERIFICATION` mail carrying a single-use token goes
out on the fresh and pending-resend branches.

### 2. Verify the address

```http
POST /auth/verify-email
Content-Type: application/json

{ "token": "9f2c…" }
```

```json
{
  "success": true,
  "result": {
    "id": "0f3a…", "email": "ada@example.com", "name": "Ada",
    "roles": ["user"], "group_ids": [], "totp_enabled": false, "email_verified": true
  }
}
```

Until this succeeds the account is `pending`, and logging in answers 403
`ACCOUNT_PENDING` — which is deliberately distinguishable from
`INVALID_CREDENTIALS`, because the caller has already proved the
password.

### 3. Log in — no MFA

```http
POST /auth/login
Content-Type: application/json

{ "email": "ada@example.com", "password": "correcthorsebatterystaple" }
```

```http
HTTP/1.1 200 OK
Set-Cookie: refresh_token=4c81…; Max-Age=1209600; Path=/auth; Secure; HttpOnly; SameSite=Strict
```

```json
{
  "success": true,
  "result": {
    "user": { "id": "0f3a…", "email": "ada@example.com", "name": "Ada",
              "roles": ["user"], "group_ids": [], "totp_enabled": false, "email_verified": true },
    "access_token": "eyJ0eXAiOiJKV1Qi…",
    "access_expires_at": 1755908100
  }
}
```

The refresh token never appears in the body — it exists only as the
cookie. `Max-Age` is computed as `refresh_expires_at - now`, so the
cookie and the record expire together.

A wrong address and a wrong password are both 403 `INVALID_CREDENTIALS`,
and they cost the same work: the password is verified against a dummy
hash when no account was found.

### 3b. Log in — MFA enabled

```json
{
  "success": true,
  "result": {
    "mfa_required": true,
    "mfa_token": "eyJ0eXAiOiJKV1Qi…",
    "mfa_expires_at": 1755907500
  }
}
```

**No cookie is set on this branch**, because no session exists yet. The
`mfa_token` is a JWT at `mfa_pending` scope with all three grant lists
empty — it authorizes exactly one endpoint and nothing else.

### 4. Complete the second factor

The challenge token is the **bearer credential**, not a body field:

```http
POST /auth/mfa/verify
Authorization: Bearer eyJ0eXAiOiJKV1Qi…
Content-Type: application/json

{ "code": "123456" }
```

```http
HTTP/1.1 200 OK
Set-Cookie: refresh_token=4c81…; Max-Age=1209600; Path=/auth; Secure; HttpOnly; SameSite=Strict
```

```json
{ "success": true, "result": { "user": { … }, "access_token": "eyJ…", "access_expires_at": 1755908100 } }
```

Exactly one of `code` and `recovery_code` — supplying both, or neither,
is 422 `INVALID_ARGUMENT`. A recovery code works identically and
additionally dispatches `RECOVERY_CODE_USED` with how many remain.

The challenge is **single use**: its `jti` is claimed before the session
is started, so replaying the same token with the same correct code is 403
`Re-authentication required` and produces no second session. Five wrong
factors burn it outright.

---

## Refresh rotation

```http
POST /auth/refresh
Cookie: refresh_token=4c81…
```

```http
HTTP/1.1 200 OK
Set-Cookie: refresh_token=b207…; Max-Age=1209600; Path=/auth; Secure; HttpOnly; SameSite=Strict
```

```json
{ "success": true, "result": { "user": { … }, "access_token": "eyJ…", "access_expires_at": 1755909000 } }
```

The presented token is revoked and replaced in the same call, and the
response overwrites the cookie with its successor. Grants are re-resolved
from storage on every refresh, so a role or membership change takes
effect within one access-token lifetime without a re-login.

No cookie at all is 401 with the plain-string envelope; the operation is
never called.

### Reuse detection

Presenting a token that was already spent means either the client
replayed one or someone else holds a copy. Either way the **entire
rotation chain** — ancestors and descendants — is revoked, the owner gets
a `REFRESH_REUSE_DETECTED` notification, and the response clears the
cookie:

```http
HTTP/1.1 401 Unauthorized
Set-Cookie: refresh_token=; Max-Age=0; Path=/auth; Secure; HttpOnly; SameSite=Strict

{"success":false,"result":"Authorization token required"}
```

The 401 is opaque on purpose: a client that has just been logged out of
every device learns nothing about why from the response.

---

## Logout

```http
POST /auth/logout
Cookie: refresh_token=b207…
```

```http
HTTP/1.1 200 OK
Set-Cookie: refresh_token=; Max-Age=0; Path=/auth; Secure; HttpOnly; SameSite=Strict

{"success":true,"result":{"status":"logged_out"}}
```

The clearing directive is emitted on **every** branch — cookie present,
cookie absent, operation failed — because a cookie is only cleared by a
directive matching the one that set it, and logout must never leave a
worthless cookie in place. The answer is the same whether or not a
session was found.

---

## Forgotten password

### 1. Ask

```http
POST /password/forgot
Content-Type: application/json

{ "email": "ada@example.com" }
```

```json
{ "success": true, "result": { "status": "reset_sent" } }
```

Unknown address, malformed address, locked account — all
`reset_sent`. The branch decides only whether a `PASSWORD_RESET_LINK`
mail is dispatched. Its payload carries `mfa_required`, so the client
knows whether to ask for a second factor before submitting.

### 2. Reset

```http
POST /password/reset
Content-Type: application/json

{ "token": "1a7d…", "new_password": "anotherlongenoughsecret", "code": "123456" }
```

```json
{ "success": true, "result": { "status": "password_reset" } }
```

`code` (or `recovery_code`) is required only when the account has MFA;
omitting it there is 403 `Second factor required`. **An unevaluated
submission is free and an evaluated one is final**: the token is consumed
before the factor is checked, so a wrong code spends the token and the
user must request a new link.

A completed reset revokes **every** session for the account, activates a
still-pending account, and stamps an unverified address as verified —
control of the mailbox has just been proved.

---

## Changing a password from inside a session

```http
POST /me/password
Authorization: Bearer eyJ…
Content-Type: application/json

{ "current_password": "correcthorsebatterystaple", "new_password": "anotherlongenoughsecret" }
```

```json
{ "success": true, "result": { "status": "password_changed" } }
```

Every other session is revoked; **this one survives**, identified by the
`jti` in the presented access token. No new token is issued and no cookie
is sent, because the credentials the caller already holds are still the
live ones. If the caller's session cannot be identified — an access token
minted before the binding existed, a purged record — nothing is spared,
which is the safe direction.

---

## Changing an email address

### 1. Request

```http
POST /me/email
Authorization: Bearer eyJ…
Content-Type: application/json

{ "new_email": "ada@newdomain.example", "password": "correcthorsebatterystaple", "code": "123456" }
```

```json
{ "success": true, "result": { "status": "verification_sent" } }
```

Session, password, and — for an MFA-enabled account — a second factor.
This is the one place in the library that reports address existence
(409 `Email address unavailable`), and it sits behind all three. The
address is staged on `pending_email` and `EMAIL_CHANGE_VERIFY` goes to
the **new** address.

### 2. Confirm

```http
POST /me/email/confirm
Content-Type: application/json

{ "token": "e55b…" }
```

```http
HTTP/1.1 200 OK
Set-Cookie: refresh_token=; Max-Age=0; Path=/auth; Secure; HttpOnly; SameSite=Strict
```

```json
{ "success": true, "result": { "id": "0f3a…", "email": "ada@newdomain.example", … } }
```

Unauthenticated — the emailed token is the credential. On success:
`EMAIL_CHANGE_NOTICE` goes to the **previous** address carrying a
`revert_token`, and **every session is revoked with none spared**. There
is no actor here from which the caller's own session could be identified,
and revoking everything is right anyway: proving control of the new
mailbox says nothing about which live sessions belong to the owner, and
an email change is exactly when an attacker holding a session would be
locking the owner out.

The response clears the cookie whether or not the request carried one.
This endpoint is outside the cookie's path and will usually receive none;
a clearing directive against a cookie that was never sent is correct and
harmless.

### 3. Revert, if the change was not the owner's

```http
POST /me/email/revert
Content-Type: application/json

{ "token": "77c1…" }
```

```http
HTTP/1.1 200 OK
Set-Cookie: refresh_token=; Max-Age=0; Path=/auth; Secure; HttpOnly; SameSite=Strict

{"success":true,"result":{"status":"reverted"}}
```

The revert token is good for seven days by default. If another account
has taken the old address in the meantime the revert is 409
`Email address unavailable`.

---

## Enrolling MFA

### 1. Stage a secret

```http
POST /mfa/setup
Authorization: Bearer eyJ…
```

```json
{
  "success": true,
  "result": {
    "provisioning_uri": "otpauth://totp/Acme:ada%40example.com?secret=GEZD…&issuer=Acme&algorithm=SHA1&digits=6&period=30",
    "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
  }
}
```

The secret is returned in the clear exactly once and stored encrypted.
`totp_enabled` stays false — staging a secret is not enrollment.

### 2. Confirm with a code

```http
POST /mfa/confirm
Authorization: Bearer eyJ…
Content-Type: application/json

{ "code": "123456" }
```

```json
{
  "success": true,
  "result": {
    "recovery_codes": ["3f9c1a2b-7d4e5f60", "a01b2c3d-4e5f6071", "…"]
  }
}
```

Ten codes by default, returned once and stored only as digests. Show them
and move on — they cannot be retrieved later. Confirming replaces any
previous set.

Codes are matched after normalization (non-alphanumerics stripped,
lowercased), so a user retyping one with different spacing still
succeeds. Each is single use: a second submission of the same code is 403
`Invalid code`, from `RECOVERY_CODE_ALREADY_USED`.

### 3. Disable

```http
POST /mfa/disable
Authorization: Bearer eyJ…
Content-Type: application/json

{ "password": "correcthorsebatterystaple", "code": "123456" }
```

Password **and** exactly one second factor. The secret, the flag, the
step and every recovery code are cleared, and `MFA_DISABLED` is
dispatched. The response is the updated profile.

---

## Session management

### List

```http
GET /me/sessions
Authorization: Bearer eyJ…
```

```json
{
  "success": true,
  "result": [
    { "id": "r1", "ip": "203.0.113.9", "user_agent": "curl/8.5.0",
      "created_at": 1755907200, "last_used_at": null, "current": true },
    { "id": "r2", "ip": "198.51.100.4", "user_agent": "Mozilla/5.0…",
      "created_at": 1755820800, "last_used_at": 1755906000, "current": false }
  ]
}
```

Live records only, oldest first. `current` is true for the one the
presented access token names — and false for all of them if it names
none.

### Revoke one

```http
DELETE /me/session?id=r2
Authorization: Bearer eyJ…
```

```http
HTTP/1.1 204 No Content
```

A session id that does not exist and one belonging to someone else are
**the same response**: 404 with `{"type":"SESSION_NOT_FOUND","message":"Resource not found"}`.
The operation throws the precise `SESSION_NOT_OWNED` internally and the
emission boundary collapses it, because a `type` that discriminated would
undo what the shared status was chosen to hide.

### Revoke the rest

```http
DELETE /me/sessions
Authorization: Bearer eyJ…
```

```json
{ "success": true, "result": { "status": "revoked", "count": 3 } }
```

Everything except the caller's own — and everything, with no exception,
if the caller's own cannot be identified.

---

## The profile

```http
GET /me
Authorization: Bearer eyJ…
```

```http
PATCH /me
Authorization: Bearer eyJ…
Content-Type: application/json

{ "name": "Ada Lovelace" }
```

Both answer with the profile. `name` is the only writable field; sending
`email`, `roles`, `group_ids`, `status` or any credential field is 422
`INVALID_ARGUMENT` and nothing is written. Authority is administered
through [the admin endpoints](authorization.md), never here.

---

## The attempt delay

`/auth/login`, `/auth/mfa/verify`, `/password/forgot` and
`/admin/bootstrap` all pass through one flat policy, keyed by the
submitted email address (or the literal `bootstrap`). The first three
failures inside an hour cost nothing; after that each attempt must be at
least fifteen minutes after the last, or the answer is 403
`Too many attempts`. A success resets the count.

With `expose_error_details` on, the envelope carries how long is left:

```json
{ "success": false, "result": { "type": "TOO_MANY_ATTEMPTS", "message": "Too many attempts", "details": { "retry_after": 840 } } }
```

## Related

* [CTGAuthOps](../CTGAuthOps.md) — the operations these endpoints call
* [Endpoints](../Endpoints.md) — the producers, validators and cookie
* [Authorization](authorization.md) — roles, scope and the admin surface

# Setting up a deployment

`bootstrap.php` is the whole of the wiring. It sits **one directory above
the document root**, so it is never servable, every entry point under
`public/` reaches it with a single `require`, and it returns a
two-element list:

```php
[ CTG\Userbase\Endpoints\CTGUserbaseHTTP $http, ARRAY $deployment ]
```

`$deployment` carries the two values this library does not own — `cors`
and `max_body_size`. `buildServerConfig()` supplies the other three, so no
entry point states `acceptedContentTypes`, `expose_error_details` or
`onAuth`, and no entry point can get one of them wrong.

The file that ships is a **template**. Everything in it is deployment
configuration; nothing in it is read by the library itself, which reads
one configuration array and the bindings in it.

## 1. Load the schema

`schema/mysql.sql` holds the ten-table DDL. Load it into a MySQL 8.0
database before anything else:

```bash
mysql -h "$DB_HOST" -u "$DB_USER" -p "$DB_NAME" < schema/mysql.sql
```

In staging this happens for free: `schema/mysql.sql` is bind-mounted into
the container's `/docker-entrypoint-initdb.d/01-schema.sql`, so the ten
tables exist on first database start and there is exactly one copy of the
DDL. `make reset` wipes the volume and re-runs it.

## 2. Generate the secrets

Three values are cryptographic material and must be generated, not typed:

```bash
# USERBASE_SIGNING_KEY — the HS256 keyring secret, at least 32 octets
php -r 'echo base64_encode(random_bytes(48)), PHP_EOL;'

# USERBASE_SECRETBOX_KEY — exactly 32 raw octets, base64-encoded
php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'

# USERBASE_BOOTSTRAP_SECRET_HASH — the SHA-256 of the console setup secret
php -r 'echo hash("sha256", "the-secret-you-will-type"), PHP_EOL;'
```

The signing key is checked at wiring time: anything shorter than 32
octets is `SIGNING_KEY_INVALID` and the process does not start. The
secretbox key must decode to exactly 32 raw octets or the cipher throws
`INVALID_ARGUMENT`.

**Rotating them is not symmetric.** Adding a key to the JWT keyring and
naming the new one `active_key_id` is safe — the old key stays present
for verification, so tokens signed under it keep working until they
expire. Rotating the **secretbox** key is not: every stored
`totp_secret_enc` becomes undecryptable and every enrolled account has to
re-enroll.

## 3. Fill in the environment

Every `USERBASE_*` value is **required** — the template's `$env` helper
throws `\RuntimeException` naming the variable when one is missing —
except the two marked optional.

| Variable | Meaning |
|----------|---------|
| `DB_HOST` / `DB_NAME` / `DB_USER` / `DB_PASSWORD` | the MySQL 8.0 connection; `DB_HOST` defaults to `db` |
| `USERBASE_ISSUER` / `USERBASE_AUDIENCE` | the `iss` and `aud` claims the verifier pins |
| `USERBASE_ACTIVE_KEY_ID` / `USERBASE_SIGNING_KEY` | the HS256 keyring; the secret is at least 32 octets |
| `USERBASE_SECRETBOX_KEY` | 32 raw octets, base64-encoded |
| `USERBASE_TOTP_LABEL` | the issuer label in the `otpauth://` provisioning URI |
| `USERBASE_CORS_ORIGINS` | comma-separated exact origins |
| `USERBASE_MAX_BODY_SIZE` | request body ceiling in octets; defaults to 1048576 |
| `USERBASE_BOOTSTRAP_SECRET_HASH` | *optional*, 64 lowercase hex. Absent, `POST /admin/bootstrap` is unreachable |
| `USERBASE_EXPOSE_ERROR_DETAILS` | *optional*, `true` puts a typed error's `details` map on the wire |

### CORS

`USERBASE_CORS_ORIGINS` must name exact origins. **`*` is refused
outright, loudly, at wiring time**, and the template throws rather than
starting. The reason is not stylistic: this API sends the refresh cookie,
so credentials are non-negotiable, and a wildcard origin cannot be
combined with them. `CTGCORSPolicy` has its own guard, but it tests the
**string** `'*'`; a one-element list carrying `'*'` slips past it, then
matches no real `Origin` at all, so the policy silently allows nothing
and every browser call fails with no error naming the cause.

```
USERBASE_CORS_ORIGINS=https://app.example.com,https://admin.example.com
```

**CORS does not buy you renewal.** The refresh cookie is
`SameSite=Strict`, so a browser withholds it on every cross-site request
whatever the CORS policy says. A client served from a different origin
than this service can log in, but its `POST /auth/refresh` arrives with
no cookie and is answered 401 — it is limited to the lifetime of one
access token and must re-authenticate after it. Naming the client's
origin here does not change that; nothing at the client can. Any
deployment that expects sessions to outlive one access token must serve
the client and this service **same-site**. The attribute is not
configurable, deliberately: making it one would put the library's CSRF
posture in a deployment's hands.

### Error details

`USERBASE_EXPOSE_ERROR_DETAILS=true` puts a typed error's `data` map into
the response envelope as `details`. That map carries things like
`retry_after` on `TOO_MANY_ATTEMPTS` and the failed composition rules on
`PASSWORD_POLICY_VIOLATION` — useful in development, and a disclosure
channel in production. **Leave it unset in production.**

## 4. Replace the Mailer

This is the one binding a deployment is expected to replace outright.
Delivery is the application's and this library renders no message bodies;
the template ships an anonymous `Interfaces\Mailer` so that a fresh
deployment is complete rather than half-wired.

**The default delivers nothing.** It writes one line to the SAPI error
log with the payload's token values redacted — enough to see that a
dispatch happened, and useless for completing a password reset. A
deployment that leaves it in place has a working reset flow that no user
can finish, because the token never reaches an inbox.

The redaction is deliberate and a real `Mailer` should not copy it: the
four token-bearing events carry a single-use credential in `token` or
`revert_token`, log files outlive the thirty-minute window a reset token
is good for, and a log line is not the one result object specified for
it. A real `Mailer` receives the whole payload — that is what it is for.

```php
final class SMTPMailer implements CTG\Userbase\Interfaces\Mailer {
    // :: STRING, STRING, ARRAY<STRING,MIXED> -> VOID
    public function send(string $event, string $recipient, array $data): void {
        // render $event's template with $data, deliver to $recipient
    }
}
```

The thirteen events and their payload keys are tabulated in
[Storage → Mailer](../Storage.md#mailer). The set is closed; a `Mailer`
that does not recognize an event should not fail the flow, because errors
thrown here are caught by the calling flow and never roll back a
completed state change.

## 5. The configuration map, key by key

The wiring builds **one** map. Both operation classes consume it, both
validate it with the same `CTGAuthOps::validateSharedConfig`, and every
violation is `INVALID_ARGUMENT` at construction naming the offending key.
Nothing is validated lazily.

### Required scalars

| Key | Type | Notes |
|-----|------|-------|
| `issuer` | STRING | Non-empty |
| `audience` | STRING | Non-empty |

### Optional policy scalars

| Key | Default | Notes |
|-----|---------|-------|
| `access_ttl` | 900 | Access token lifetime, seconds. Positive |
| `mfa_pending_ttl` | 300 | Challenge token lifetime |
| `attempt_window_seconds` | 3600 | The attempt-delay window |
| `attempt_retry_delay` | 900 | Minimum gap once the free failures are spent |
| `attempt_free_failures` | 3 | Failures inside the window that cost nothing. Non-negative |
| `leeway_seconds` | 30 | Clock-skew tolerance on `exp` and `iat`. Non-negative |
| `password_min_length` | 12 | Positive, no greater than 256 |
| `password_max_length` | 256 | Positive; **clamped** to 256 |
| `password_require_uppercase` | false | Boolean |
| `password_require_lowercase` | false | Boolean |
| `password_require_digit` | false | Boolean |
| `password_require_special` | false | Boolean |
| `bootstrap_secret_hash` | null | 64 lowercase hex, or absent to close the bootstrap |

Password lengths are measured in **Unicode code points**, not octets.

### The fourteen contract bindings

`clock`, `random`, `hasher`, `cipher`, `mailer`, `users`, `roles`,
`groups`, `permissions`, `refresh_tokens`, `one_time_tokens`,
`recovery_codes`, `login_attempts`, `used_jtis`. Each must be an instance
of its interface — see [Storage](../Storage.md).

### The five service bindings

`jwt`, `totp`, `permission_service`, `recovery`, `token_lifecycle`. Each
is constructed from its own slice of the same values:

| Service | Its own keys |
|---------|--------------|
| [CTGJWTService](../CTGJWTService.md) | `algorithm`, `keyring`, `active_key_id`, `issuer`, `audience`, `leeway_seconds`, `clock`, `random` |
| [CTGTOTPService](../CTGTOTPService.md) | `totp_digits` (6), `totp_period` (30), `totp_algorithm` (`SHA1`), `totp_window` (1), `totp_issuer_label`, `clock`, `random`, `base32` |
| [CTGPermissionService](../CTGPermissionService.md) | `roles`, `groups`, `permissions` |
| [CTGRecoveryCodeService](../CTGRecoveryCodeService.md) | `recovery_code_count` (10), `recovery_code_bytes` (8), `recovery_codes`, `clock`, `random` |
| [CTGTokenLifecycle](../CTGTokenLifecycle.md) | `refresh_ttl` (1209600), `one_time_ttl`, `opaque_token_bytes` (32), `mfa_max_failures` (5), `refresh_tokens`, `one_time_tokens`, `used_jtis`, `clock`, `random` |

`algorithm`, `keyring` and `active_key_id` sit in the shared map for
convenience but are read by `CTGJWTService` alone;
`CTGAuthOps::validateSharedConfig` does not inspect them, which is why an
unusable keyring surfaces as `SIGNING_KEY_INVALID` from the service's own
constructor rather than as an `INVALID_ARGUMENT` from the map's.

### The two operation classes and the endpoint layer

```php
$auth  = CTGAuthOps::init($config);
$admin = CTGAdminOps::init(array_merge($config, ['auth_operations' => $auth]));

$http = CTGUserbaseHTTP::init([
    'auth_operations'      => $auth,
    'admin_operations'     => $admin,
    'jwt'                  => $config['jwt'],
    'clock'                => $clock,
    'expose_error_details' => $config['expose_error_details'],
]);
```

`CTGAdminOps` takes the same map plus the bound `CTGAuthOps` — it borrows
`checkAttempt` for the bootstrap path.

## 6. The storage construction shape

All nine storages take the same three bindings, `clock` included, even
the ones that stamp no time:

```php
$roles = CTGMySQLRoleStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]);
```

The hasher is **not** a storage: its shape is `{random, algo?, options?}`
and it reads no clock. Passing one declares a dependency the class does
not have and silently ignores.

## 7. Bootstrap the first administrator

With `USERBASE_BOOTSTRAP_SECRET_HASH` set, `POST /admin/bootstrap` is
reachable and creates the first `admin` account. It stays reachable for
exactly as long as **no** user holds `admin` — the check is live, not a
latch — so an account deleted by mistake can be re-created the same way.

```bash
curl -sS -X POST https://api.example.com/admin/bootstrap \
  -H 'Content-Type: application/json' \
  -d '{"secret":"the-secret-you-typed","email":"root@example.com","password":"correcthorsebatterystaple"}'
```

The full sequence, including what to do next, is in
[the authorization guide](authorization.md).

## Adding an endpoint

`src/Endpoints/` is autoloaded by a composer **classmap** entry, not
PSR-4, because the route folders are lowercase and PSR-4 would force the
namespace segments to match their case. A new producer file therefore
needs the map rebuilt:

```bash
composer dump-autoload
# staging:
make composer CMD="dump-autoload"
```

Forgetting it produces a `Class not found` at the entry point and nowhere
earlier. See [Endpoints](../Endpoints.md) for the producer convention.

## Staging versus production

`staging/` is a container fixture, not a deployment target. It differs
from production in three ways that matter:

* **`.env` is committed as `.env.example` and copied.** Production
  secrets must not travel that way.
* **The web service mounts the repository root**, so `public/` is served
  from the working tree and `make test` runs the suite in the same
  container.
* **`expose_error_details` is convenient to leave on.** In production it
  is a disclosure channel.

Ports are registered in `staging/.env.example`: web 8096, phpMyAdmin
8097, MySQL 3318. Bring it up with `make build && make up && make
composer CMD="install"`, and run the suite with `make test`.

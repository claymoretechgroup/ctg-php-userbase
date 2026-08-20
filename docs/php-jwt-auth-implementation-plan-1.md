# PHP JWT Authentication System — Implementation Plan

A decoupled PHP backend serving a React SPA. User and session data in MySQL/MariaDB, protected resources authorized via JWT, authentication with password + TOTP/MFA, and full password reset flow.

---

## 1. Architecture Overview

- **Backend:** Plain PHP (no framework) exposing a JSON API
- **Frontend:** React SPA, fully decoupled, communicates via `Authorization: Bearer <token>`
- **Access token:** Short-lived JWT (15 min), held in React memory only (never localStorage)
- **Refresh token:** Long-lived opaque token, `HttpOnly` cookie, stored hashed in DB, rotated on every use
- **MFA:** TOTP (authenticator apps) with one-time recovery codes

### Composer dependencies

| Package | Purpose |
|---|---|
| `firebase/php-jwt` | JWT encode/decode |
| `spomky-labs/otphp` | TOTP generation/verification |
| `phpmailer/phpmailer` or `symfony/mailer` | Verification + reset emails |
| `vlucas/phpdotenv` | Environment config |
| `bramus/router` or `slim/slim` | Routing (optional but recommended) |

---

## 2. Project Structure

```
/project
├── public/
│   └── index.php            # Front controller, routes all requests
├── src/
│   ├── Controllers/
│   │   ├── AuthController.php
│   │   ├── MfaController.php
│   │   ├── PasswordResetController.php
│   │   └── UserController.php
│   ├── Middleware/
│   │   ├── JwtAuthMiddleware.php
│   │   ├── CorsMiddleware.php
│   │   └── RateLimitMiddleware.php
│   ├── Services/
│   │   ├── JwtService.php
│   │   ├── TotpService.php
│   │   ├── MailService.php
│   │   └── AuthService.php
│   ├── Repositories/
│   │   ├── UserRepository.php
│   │   ├── RefreshTokenRepository.php
│   │   └── PasswordResetRepository.php
│   └── Database.php          # PDO wrapper
├── config/
│   └── config.php            # Reads .env
├── migrations/
├── composer.json
└── .env
```

---

## 3. Database Schema (MySQL/MariaDB)

```sql
CREATE TABLE users (
  id            BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  email         VARCHAR(255) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  name          VARCHAR(100),
  role          ENUM('user','admin') DEFAULT 'user',
  status        ENUM('active','locked','pending') DEFAULT 'pending',
  email_verified_at DATETIME NULL,
  totp_secret   VARBINARY(255) NULL,        -- encrypted at rest
  totp_enabled  TINYINT(1) DEFAULT 0,
  created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at    DATETIME ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE refresh_tokens (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id     BIGINT UNSIGNED NOT NULL,
  token_hash  CHAR(64) NOT NULL UNIQUE,     -- SHA-256 of the token
  expires_at  DATETIME NOT NULL,
  revoked_at  DATETIME NULL,
  replaced_by BIGINT UNSIGNED NULL,         -- rotation chain
  user_agent  VARCHAR(255),
  ip          VARCHAR(45),
  created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE password_resets (
  id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    BIGINT UNSIGNED NOT NULL,
  token_hash CHAR(64) NOT NULL UNIQUE,
  expires_at DATETIME NOT NULL,             -- ~30 min
  used_at    DATETIME NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE mfa_recovery_codes (
  id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    BIGINT UNSIGNED NOT NULL,
  code_hash  CHAR(64) NOT NULL,
  used_at    DATETIME NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE login_attempts (
  id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  email      VARCHAR(255),
  ip         VARCHAR(45),
  success    TINYINT(1),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX (email, created_at),
  INDEX (ip, created_at)
);
```

---

## 4. API Endpoints

### Auth

| Method | Path | Description |
|---|---|---|
| POST | `/auth/register` | Create user, send verification email |
| GET | `/auth/verify-email?token=` | Mark email verified |
| POST | `/auth/login` | Verify password; if TOTP enabled, return short-lived `mfa_token` (JWT, `scope: mfa_pending`, ~5 min) instead of real tokens |
| POST | `/auth/mfa/verify` | Takes `mfa_token` + 6-digit code (or recovery code) → issues access token + refresh cookie |
| POST | `/auth/refresh` | Rotate refresh token, issue new access token |
| POST | `/auth/logout` | Revoke refresh token |

### MFA management (requires full auth)

| Method | Path | Description |
|---|---|---|
| POST | `/mfa/setup` | Generate secret, return `otpauth://` URI for QR code |
| POST | `/mfa/confirm` | User submits first valid code → enable TOTP, generate + return recovery codes (shown once) |
| POST | `/mfa/disable` | Requires current password + valid code |

### Password reset

| Method | Path | Description |
|---|---|---|
| POST | `/password/forgot` | Always return 200 (don't leak account existence); email link with random token |
| POST | `/password/reset` | Token + new password → update hash, revoke **all** refresh tokens for user |

### User

| Method | Path | Description |
|---|---|---|
| GET | `/me` | Current user profile |
| PATCH | `/me` | Update profile |
| POST | `/me/password` | Change password (requires current password; revokes other sessions) |

---

## 5. Key Flows

### Login with MFA (two-phase)

1. Client posts email + password to `/auth/login`
2. Server verifies password → sees `totp_enabled = 1` → responds `{ "mfa_required": true, "mfa_token": "..." }`
3. Client shows code prompt, posts code + `mfa_token` to `/auth/mfa/verify`
4. Server validates the `mfa_token` scope, checks the TOTP code (±1 time step for clock drift), then issues the real access token + refresh cookie

If `totp_enabled = 0`, step 2 issues the access token + refresh cookie directly.

### Refresh token rotation

- Every `/auth/refresh` call marks the old token revoked, inserts a new one, links them via `replaced_by`
- If a **revoked** token is ever presented again, that signals token theft/reuse → revoke the entire chain for that user

### TOTP details

- `spomky-labs/otphp` handles generation/verification
- Encrypt `totp_secret` at rest with `sodium_crypto_secretbox`, key stored in `.env`
- Track the last-used time step per user so a valid code cannot be replayed within its window
- Recovery codes: generate ~10 on confirm, store SHA-256 hashes, mark used on redemption, show plaintext only once

### Password reset

1. `/password/forgot`: look up user silently, generate `random_bytes(32)` token, store hash with ~30 min expiry, email link
2. `/password/reset`: validate token hash + expiry + unused, update password hash, mark token used, revoke all refresh tokens

---

## 6. JWT Design

**Claims:** `sub` (user id), `role`, `iat`, `exp` (15 min), `jti`, `scope`

- `scope: full` — normal access token
- `scope: mfa_pending` — issued after password check when MFA is required; middleware rejects it everywhere except `/auth/mfa/verify`

**Algorithm:** HS256 with a strong random secret from `.env` (RS256 if other services must verify tokens without the shared secret).

```php
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

// Issue
$payload = [
  'sub'   => $userId,
  'role'  => $role,
  'scope' => 'full',
  'iat'   => time(),
  'exp'   => time() + 900,
  'jti'   => bin2hex(random_bytes(16)),
];
$accessToken = JWT::encode($payload, $secret, 'HS256');

// Verify
$decoded = JWT::decode($token, new Key($secret, 'HS256'));
```

**Roles:** carry `role` in the token for routine checks (zero DB lookups); re-verify against the DB for sensitive actions (admin operations, destructive changes).

---

## 7. Middleware Pipeline

```
Request
  → CorsMiddleware        (locked to React origin, Allow-Credentials: true, handle OPTIONS preflight)
  → RateLimitMiddleware   (login/forgot/mfa endpoints, keyed by IP + email via login_attempts)
  → JwtAuthMiddleware     (decode Bearer token, reject expired/bad signature/wrong scope,
                           attach user_id + role to request)
  → Controller
```

---

## 8. Frontend (React) Integration

- Auth context/provider holds the access token **in memory only**
- Refresh cookie: `HttpOnly; Secure; SameSite=Strict; Path=/auth/refresh` — invisible to JS
- Axios/fetch interceptor: on 401 → call `/auth/refresh` → retry original request; if refresh fails → redirect to login
- On app load: attempt `/auth/refresh` once to restore the session silently

---

## 9. Security Checklist

- [ ] `password_hash(..., PASSWORD_ARGON2ID)` (bcrypt fallback if unavailable)
- [ ] All tokens (refresh, reset, recovery codes) generated with `random_bytes(32)`, stored as SHA-256 hashes
- [ ] `hash_equals()` for all token comparisons
- [ ] Refresh cookie flags: `HttpOnly; Secure; SameSite=Strict; Path=/auth/refresh`
- [ ] CORS: `Access-Control-Allow-Origin` set to the exact React origin (never `*`), `Allow-Credentials: true`
- [ ] Generic login errors ("invalid credentials" — never "wrong password")
- [ ] `/password/forgot` always returns 200 regardless of account existence
- [ ] Account lock / progressive delay after N failed attempts (from `login_attempts`)
- [ ] TOTP secret encrypted at rest (`sodium_crypto_secretbox`)
- [ ] TOTP replay prevention (track last-used time step)
- [ ] Prepared statements (PDO) everywhere
- [ ] Password change / reset revokes all other refresh tokens
- [ ] HTTPS required in production; `Secure` cookie flag enforced
- [ ] `Content-Type: application/json` enforced on `/auth/login` and `/auth/refresh` (see §10)
- [ ] `Origin` header validated on cookie-bearing and login endpoints (see §10)

---

## 10. CSRF Protection

No synchronizer tokens are needed in this architecture — protection comes from layered request-validation rules instead.

### Threat model by endpoint

| Endpoint type | CSRF exposure | Why |
|---|---|---|
| Protected API routes | **None** | Authorization comes from the `Authorization: Bearer` header, which cross-site attackers cannot set |
| `/auth/login` | **Login CSRF** — attacker submits *their own* credentials so the victim ends up in the attacker's account | Login is unauthenticated by definition |
| `/auth/refresh` | The only cookie-authenticated route, so the only classic CSRF surface | Refresh cookie is sent automatically by the browser |

### Defenses

**1. JSON-only request bodies (login + refresh)**

Reject any request whose `Content-Type` is not `application/json`. Cross-site HTML forms can only send `application/x-www-form-urlencoded`, `multipart/form-data`, or `text/plain` — they cannot send JSON. A cross-site `fetch()` with a JSON content type triggers a CORS preflight, which the locked-down CORS policy rejects.

```php
if (!str_starts_with($_SERVER['CONTENT_TYPE'] ?? '', 'application/json')) {
    http_response_code(415);
    exit(json_encode(['error' => 'unsupported media type']));
}
```

**2. Origin header validation (defense in depth)**

If an `Origin` header is present and does not match `APP_ORIGIN`, reject with 403. Browsers attach `Origin` to all cross-site POSTs; it cannot be spoofed from a victim's browser.

```php
$origin = $_SERVER['HTTP_ORIGIN'] ?? null;
if ($origin !== null && $origin !== $_ENV['APP_ORIGIN']) {
    http_response_code(403);
    exit(json_encode(['error' => 'forbidden origin']));
}
```

**3. Cookie scoping (refresh endpoint)**

- `SameSite=Strict` — the browser withholds the cookie on every cross-site request
- `Path=/auth/refresh` — the cookie is never attached to any other route
- Rotation + reuse detection (§5) catches replay even in exotic failure modes

### Where it lives

Implement checks 1 and 2 as a small `CsrfGuardMiddleware` (or fold into `CorsMiddleware`) applied to `/auth/login` and `/auth/refresh`. The result is CSRF protection equivalent to synchronizer tokens with no server-side token state — appropriate for a stateless JSON API.

---

## 11. Additional Hardening

Gaps beyond the base design, roughly by severity.

### 11.1 Password reset must not bypass MFA ⚠️

As initially designed, compromising a user's email inbox allows a full account takeover via password reset, sidestepping TOTP entirely.

**Fix:** in `/password/reset`, if the user has `totp_enabled = 1`, require a valid TOTP code **or** recovery code alongside the reset token before accepting the new password.

### 11.2 TOTP brute-force protection

A 6-digit code with a ±1 step window is guessable if unthrottled.

- Rate-limit `/auth/mfa/verify` the same as login
- Cap failures per `mfa_token` (e.g., 5) → invalidate the token, force re-login
- Make each `mfa_token` **single-use**: track its `jti` (a small `used_jti` table or cache) so a captured token can't be retried

### 11.3 Timing-based user enumeration on login

If no user is found and `password_verify()` is skipped, the response is measurably faster, leaking account existence.

```php
$user = $repo->findByEmail($email);
$hash = $user?->password_hash
     ?? '$argon2id$v=19$m=65536,t=4,p=1$ZHVtbXlkdW1teQ$[dummy-hash]';
$ok = password_verify($password, $hash) && $user !== null;
```

Always run the verify, even against a dummy hash.

### 11.4 Registration enumeration

"Email already registered" errors leak account existence, undoing the protection on `/password/forgot`.

**Fix:** respond identically whether or not the email exists ("check your inbox to continue"). If the address is already registered, email its owner a notice ("someone tried to register with your address") instead of creating a duplicate.

### 11.5 Password quality

- Minimum length 12+, maximum ~256 (DoS guard for argon2), no arbitrary composition rules
- Check against the **HaveIBeenPwned range API** (k-anonymity: only the first 5 chars of the SHA-1 leave your server); reject known-breached passwords
- Apply at registration, password change, and password reset

### 11.6 Security notification emails

Send on: password changed, password reset completed, MFA enabled/disabled, recovery code used, login from a new device/IP (you already store `user_agent` + `ip` on refresh tokens). These notifications are how users actually detect compromise.

### 11.7 Session management endpoints

The `refresh_tokens` table already holds everything needed:

| Method | Path | Description |
|---|---|---|
| GET | `/me/sessions` | List active sessions (device, IP, created_at, current-session flag) |
| DELETE | `/me/sessions/{id}` | Revoke one session |
| DELETE | `/me/sessions` | Revoke all except current |

### 11.8 JWT claims hardening

- Set and validate `iss` and `aud` on every token
- Allow small clock-skew `leeway` (~30s) when decoding
- Include a `kid` header and support a keyring (`['v1' => $oldSecret, 'v2' => $newSecret]`) so `JWT_SECRET` can be rotated without invalidating all sessions at once

### 11.9 Email change flow

Security-critical and unspecified in the base `PATCH /me`:

1. Require current password (+ TOTP code if enabled)
2. Send verification link to the **new** address; the change applies only after confirmation
3. Notify the **old** address with a time-limited revert link
4. Revoke all other refresh tokens on completion

### 11.10 Lockout as a DoS vector

Hard-locking after N failures lets an attacker lock any victim out by spamming their email with bad passwords. Prefer, in order: per-IP throttling → progressive delays (exponential backoff per account) → CAPTCHA under sustained attack. Reserve hard locks for extreme cases, with an email unlock path.

### 11.11 Operational hardening

- `.env` outside the webroot, `0600` permissions; never committed
- DB user with least privilege: `SELECT/INSERT/UPDATE/DELETE` only — no DDL, no `GRANT`
- Audit log of auth events (login, logout, MFA changes, resets) — never log passwords, tokens, or codes; salt-hash IPs if privacy-relevant
- Scheduled cleanup jobs: expired/revoked refresh tokens, expired reset tokens, old `login_attempts` rows, unverified accounts older than ~7 days
- Email verification links: have the GET link land on a React page that POSTs the token, rather than mutating state directly on GET (URLs leak via logs, referrers, and prefetchers)
- Standard response headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a restrictive CSP on any HTML the API serves

---

## 12. Build Order

1. **Skeleton** — router, PDO wrapper, `.env` config, migrations
2. **Core auth** — register + login + JwtService + JwtAuthMiddleware (no MFA yet)
3. **Sessions** — refresh token rotation + logout
4. **Email flows** — email verification + password reset (forces MailService into existence)
5. **MFA** — TOTP setup/confirm/verify + recovery codes
6. **Hardening** — rate limiting, progressive delays, enumeration fixes, notification emails, session management, and the §11 items
7. **React side** — auth context, in-memory access token, interceptor for 401 → refresh → retry

---

## Environment Variables (.env)

```
DB_HOST=localhost
DB_NAME=authdb
DB_USER=app
DB_PASS=

JWT_SECRET=            # 64+ random bytes, base64
JWT_ACCESS_TTL=900     # 15 min
REFRESH_TTL=1209600    # 14 days

TOTP_ENC_KEY=          # sodium secretbox key, base64
APP_ORIGIN=https://app.example.com   # React origin for CORS

MAIL_HOST=
MAIL_PORT=587
MAIL_USER=
MAIL_PASS=
MAIL_FROM=noreply@example.com
```

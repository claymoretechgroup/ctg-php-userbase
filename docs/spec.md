# ctg-php-userbase — PHP Implementation Specification

Stage 2 artifact. Implements
`design-docs/userbase-design-doc.md` ("CTG Userbase", as amended
2026-08-20) — **the sole behavioral authority**. Every behavior in this
spec traces to a section of that document; sections are cited by name
rather than by line number, because the document is still being amended. Where this spec makes a decision the design
doc left to the language spec, the decision is recorded in
[Language-Specific Decisions](#language-specific-decisions) with the
design-doc section that authorizes it.

This spec adds **no behavior** beyond the design doc. It fixes: the PHP
type surface, the engine bindings, the MySQL schema, the api-server
endpoint binding, and the package layout.

---

## Class Inventory

Complete public surface. Contracts are interfaces; everything else is a
class. All files declare `strict_types=1`.

**Static factories.** Every class that carries instance state exposes a
static `init` factory returning `static`, and each one is shown in the
block that declares it. Three deliberate exemptions:

- `CTGUserbaseCookie` and `CTGUserbaseValidators` are **all-static**
  — they hold no state, are never instantiated, and therefore declare no
  constructor and no `init`.
- `CTGUserbaseEndpoint` declares no `init` of its own; it **inherits**
  `CTGEndpoint::init(array $config): static`, which already returns
  `new static($config)` and so constructs the subclass.
- The `CTG\Userbase\Testing` doubles each expose
  `init(array $config = []): static` alongside a no-argument
  constructor, so a case can write either `new CTGFixedClock()` or
  `CTGFixedClock::init()`.

### Namespace map

| Namespace | Contents |
|-----------|----------|
| `CTG\Userbase` | `CTGUserbaseError`, and the shared result shapes (documented array shapes, not classes) |
| `CTG\Userbase\Services` | The five core services plus the two operation classes |
| `CTG\Userbase\Interfaces` | The thirteen substitutable contracts |
| `CTG\Userbase\Util` | Default production implementations of the non-storage contracts |
| `CTG\Userbase\Storage` | The eight MySQL storage classes, over `CTGDB` |
| `CTG\Userbase\Endpoints` | The HTTP surface, bound to `ctg-php-api-server` |
| `CTG\Userbase\Testing` | The conformance test doubles (shipped, not dev-only) |

### `CTG\Userbase` — error

```php
namespace CTG\Userbase;

class CTGUserbaseError extends \Exception
{
    /* Constants */
    public const TYPES = [ /* 51 entries — see Error Types */ ];

    /* Instance Properties */
    public readonly string $type;
    public readonly string $msg;
    public readonly ?array $data;

    // CONSTRUCTOR :: STRING|INT, ?STRING, ?ARRAY -> $this
    // Builds an error from either the type name or the integer code
    // NOTE: an unrecognized name or code throws \InvalidArgumentException
    public function __construct(string|int $type, ?string $msg = null, ?array $data = null);

    /* Static Methods */

    // Static Factory Method :: STRING|INT, ?STRING, ?ARRAY -> ctgUserbaseError
    public static function init(string|int $type, ?string $msg = null, ?array $data = null): static;

    // :: STRING|INT -> INT|STRING|NULL
    // Bidirectional lookup — name to code, code to name, null when unknown
    public static function lookup(string|int $key): int|string|null;
}
```

### `CTG\Userbase\Interfaces` — the thirteen contracts

```php
namespace CTG\Userbase\Interfaces;

interface Clock {
    // :: VOID -> INT
    public function now(): int;
}

interface RandomSource {
    // :: INT -> STRING
    public function bytes(int $count): string;
}

interface PasswordHasher {
    // :: STRING -> STRING
    public function hash(string $plaintext): string;
    // :: STRING, STRING -> BOOL
    public function verify(string $plaintext, string $hash): bool;
    // :: VOID -> STRING
    public function dummyHash(): string;
}

interface SecretCipher {
    // :: STRING -> STRING
    public function encrypt(string $plaintext): string;
    // :: STRING -> STRING
    public function decrypt(string $ciphertext): string;
}

interface Mailer {
    /* Constants — the closed event set, verbatim from Mail Events */
    public const EMAIL_VERIFICATION              = 'EMAIL_VERIFICATION';
    public const EMAIL_ALREADY_REGISTERED_NOTICE = 'EMAIL_ALREADY_REGISTERED_NOTICE';
    public const PASSWORD_RESET_LINK             = 'PASSWORD_RESET_LINK';
    public const PASSWORD_RESET_COMPLETED        = 'PASSWORD_RESET_COMPLETED';
    public const PASSWORD_CHANGED                = 'PASSWORD_CHANGED';
    public const MFA_ENABLED                     = 'MFA_ENABLED';
    public const MFA_DISABLED                    = 'MFA_DISABLED';
    public const RECOVERY_CODE_USED              = 'RECOVERY_CODE_USED';
    public const NEW_DEVICE_LOGIN                = 'NEW_DEVICE_LOGIN';
    public const REFRESH_REUSE_DETECTED          = 'REFRESH_REUSE_DETECTED';
    public const EMAIL_CHANGE_VERIFY             = 'EMAIL_CHANGE_VERIFY';
    public const EMAIL_CHANGE_NOTICE             = 'EMAIL_CHANGE_NOTICE';
    public const EMAIL_CHANGE_REVERTED           = 'EMAIL_CHANGE_REVERTED';

    public const EVENTS = [
        self::EMAIL_VERIFICATION, self::EMAIL_ALREADY_REGISTERED_NOTICE,
        self::PASSWORD_RESET_LINK, self::PASSWORD_RESET_COMPLETED,
        self::PASSWORD_CHANGED, self::MFA_ENABLED, self::MFA_DISABLED,
        self::RECOVERY_CODE_USED, self::NEW_DEVICE_LOGIN,
        self::REFRESH_REUSE_DETECTED, self::EMAIL_CHANGE_VERIFY,
        self::EMAIL_CHANGE_NOTICE, self::EMAIL_CHANGE_REVERTED,
    ];

    // :: STRING, STRING, ARRAY<STRING,MIXED> -> VOID
    // NOTE: $event is one of the thirteen constants above — the set is
    //       closed; $data keys are the design doc's verbatim snake_case
    public function send(string $event, string $recipient, array $data): void;
}

interface UserStorage {
    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array;
    // :: STRING -> ARRAY|NULL
    public function findByEmail(string $email): ?array;
    // :: ARRAY -> STRING
    public function insert(array $record): string;
    // :: STRING, ARRAY<STRING,MIXED> -> VOID
    public function update(string $id, array $fields): void;
    // :: INT, INT -> [ARRAY]
    public function list(int $limit, int $offset): array;
    // :: STRING -> VOID
    public function delete(string $id): void;
    // :: STRING -> BOOL
    public function existsWithRole(string $roleName): bool;
    // :: STRING -> INT
    // Strip a role name from every user holding it, atomically; returns
    // the number of user records changed
    public function removeRoleFromAll(string $roleName): int;
}

interface RoleStorage {
    // :: STRING -> ARRAY|NULL
    public function findByName(string $name): ?array;
    // :: VOID -> [ARRAY]
    public function list(): array;
    // :: ARRAY -> VOID
    public function insert(array $record): void;
    // :: STRING, [STRING] -> VOID
    public function update(string $name, array $permissions): void;
    // :: STRING -> VOID
    public function delete(string $name): void;
}

interface PermissionStorage {
    // :: STRING -> ARRAY|NULL
    public function findByName(string $name): ?array;
    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array;
    // :: VOID -> [ARRAY]
    public function list(): array;
    // :: ARRAY -> VOID
    public function insert(array $record): void;
    // :: STRING, STRING -> VOID
    public function rename(string $id, string $newName): void;
    // :: STRING -> VOID
    public function delete(string $id): void;
    // :: STRING, STRING -> INT
    public function renameInRoles(string $oldName, string $newName): int;
    // :: STRING -> INT
    public function removeFromRoles(string $name): int;
}

interface RefreshTokenStorage {
    // :: ARRAY -> STRING
    public function insert(array $record): string;
    // :: STRING -> ARRAY|NULL
    public function findByHash(string $tokenHash): ?array;
    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array;
    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void;
    // :: STRING, INT, ?STRING -> VOID
    public function revoke(string $id, int $at, ?string $replacedById = null): void;
    // :: STRING, INT -> [ARRAY]
    public function listActiveByUser(string $userId, int $now): array;
    // :: STRING, INT -> INT
    public function revokeChain(string $id, int $at): int;
    // :: STRING, INT, ?STRING -> INT
    public function revokeAllForUser(string $userId, int $at, ?string $exceptId = null): int;
}

interface OneTimeTokenStorage {
    // :: ARRAY -> STRING
    public function insert(array $record): string;
    // :: STRING, STRING -> ARRAY|NULL
    public function findByHash(string $purpose, string $tokenHash): ?array;
    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void;
    // :: STRING, STRING, INT -> INT
    public function invalidateAllForUser(string $userId, string $purpose, int $at): int;
}

interface RecoveryCodeStorage {
    // :: STRING, [STRING] -> VOID
    public function replaceAllForUser(string $userId, array $codeHashes): void;
    // :: STRING, STRING -> ARRAY|NULL
    // NOTE: returns the record whether or not it has been used — the
    // distinction between "never issued" and "already spent" depends on it
    public function findByHash(string $userId, string $codeHash): ?array;
    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void;
    // :: STRING -> INT
    public function countUnused(string $userId): int;
    // :: STRING -> INT
    public function deleteAllForUser(string $userId): int;
}

interface LoginAttemptStorage {
    // :: STRING, ?STRING, BOOL, INT -> VOID
    public function record(string $identifier, ?string $ip, bool $success, int $at): void;
    // :: STRING, INT -> INT
    public function countFailuresSince(string $identifier, int $since): int;
    // :: STRING -> INT|NULL
    public function lastAttemptAt(string $identifier): ?int;
}

interface UsedJtiStorage {
    // :: STRING -> ARRAY|NULL
    public function find(string $jti): ?array;
    // :: ARRAY -> VOID
    public function insert(array $record): void;
    // :: STRING, INT -> VOID
    public function markConsumed(string $jti, int $at): void;
    // :: STRING -> INT
    public function incrementFailure(string $jti): int;
}
```

#### Mail event names and payloads

The event set is closed, so the thirteen names are constants on the
`Mailer` interface and **no dispatch site writes a string literal**. A
mailer implementation switches on `Mailer::EMAIL_VERIFICATION` rather
than on `'EMAIL_VERIFICATION'`, and a conformance case that asserts the
recording mailer saw a given event names the constant too — which is
what makes a typo a fatal error at parse time instead of a notification
that silently never arrives.

`$data` keys are the design doc's Mail Events column **verbatim, in
snake_case**, with no additions and no renames: `token`, `expires_at`,
`attempted_at`, `ip`, `mfa_required`, `completed_at`, `changed_at`,
`enabled_at`, `disabled_at`, `used_at`, `remaining`, `user_agent`, `at`,
`revoked_count`, `new_email`, `revert_token`. Timestamp-valued keys are
`int`, per [JC-10](#language-specific-decisions).

### `CTG\Userbase\Services` — core services

```php
namespace CTG\Userbase\Services;

class CTGJwtService
{
    /* Constants */
    public const RESERVED_CLAIMS = ['iss','aud','sub','permissions','scope','iat','exp','jti'];
    public const SCOPES = ['full', 'mfa_pending'];

    // The value `JWT::$leeway` is set to for the duration of a decode
    // call, so the engine's own exp/nbf/iat comparisons can never fire
    // and this service's ordered checks are the only ones that decide.
    // NOTE: not a policy value — the configured leeway_seconds is what
    //       steps 8 and 9 of verify() apply.
    public const ENGINE_LEEWAY = 315360000;   // 10 years, in seconds

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: algorithm, keyring, active_key_id, issuer, audience,
    //           leeway_seconds, clock, random
    // NOTE: validates eagerly; throws SIGNING_KEY_INVALID / INVALID_ARGUMENT
    public function __construct(array $config);

    // :: STRING, [STRING], STRING, INT, ?ARRAY -> {token:STRING, claims:ARRAY}
    public function issue(string $subject, array $permissions, string $scope, int $ttlSeconds, ?array $extraClaims = null): array;

    // :: STRING, ?STRING -> ARRAY
    public function verify(string $token, ?string $requiredScope = null): array;

    // :: VOID -> STRING
    public function activeKeyId(): string;

    // Static Factory Method :: ARRAY -> ctgJwtService
    public static function init(array $config): static;
}

class CTGTotpService
{
    public const DIGITS = [6, 7, 8];
    public const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: totp_digits, totp_period, totp_algorithm, totp_window,
    //           totp_issuer_label, clock, random
    public function __construct(array $config);

    // :: VOID -> STRING
    public function generateSecret(): string;

    // :: STRING, STRING -> STRING
    public function provisioningUri(string $secret, string $accountLabel): string;

    // :: STRING, STRING, ?INT -> {valid:BOOL, time_step:INT}
    public function verify(string $secret, string $code, ?int $lastAcceptedStep = null): array;

    public static function init(array $config): static;
}

class CTGPermissionService
{
    public const ADMIN_PERMISSIONS = [
        'users:read','users:create','users:update','users:delete',
        'roles:read','roles:create','roles:update','roles:delete',
        'permissions:read','permissions:create','permissions:update','permissions:delete',
    ];
    public const USER_PERMISSIONS = [
        'profile:read','profile:update','password:change',
        'email:change','mfa:manage','sessions:manage',
    ];
    public const RESERVED_ROLES = ['admin', 'user'];

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: roles (RoleStorage), permissions (PermissionStorage)
    public function __construct(array $config);

    // :: [STRING] -> [STRING]
    public function resolvePermissions(array $roleNames): array;

    // :: ARRAY, STRING -> BOOL
    public function hasPermission(array $claims, string $permission): bool;

    // :: ARRAY, [STRING] -> BOOL
    public function mayGrant(array $actor, array $permissions): bool;

    // :: ARRAY, STRING -> BOOL
    public function mayDelegateRole(array $actor, string $roleName): bool;

    // :: STRING -> BOOL
    public function isRegistered(string $permission): bool;

    // :: STRING -> [STRING]|NULL
    public function reservedPermissions(string $roleName): ?array;

    public static function init(array $config): static;
}

class CTGRecoveryCodeService
{
    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: recovery_code_count, recovery_code_bytes,
    //           recovery_codes (RecoveryCodeStorage), clock, random
    public function __construct(array $config);

    // :: VOID -> {codes:[STRING], hashes:[STRING]}
    public function generate(): array;

    // :: STRING -> STRING
    public function normalize(string $code): string;

    // :: STRING, STRING -> ARRAY
    public function redeem(string $userId, string $submittedCode): array;

    public static function init(array $config): static;
}

class CTGTokenLifecycle
{
    public const ONE_TIME_PURPOSES = [
        'email_verify', 'password_reset', 'email_change', 'email_change_revert',
    ];
    public const DEFAULT_ONE_TIME_TTL = [
        'email_verify' => 86400, 'password_reset' => 1800,
        'email_change' => 86400, 'email_change_revert' => 604800,
    ];

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: refresh_ttl, one_time_ttl, opaque_token_bytes,
    //           mfa_max_failures, refresh_tokens, one_time_tokens,
    //           used_jtis, clock, random
    public function __construct(array $config);

    // :: STRING, {ip:?STRING, user_agent:?STRING} -> {token:STRING, record:ARRAY}
    public function issueRefreshToken(string $userId, array $device): array;

    // :: STRING, {ip:?STRING, user_agent:?STRING} -> {token:STRING, record:ARRAY, previous:ARRAY}
    public function rotateRefreshToken(string $presentedToken, array $device): array;

    // :: STRING -> VOID
    public function revokeRefreshToken(string $recordId): void;

    // :: STRING -> INT
    public function revokeChain(string $recordId): int;

    // :: STRING, ?STRING -> INT
    public function revokeAllForUser(string $userId, ?string $exceptId = null): int;

    // :: STRING, STRING, ?ARRAY -> {token:STRING, record:ARRAY}
    public function issueOneTimeToken(string $userId, string $purpose, ?array $payload = null): array;

    // :: STRING, STRING -> ARRAY
    public function resolveOneTimeToken(string $token, string $purpose): array;

    // :: STRING, STRING -> ARRAY
    public function consumeOneTimeToken(string $token, string $purpose): array;

    // :: STRING, STRING, STRING, INT -> VOID
    public function claimJti(string $jti, string $purpose, string $userId, int $expiresAt): void;

    // :: STRING, STRING, STRING, INT -> INT
    public function recordJtiFailure(string $jti, string $purpose, string $userId, int $expiresAt): int;

    public static function init(array $config): static;
}
```

### `CTG\Userbase\Services\CTGAuthOperations` — the Auth Flows table

```php
namespace CTG\Userbase\Services;

class CTGAuthOperations
{
    public const STATUSES = ['pending', 'active', 'locked'];
    public const PASSWORD_MAX_CEILING = 256;

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes the shared configuration map plus every contract and service
    // NOTE: validates eagerly; throws INVALID_ARGUMENT naming what is absent
    public function __construct(array $config);

    /* Attempt policy */

    // :: STRING -> VOID
    public function checkAttempt(string $identifier): void;

    /* Session construction */

    // :: ARRAY, {ip:?STRING, user_agent:?STRING} -> sessionState
    public function startSession(array $user, array $device): array;

    // :: ARRAY, {plaintext:STRING, record:ARRAY} -> sessionState
    public function renewSession(array $user, array $refreshToken): array;

    /* Authentication lifecycle — no permission required */

    // :: {email:STRING, password:STRING, name?:?STRING, ip:?STRING} -> {status:STRING}
    public function register(array $input): array;

    // :: {token:STRING} -> profile
    public function verifyEmail(array $input): array;

    // :: {email:STRING, password:STRING, ip:?STRING, user_agent?:?STRING} -> loginResult
    public function login(array $input): array;

    // :: {mfa_token:STRING, code?:STRING, recovery_code?:STRING, ip:?STRING, user_agent?:?STRING} -> authenticated
    public function mfaVerify(array $input): array;

    // :: {refresh_token:STRING, ip:?STRING, user_agent?:?STRING} -> authenticated
    public function refresh(array $input): array;

    // :: {refresh_token:STRING} -> {status:STRING}
    public function logout(array $input): array;

    // :: {email:STRING, ip:?STRING} -> {status:STRING}
    public function forgotPassword(array $input): array;

    // :: {token:STRING, new_password:STRING, code?:STRING, recovery_code?:STRING, ip:?STRING} -> {status:STRING}
    public function resetPassword(array $input): array;

    /* Email-token operations — no permission required */

    // :: {token:STRING, current_refresh_token?:STRING} -> profile
    public function confirmEmailChange(array $input): array;

    // :: {token:STRING} -> {status:STRING}
    public function revertEmailChange(array $input): array;

    /* Self-service — each gated by one reserved `user` permission */

    // :: {actor:ARRAY} -> {provisioning_uri:STRING, secret:STRING}   [mfa:manage]
    public function mfaSetup(array $input): array;

    // :: {actor:ARRAY, code:STRING} -> {recovery_codes:[STRING]}     [mfa:manage]
    public function mfaConfirm(array $input): array;

    // :: {actor:ARRAY, password:STRING, code?:STRING, recovery_code?:STRING} -> profile   [mfa:manage]
    public function mfaDisable(array $input): array;

    // :: {actor:ARRAY, current_password:STRING, new_password:STRING, current_refresh_token?:STRING} -> {status:STRING}   [password:change]
    public function changePassword(array $input): array;

    // :: {actor:ARRAY, current_refresh_token?:STRING} -> [sessionSummary]   [sessions:manage]
    public function listSessions(array $input): array;

    // :: {actor:ARRAY, session_id:STRING} -> {status:STRING}          [sessions:manage]
    public function revokeSession(array $input): array;

    // :: {actor:ARRAY, current_refresh_token?:STRING} -> {status:STRING, count:INT}   [sessions:manage]
    public function revokeOtherSessions(array $input): array;

    // :: {actor:ARRAY, new_email:STRING, password:STRING, code?:STRING, recovery_code?:STRING} -> {status:STRING}   [email:change]
    public function requestEmailChange(array $input): array;

    // :: {actor:ARRAY} -> profile                                     [profile:read]
    public function getProfile(array $input): array;

    // :: {actor:ARRAY, name?:?STRING} -> profile                      [profile:update]
    public function updateProfile(array $input): array;

    public static function init(array $config): static;
}
```

### `CTG\Userbase\Services\CTGAdminOperations` — the Administration Flows table

```php
namespace CTG\Userbase\Services;

class CTGAdminOperations
{
    public const ADMIN_LIST_DEFAULT_LIMIT = 50;
    public const ADMIN_LIST_MAX_LIMIT = 200;

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes the same shared configuration map as CTGAuthOperations,
    // plus the bound CTGAuthOperations instance
    public function __construct(array $config);

    // :: {secret:STRING, email:STRING, password:STRING, ip:?STRING} -> profile   [secret-gated]
    public function bootstrapAdmin(array $input): array;

    // :: {actor:ARRAY, limit?:INT, offset?:INT} -> [profile]          [users:read]
    public function adminListUsers(array $input): array;

    // :: {actor:ARRAY, user_id:STRING} -> profile                     [users:read]
    public function adminGetUser(array $input): array;

    // :: {actor:ARRAY, email:STRING, password:STRING, name?:?STRING, roles?:[STRING], status?:STRING, email_verified?:BOOL} -> profile   [users:create]
    public function adminCreateUser(array $input): array;

    // :: {actor:ARRAY, user_id:STRING, name?:?STRING, status?:STRING, roles?:[STRING]} -> profile   [users:update]
    public function adminUpdateUser(array $input): array;

    // :: {actor:ARRAY, user_id:STRING} -> {status:STRING}             [users:delete]
    public function adminDeleteUser(array $input): array;

    // :: {actor:ARRAY} -> [roleEntry]                                 [roles:read]
    public function listRoles(array $input): array;

    // :: {actor:ARRAY, name:STRING, permissions:[STRING]} -> roleEntry   [roles:create]
    public function createRole(array $input): array;

    // :: {actor:ARRAY, name:STRING, permissions:[STRING]} -> roleEntry   [roles:update]
    public function updateRole(array $input): array;

    // :: {actor:ARRAY, name:STRING} -> {status:STRING}                [roles:delete]
    public function deleteRole(array $input): array;

    // :: {actor:ARRAY} -> [permissionEntry]                           [permissions:read]
    public function listPermissions(array $input): array;

    // :: {actor:ARRAY, name:STRING} -> permissionEntry                [permissions:create]
    public function createPermission(array $input): array;

    // :: {actor:ARRAY, name:STRING, new_name:STRING} -> permissionEntry  [permissions:update]
    public function updatePermission(array $input): array;

    // :: {actor:ARRAY, name:STRING} -> {status:STRING}                [permissions:delete]
    public function deletePermission(array $input): array;

    public static function init(array $config): static;
}
```

The split mirrors the design doc's two contract tables — Required — Auth
Flows (Core) and Required — Administration Flows (Core). Both classes
consume **one shared configuration map** and the same bound contracts;
see [Configuration Map](#configuration-map) and
[JC-16](#language-specific-decisions) for the one binding that crosses
between them.

### `CTG\Userbase\Util` — default implementations

> **These are instantiable classes implementing the `CTG\Userbase\Interfaces`
> contracts, constructed by the caller and passed into service
> constructors. They are never static helpers called from inside a
> service, and no service may reach for one directly. Per-run
> substitutability — the property every conformance case depends on —
> exists only because the service holds an interface it was handed, and
> a service that instantiated `CTGSystemClock` itself would be
> non-conforming.**

```php
namespace CTG\Userbase\Util;

use CTG\Userbase\Interfaces;

class CTGSystemClock implements Interfaces\Clock
{
    // :: VOID -> INT
    public function now(): int;                    // time()
    public static function init(array $config = []): static;
}

class CTGSystemRandom implements Interfaces\RandomSource
{
    // :: INT -> STRING
    public function bytes(int $count): string;     // random_bytes()
    public static function init(array $config = []): static;
}

class CTGPasswordHasher implements Interfaces\PasswordHasher
{
    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: random (RandomSource), algo?, options?
    // NOTE: computes the dummy hash once, at construction
    public function __construct(array $config);

    // :: STRING -> STRING
    public function hash(string $plaintext): string;
    // :: STRING, STRING -> BOOL
    public function verify(string $plaintext, string $hash): bool;
    // :: VOID -> STRING
    public function dummyHash(): string;
    // Static Factory Method :: ARRAY -> ctgPasswordHasher
    public static function init(array $config): static;
}

class CTGSodiumSecretCipher implements Interfaces\SecretCipher
{
    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: key (32 raw octets), random (RandomSource)
    public function __construct(array $config);

    // :: STRING -> STRING
    public function encrypt(string $plaintext): string;
    // :: STRING -> STRING
    // NOTE: throws on an authentication failure — never returns false
    public function decrypt(string $ciphertext): string;
    // Static Factory Method :: ARRAY -> ctgSodiumSecretCipher
    public static function init(array $config): static;
}
```

No default `Mailer` ships: SMTP transport, templating, and delivery are
out of scope (Scope Boundaries → Out of Scope). Binding a mailer is the
host application's job; `CTG\Userbase\Testing\CTGRecordingMailer` is the
conformance double.

### `CTG\Userbase\Storage` — CTGDB / MySQL implementations

Each takes `['db' => CTGDB, 'random' => RandomSource]` and implements the
matching contract. Schema in [MySQL Schema](#mysql-schema).

```php
namespace CTG\Userbase\Storage;

class CTGMysqlUserStorage           implements Interfaces\UserStorage { public function __construct(array $config); public static function init(array $config): static; /* contract methods */ }
class CTGMysqlRoleStorage           implements Interfaces\RoleStorage { /* … */ }
class CTGMysqlPermissionStorage     implements Interfaces\PermissionStorage { /* … */ }
class CTGMysqlRefreshTokenStorage   implements Interfaces\RefreshTokenStorage { /* … */ }
class CTGMysqlOneTimeTokenStorage   implements Interfaces\OneTimeTokenStorage { /* … */ }
class CTGMysqlRecoveryCodeStorage   implements Interfaces\RecoveryCodeStorage { /* … */ }
class CTGMysqlLoginAttemptStorage   implements Interfaces\LoginAttemptStorage { /* … */ }
class CTGMysqlUsedJtiStorage        implements Interfaces\UsedJtiStorage { /* … */ }
```

These are `Util`-class citizens in the same sense: instantiated by the
caller, passed in by interface, never reached for from inside a service.

### `CTG\Userbase\Endpoints` — endpoint layer

```php
namespace CTG\Userbase\Endpoints;

use CTG\ApiServer\CTGEndpoint;
use CTG\ApiServer\CTGResponse;
use CTG\ApiServer\CTGRequest;
use CTG\ApiServer\CTGValidator;
use CTG\Userbase\CTGUserbaseError;

// All-static; never instantiated, so no constructor and no init
class CTGUserbaseCookie
{
    public const NAME = 'refresh_token';
    public const PATH = '/auth/refresh';

    // :: STRING, INT -> STRING
    // Complete Set-Cookie header value with HttpOnly, Secure,
    // SameSite=Strict, Path, and Max-Age
    public static function refreshCookie(string $token, int $maxAgeSeconds): string;

    // :: VOID -> STRING
    // Same construction, empty value, Max-Age=0
    public static function clearRefreshCookie(): string;

    // :: ?STRING -> STRING|NULL
    public static function readRefreshCookie(?string $cookieHeaderValue): ?string;
}

class CTGUserbaseHttp
{
    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: auth_operations (CTGAuthOperations),
    //           admin_operations (CTGAdminOperations),
    //           jwt (CTGJwtService),
    //           clock (Interfaces\Clock),
    //           expose_error_details (BOOL, default false)
    public function __construct(array $config);

    // :: VOID -> ctgAuthOperations
    public function auth(): CTGAuthOperations;

    // :: VOID -> ctgAdminOperations
    public function admin(): CTGAdminOperations;

    // :: VOID -> INT
    // Current time from the bound Clock — the endpoint layer's only
    // time source, used for the cookie's Max-Age computation
    // NOTE: never time() — Release Gate 1 confines the platform clock
    //       to CTG\Userbase\Util
    public function now(): int;

    // :: ctgUserbaseError, ?BOOL -> {status:INT, envelope:ARRAY|STRING}
    // Pure mapping — the design doc's toHttpError
    public function toHttpError(CTGUserbaseError $e, ?bool $expose = null): array;

    // :: STRING -> (STRING -> ARRAY)
    // Builds the onAuth verifier for one required scope
    public function verifier(string $requiredScope): callable;

    // :: MIXED, INT, ARRAY<STRING,STRING> -> ctgResponse
    public function success(mixed $result, int $status = 200, array $headers = []): CTGResponse;

    // :: ARRAY<STRING,STRING> -> ctgResponse
    public function noContent(array $headers = []): CTGResponse;

    // :: ctgUserbaseError, ARRAY<STRING,STRING> -> VOID
    // WARNING: terminates the request — see Failure Emission
    public function failure(CTGUserbaseError $e, array $headers = []): never;

    // :: ctgRequest -> ARRAY
    // { ip, user_agent } for the current request
    public static function device(CTGRequest $request): array;

    // :: VOID -> STRING|NULL
    public static function clientIp(): ?string;

    public static function init(array $config): static;
}

// Inherits CTGEndpoint::init(array): static — which returns
// new static($config) and therefore constructs this subclass
class CTGUserbaseEndpoint extends CTGEndpoint
{
    // :: VOID -> STRING
    // Overridden so any non-empty body whose media type is not
    // application/json is rejected 400 before any parameter is read
    protected function _getContentType(): string;
}

// All-static; never instantiated, so no constructor and no init
class CTGUserbaseValidators
{
    // :: VOID -> ctgValidator
    // Normalizes (trim + lowercase) then applies the email rule
    public static function email(): CTGValidator;

    // :: VOID -> ctgValidator
    // Any string, the empty string included — the core owns the error
    public static function opaque(): CTGValidator;

    // :: INT -> ctgValidator
    // Whitespace stripped, then exactly $digits decimal digits
    public static function totpCode(int $digits): CTGValidator;

    // :: VOID -> ctgValidator
    public static function roleName(): CTGValidator;

    // :: VOID -> ctgValidator
    // A list whose every entry satisfies the role name rule
    public static function roleNameList(): CTGValidator;

    // :: VOID -> ctgValidator
    public static function permissionString(): CTGValidator;

    // :: VOID -> ctgValidator
    // A list whose every entry satisfies the permission string rule
    public static function permissionStringList(): CTGValidator;

    // :: VOID -> ctgValidator
    // Exact-match allowlist of pending | active | locked
    public static function status(): CTGValidator;

    // :: VOID -> ctgValidator
    public static function flag(): CTGValidator;

    // :: VOID -> ctgValidator
    // NOTE: does not clamp — limit and offset clamping belongs to
    //       adminListUsers, per the design doc
    public static function count(): CTGValidator;
}
```

### `CTG\Userbase\Testing` — conformance doubles

```php
namespace CTG\Userbase\Testing;

class CTGFixedClock        implements Interfaces\Clock          { public function set(int $now): static; public function advance(int $seconds): static; }
class CTGScriptedRandom    implements Interfaces\RandomSource   { public function script(string $octets): static; }
class CTGCountingHasher    implements Interfaces\PasswordHasher { public function verifyCalls(): int; }
class CTGParityHasher      implements Interfaces\PasswordHasher { }
class CTGIdentityCipher    implements Interfaces\SecretCipher   { }
class CTGRecordingMailer   implements Interfaces\Mailer         { public function sent(): array; public function throwOnSend(bool $on): static; }
class CTGMemoryUserStorage         implements Interfaces\UserStorage {
    // :: STRING -> INT
    public function calls(string $method): int;
    // :: VOID -> [STRING]
    // Ids passed to update() or delete(), in call order, duplicates kept
    public function modifiedIds(): array;
}
class CTGMemoryRoleStorage         implements Interfaces\RoleStorage         { public function calls(string $method): int; }
class CTGMemoryPermissionStorage   implements Interfaces\PermissionStorage   { public function calls(string $method): int; }
class CTGMemoryRefreshTokenStorage implements Interfaces\RefreshTokenStorage { public function calls(string $method): int; }
class CTGMemoryOneTimeTokenStorage implements Interfaces\OneTimeTokenStorage { public function calls(string $method): int; }
class CTGMemoryRecoveryCodeStorage implements Interfaces\RecoveryCodeStorage { public function calls(string $method): int; }
class CTGMemoryLoginAttemptStorage implements Interfaces\LoginAttemptStorage { public function calls(string $method): int; }
class CTGMemoryUsedJtiStorage      implements Interfaces\UsedJtiStorage      { public function calls(string $method): int; }
```

Every double additionally exposes `throwOn(string $method): static`, so
the design doc's "storage double set to throw on any method" release
gates (Release Gates 7 and 8; Reserved Roles cases) are expressible.

### The recording surface

`calls(string $method): int` returns how many times that contract method
has been invoked on the double since it was constructed; an unrecorded
method name returns `0`. It is on **every** memory double, uniformly, so
a case never has to ask which doubles happen to count.
`CTGMemoryUserStorage` adds `modifiedIds(): array`, the ids passed to
`update()` or `delete()` in call order.

These exist because three conformance assertions are about **how many
times** something was touched, not about the value that came back, and
are otherwise inexpressible:

| Assertion | Expressed as |
|-----------|--------------|
| `redeem` resolves a code in a **single** lookup — the whole reason `findUnusedByHash` was dropped | `$recoveryCodes->calls('findByHash') === 1` |
| `deleteRole` strips the name via **one** atomic operation, not a scan | `$users->calls('removeRoleFromAll') === 1` and `$users->calls('list') === 0` |
| Non-holders are **never written** by a role-deletion cascade | `$users->modifiedIds()` contains no non-holder id |

The same surface covers the design doc's several "assert that `update` is
never called" cases — the unknown-stored-status and zero-roles families —
which currently need a bespoke double per case.

---

## Pinned Dependencies

The CTG zero-dependency rule is suspended for exactly two packages,
because the design doc **mandates delegation**: "A conforming
implementation must not implement these protocols itself"
(Core Concepts 2; Not Part of the API — "Own JWT encoder/decoder", "Own
HOTP/TOTP algorithm"; Adaptation Notes).

| Dependency | Constraint | Why | Design-doc authority |
|-----------|-----------|-----|----------------------|
| `firebase/php-jwt` | `^6.10` | RFC 7519 signing/verification | Adaptation Notes → JWT engine |
| `spomky-labs/otphp` | `^11.3` | RFC 6238/4226 code derivation | Adaptation Notes → TOTP engine |
| `ext-sodium` | bundled | `SecretCipher` AEAD | Adaptation Notes → Storage (the cipher is a contract) |
| `ext-json`, `ext-mbstring`, `ext-pdo` | bundled | envelopes, code-point counting, storage | — |
| `ctg/php-db` | `^2.0` (path/lib) | `CTGDB` storage implementations | binding decision, this spec |
| `ctg/php-api-server` | `^1.0` (path/lib) | endpoint layer | binding decision, this spec |
| `ctg/php-test` | `^2.2` dev | conformance + staging suites | CTG standard |

**Nothing else.** No PSR interfaces, no UUID package, no mail library, no
framework.

### composer.json

Package name follows the sibling convention (`ctg/php-db`,
`ctg/php-api-server`):

```json
{
    "name": "ctg/php-userbase",
    "version": "1.0.0",
    "description": "JWT access tokens, rotating refresh tokens, TOTP MFA, and permission-based authorization",
    "type": "library",
    "license": "MIT",
    "autoload": {
        "psr-4": {
            "CTG\\Userbase\\": "src/",
            "CTG\\Test\\": "lib/ctg-php-test/src/",
            "CTG\\DB\\": "lib/ctg-php-db/src/",
            "CTG\\ApiServer\\": "lib/ctg-php-api-server/src/"
        }
    },
    "require": {
        "php": ">=8.2",
        "ext-json": "*",
        "ext-mbstring": "*",
        "ext-pdo": "*",
        "ext-sodium": "*",
        "firebase/php-jwt": "^6.10",
        "spomky-labs/otphp": "^11.3"
    }
}
```

Sibling CTG libraries are vendored under `lib/` and mapped by PSR-4, the
same arrangement `ctg-php-db` and `ctg-php-api-server` already use for
`ctg-php-test`. `>=8.2` rather than 8.4: the staging image is PHP 8.3
(`ctg-php-api-server/staging/.env`), and no 8.4-only feature is required
by anything in this spec. See [JC-1](#language-specific-decisions).

### File structure

```
ctg-php-userbase/
├── composer.json
├── docs/
│   └── spec.md
├── src/
│   ├── CTGUserbaseError.php
│   ├── Interfaces/      (13 interfaces, one file each)
│   ├── Services/        (CTGJwtService, CTGTotpService,
│   │                     CTGPermissionService, CTGRecoveryCodeService,
│   │                     CTGTokenLifecycle, CTGAuthOperations,
│   │                     CTGAdminOperations)
│   ├── Util/            (CTGSystemClock, CTGSystemRandom,
│   │                     CTGPasswordHasher, CTGSodiumSecretCipher)
│   ├── Storage/         (8 CTGMysql*Storage)
│   ├── Endpoints/       (CTGUserbaseCookie, CTGUserbaseHttp,
│   │                     CTGUserbaseEndpoint, CTGUserbaseValidators)
│   └── Testing/         (14 doubles)
├── schema/
│   └── mysql.sql
├── endpoints/           (25 endpoint scripts — see Endpoint File Layout)
├── tests/               (conformance pipelines)
├── staging/             (gitignored; MySQL container fixture)
└── lib/                 (vendored CTG siblings)
```

---

## Data Shapes as PHP Arrays

Every structure in the design doc's Data Shapes section is a **PHP
associative array with exactly the keys the doc names, in snake_case**.
No value objects, no DTO classes. Rationale and traceability:
[JC-2](#language-specific-decisions).

Type mapping, applied uniformly:

| Design-doc type | PHP type | Notes |
|-----------------|----------|-------|
| `timestamp` | `int` | whole seconds since the epoch; never `DateTimeImmutable` |
| `string` | `string` | |
| `hex` | `string` | 64 lowercase hex characters for every SHA-256 |
| `bytes` | `string` | raw octet string, never an array of ints |
| `bool` | `bool` | |
| `int` | `int` | |
| `[string]` | `array<int,string>` | list, sequential integer keys, order significant |
| `map` | `array<string,mixed>` | |
| `X or null` | `?X` | key is always **present**, value may be `null` |

"Key always present" is normative for records that come back from
storage: an operation reads `$user['pending_email']` without an isset
guard, and a storage class that omits the key is non-conforming.
Optional **input** map keys (`name?`, `code?`) are genuinely absent when
not supplied, and are read with `array_key_exists`.

Shapes, verbatim in key order from Data Shapes:

```php
$userRecord = [
    'id' => string, 'email' => string, 'password_hash' => string,
    'name' => ?string, 'roles' => array<int,string>, 'status' => string,
    'email_verified_at' => ?int, 'totp_secret_enc' => ?string,
    'totp_enabled' => bool, 'totp_last_step' => ?int,
    'pending_email' => ?string, 'created_at' => int, 'updated_at' => int,
];
$refreshTokenRecord = [
    'id','user_id','token_hash','expires_at','revoked_at','replaced_by_id',
    'parent_id','user_agent','ip','created_at','last_used_at',
];
$oneTimeTokenRecord = ['id','user_id','purpose','token_hash','payload','expires_at','used_at','created_at'];
$recoveryCodeRecord = ['id','user_id','code_hash','used_at','created_at'];
$loginAttemptRecord = ['identifier','ip','success','created_at'];
$usedJtiRecord      = ['jti','purpose','user_id','failure_count','consumed_at','expires_at'];
$roleRecord         = ['name','permissions','created_at','updated_at'];
$permissionRecord   = ['id','name','created_at','updated_at'];

$claims       = ['iss','aud','sub','permissions','scope','iat','exp','jti'];
$sessionState = ['access_token','access_expires_at','refresh_token','refresh_expires_at'];
$authenticated= ['user' => $profile, 'state' => $sessionState];
$profile      = ['id','email','name','roles','totp_enabled','email_verified'];
$sessionSummary = ['id','ip','user_agent','created_at','last_used_at','current'];
$roleEntry      = ['name','permissions','reserved'];
$permissionEntry= ['id','name','reserved'];
```

`Login result` is the one discriminated union
(Data Shapes → `mfa_required` Is a Discriminant):

```php
// challenge branch — exactly these three keys
['mfa_required' => true,  'mfa_token' => string, 'mfa_expires_at' => int]
// completed branch — exactly these three keys
['mfa_required' => false, 'user' => $profile, 'state' => $sessionState]
```

`mfaVerify` and `refresh` return `$authenticated` and carry **no**
`mfa_required` key at all.

Lists returned by the library (`permissions`, `roles`, `[profile]`) are
always re-indexed with `array_values` before returning, so a JSON encode
never turns a filtered list into an object.

---

## Configuration Map

One PHP associative array, keys exactly as the design doc's Configuration
section names them. Nothing is read from the environment by the library.
`CTGAuthOperations` and `CTGAdminOperations` consume the **same map** —
one deployment configuration, validated identically by both constructors,
so a value can never mean two things ([JC-17](#language-specific-decisions)).

| Key | PHP type | Default | Validated at construction by |
|-----|----------|---------|------------------------------|
| `issuer` | `string` | required | Jwt, operations (non-empty) |
| `audience` | `string` | required | Jwt, operations (non-empty) |
| `algorithm` | `string` | `'HS256'` | Jwt (must be `HS256`) |
| `keyring` | `array<string,string>` | required | Jwt (non-empty; each secret ≥ 32 octets) |
| `active_key_id` | `string` | required | Jwt (must be a keyring key) |
| `leeway_seconds` | `int` | `30` | Jwt, operations (≥ 0) |
| `access_ttl` | `int` | `900` | operations (> 0) |
| `mfa_pending_ttl` | `int` | `300` | operations (> 0) |
| `refresh_ttl` | `int` | `1209600` | TokenLifecycle (> 0) |
| `one_time_ttl` | `array<string,int>` | per Purpose Values | TokenLifecycle |
| `totp_digits` | `int` | `6` | Totp (6, 7, or 8) |
| `totp_period` | `int` | `30` | Totp (> 0) |
| `totp_algorithm` | `string` | `'SHA1'` | Totp (SHA1/SHA256/SHA512) |
| `totp_window` | `int` | `1` | Totp (≥ 0) |
| `totp_issuer_label` | `string` | required | Totp (non-empty) |
| `recovery_code_count` | `int` | `10` | RecoveryCodes (> 0) |
| `recovery_code_bytes` | `int` | `8` | RecoveryCodes (≥ 4) |
| `opaque_token_bytes` | `int` | `32` | TokenLifecycle (≥ 16) |
| `password_min_length` | `int` | `12` | operations (> 0, ≤ 256) |
| `password_max_length` | `int` | `256` | operations (clamped to 256, never rejected) |
| `password_require_uppercase` | `bool` | `false` | operations |
| `password_require_lowercase` | `bool` | `false` | operations |
| `password_require_digit` | `bool` | `false` | operations |
| `password_require_special` | `bool` | `false` | operations |
| `mfa_max_failures` | `int` | `5` | TokenLifecycle (> 0) |
| `attempt_window_seconds` | `int` | `3600` | operations (> 0) |
| `attempt_free_failures` | `int` | `3` | operations (≥ 0) |
| `attempt_retry_delay` | `int` | `900` | operations (> 0) |
| `bootstrap_secret_hash` | `?string` | `null` | operations (64 lowercase hex when non-null) |
| `expose_error_details` | `bool` | `false` | endpoint layer only |

`one_time_ttl` validation (TokenLifecycle → Construction): each of the
four one-time purposes gets a positive int, absent keys are filled from
`CTGTokenLifecycle::DEFAULT_ONE_TIME_TTL`, and **any** other key —
including `mfa_pending` — throws `INVALID_ARGUMENT`.

### Contract and service bindings

Contracts and collaborating services are entries in the same map, typed
by interface. This is the design doc's "constructor-injected instance"
option under Ports → binding requirement.

| Key | Type | Consumed by |
|-----|------|-------------|
| `clock` | `Interfaces\Clock` | both |
| `random` | `Interfaces\RandomSource` | both |
| `hasher` | `Interfaces\PasswordHasher` | both |
| `cipher` | `Interfaces\SecretCipher` | `CTGAuthOperations` |
| `mailer` | `Interfaces\Mailer` | both |
| `users`, `roles`, `permissions`, `refresh_tokens`, `one_time_tokens`, `recovery_codes`, `login_attempts`, `used_jtis` | the eight storage contracts | both |
| `jwt`, `totp`, `permission_service`, `recovery`, `token_lifecycle` | the five core services | both |
| `auth_operations` | `CTGAuthOperations` | `CTGAdminOperations` only |

Each constructor checks the bindings **it** consumes with `instanceof`
and throws `INVALID_ARGUMENT` **naming the absent binding** in `msg`
(Eager Construction Validation: "Auth flows with any port unbound —
`INVALID_ARGUMENT` naming the missing binding").

---

## Operation Mapping

Design-doc operation → PHP method. Names are carried across unchanged
except where a row says otherwise.

### Jwt Service → `Services\CTGJwtService`

| Design doc | PHP | Adaptation |
|-----------|-----|-----------|
| `Jwt(config)` | `__construct(array $config)` | class named `CTGJwtService` (CTG class-prefix convention) |
| `init(config)` | `static init(array): static` | |
| `issue(subject, permissions, scope, ttl_seconds, extra_claims?)` | `issue(string, array, string, int, ?array): array` | returns `['token'=>string,'claims'=>array]` |
| `verify(token, required_scope)` | `verify(string, ?string): array` | `required_scope` nullable — the doc's step 10 says "if supplied" |
| `activeKeyId()` | `activeKeyId(): string` | |

### Totp Service → `Services\CTGTotpService`

| Design doc | PHP | Adaptation |
|-----------|-----|-----------|
| `Totp(config)` / `init` | `__construct` / `init` | |
| `generateSecret()` | `generateSecret(): string` | |
| `provisioningUri(secret, account_label)` | `provisioningUri(string, string): string` | |
| `verify(secret, code, last_accepted_step?)` | `verify(string, string, ?int): array` | returns `['valid'=>true,'time_step'=>int]`; failure throws |

### Permission Service → `Services\CTGPermissionService`

| Design doc | PHP | Adaptation |
|-----------|-----|-----------|
| `Permissions(config)` / `init` | `__construct` / `init` | class named `CTGPermissionService` |
| `resolvePermissions(role_names)` | `resolvePermissions(array): array` | |
| `hasPermission(claims, permission)` | `hasPermission(array, string): bool` | |
| `mayGrant(actor, permissions)` | `mayGrant(array, array): bool` | |
| `mayDelegateRole(actor, role_name)` | `mayDelegateRole(array, string): bool` | |
| `isRegistered(permission)` | `isRegistered(string): bool` | |
| `reservedPermissions(role_name)` | `reservedPermissions(string): ?array` | returns a copy — `array` is a value type in PHP, so this is free |

### Recovery Code Service → `Services\CTGRecoveryCodeService`

| Design doc | PHP |
|-----------|-----|
| `RecoveryCodes(config)` / `init` | `__construct` / `init` |
| `generate()` | `generate(): array` — `['codes'=>[…],'hashes'=>[…]]` |
| `normalize(code)` | `normalize(string): string` |
| `redeem(user_id, submitted_code)` | `redeem(string, string): array` |

`redeem` follows the amended six-step form: one `findByHash` lookup,
`RECOVERY_CODE_INVALID` when the record is null,
`RECOVERY_CODE_ALREADY_USED` when its `used_at` is set, then `markUsed`.

### Token Lifecycle Service → `Services\CTGTokenLifecycle`

| Design doc | PHP |
|-----------|-----|
| `TokenLifecycle(config)` / `init` | `__construct` / `init` |
| `issueRefreshToken(user_id, device)` | `issueRefreshToken(string, array): array` |
| `rotateRefreshToken(presented_token, device)` | `rotateRefreshToken(string, array): array` |
| `revokeRefreshToken(record_id)` | `revokeRefreshToken(string): void` |
| `revokeChain(record_id)` | `revokeChain(string): int` |
| `revokeAllForUser(user_id, except_id?)` | `revokeAllForUser(string, ?string): int` |
| `issueOneTimeToken(user_id, purpose, payload?)` | `issueOneTimeToken(string, string, ?array): array` |
| `resolveOneTimeToken(token, purpose)` | `resolveOneTimeToken(string, string): array` |
| `consumeOneTimeToken(token, purpose)` | `consumeOneTimeToken(string, string): array` |
| `claimJti(jti, purpose, user_id, expires_at)` | `claimJti(string, string, string, int): void` |
| `recordJtiFailure(jti, purpose, user_id, expires_at)` | `recordJtiFailure(string, string, string, int): int` |

### Auth Flows → `Services\CTGAuthOperations`

All 23 Auth Flow operations map to the method of the identical
name, taking one `array $input` and returning `array` — **except**
`checkAttempt`, `startSession`, and `renewSession`, whose design-doc
signatures are positional and are kept positional:

| Design doc | PHP |
|-----------|-----|
| `checkAttempt(identifier)` | `checkAttempt(string $identifier): void` |
| `startSession(user, device)` | `startSession(array $user, array $device): array` |
| `renewSession(user, refresh_token)` | `renewSession(array $user, array $refreshToken): array` |
| every other flow, e.g. `login({…})` | `login(array $input): array` |

`logout` returns `array` (`['status' => 'logged_out']`), never `void`.
`revokeSession` returns `['status' => 'revoked']` even though its
endpoint answers 204 — the endpoint discards the body, the core does not
change shape.

### Administration Flows → `Services\CTGAdminOperations`

All 14 rows map to the method of the identical name, taking one
`array $input` and returning `array`. No name adaptations.

### Endpoint Layer

| Design doc | PHP |
|-----------|-----|
| `toHttpError(auth_error, expose?)` | `CTGUserbaseHttp::toHttpError(CTGUserbaseError, ?bool): array` |
| `refreshCookie(token, max_age_seconds)` | `CTGUserbaseCookie::refreshCookie(string, int): string` |
| `clearRefreshCookie()` | `CTGUserbaseCookie::clearRefreshCookie(): string` |
| `readRefreshCookie(cookie_header_value)` | `CTGUserbaseCookie::readRefreshCookie(?string): ?string` |
| Endpoint definitions | one script per row — [Endpoint File Layout](#endpoint-file-layout) |

---

## Error Types

`CTGUserbaseError::TYPES`, verbatim from the design doc's Error Types
table. Fifty-one entries; the codes are the contract.

```php
public const TYPES = [
    // 1xxx — JWT
    'TOKEN_MALFORMED'            => 1000,
    'TOKEN_SIGNATURE_INVALID'    => 1001,
    'TOKEN_ALGORITHM_MISMATCH'   => 1002,
    'TOKEN_KEY_UNKNOWN'          => 1003,
    'TOKEN_CLAIM_MISSING'        => 1004,
    'TOKEN_ISSUER_INVALID'       => 1005,
    'TOKEN_AUDIENCE_INVALID'     => 1006,
    'TOKEN_EXPIRED'              => 1007,
    'TOKEN_NOT_YET_VALID'        => 1008,
    'TOKEN_SCOPE_INVALID'        => 1009,
    'SIGNING_KEY_INVALID'        => 1010,
    // 2xxx — TOTP / MFA
    'TOTP_CODE_INVALID'          => 2000,
    'TOTP_CODE_REPLAYED'         => 2001,
    'TOTP_NOT_ENABLED'           => 2002,
    'TOTP_ALREADY_ENABLED'       => 2003,
    'TOTP_SETUP_NOT_STARTED'     => 2004,
    'RECOVERY_CODE_INVALID'      => 2005,
    'RECOVERY_CODE_ALREADY_USED' => 2006,
    'MFA_REQUIRED'               => 2007,
    'MFA_TOKEN_CONSUMED'         => 2008,
    'MFA_ATTEMPTS_EXCEEDED'      => 2009,
    // 3xxx — Token lifecycle
    'REFRESH_TOKEN_UNKNOWN'      => 3000,
    'REFRESH_TOKEN_EXPIRED'      => 3001,
    'REFRESH_TOKEN_REUSED'       => 3002,
    'RESET_TOKEN_UNKNOWN'        => 3003,
    'RESET_TOKEN_EXPIRED'        => 3004,
    'RESET_TOKEN_USED'           => 3005,
    'VERIFICATION_TOKEN_INVALID' => 3006,
    'VERIFICATION_TOKEN_EXPIRED' => 3007,
    'SESSION_NOT_FOUND'          => 3008,
    'SESSION_NOT_OWNED'          => 3009,
    // 4xxx — Flow / validation
    'INVALID_CREDENTIALS'        => 4000,
    'ACCOUNT_LOCKED'             => 4001,
    'ACCOUNT_PENDING'            => 4002,
    'EMAIL_INVALID'              => 4003,
    'PASSWORD_TOO_SHORT'         => 4004,
    'PASSWORD_TOO_LONG'          => 4005,
    'PASSWORD_POLICY_VIOLATION'  => 4006,
    'EMAIL_ALREADY_IN_USE'       => 4007,
    'USER_NOT_FOUND'             => 4008,
    'INVALID_ARGUMENT'           => 4009,
    'EMAIL_CHANGE_NOT_PENDING'   => 4010,
    // 5xxx — Attempt delay
    'TOO_MANY_ATTEMPTS'          => 5000,
    // 6xxx — Authorization / RBAC
    'PERMISSION_DENIED'          => 6000,
    'ROLE_NOT_FOUND'             => 6001,
    'ROLE_ALREADY_EXISTS'        => 6002,
    'ROLE_RESERVED'              => 6003,
    'ADMIN_EXISTS'               => 6004,
    'PERMISSION_NOT_FOUND'       => 6005,
    'PERMISSION_RESERVED'        => 6006,
    'PERMISSION_ALREADY_EXISTS'  => 6007,
];
```

`PASSWORD_BREACHED` and `REFRESH_TOKEN_REVOKED` **must not be added**
(Error Construction: those two absences are deliberate guards).

Construction rules (Error Structure):

- `new CTGUserbaseError('TOKEN_EXPIRED')` and `new CTGUserbaseError(1007)`
  produce identical objects.
- An unknown name or code throws `\InvalidArgumentException` at
  construction — PHP's native argument error, matching "raises the
  platform's native argument error immediately".
- `$msg` defaults to the type name when `null` is passed.
- `$data` is the design doc's `details` map. The property is named `data`
  per the CTG error convention; the **envelope key stays `details`**, set
  by `toHttpError`. `$data` is `null` when the type carries no details.
- The integer code goes to `parent::__construct($msg, $code)`, so
  `getCode()` returns it. `\Exception::$code` is not redeclared.
- `lookup()` returns `null` for an unrecognized key (`CTGDBError`
  precedent); it never throws.

Details payloads, per Error Structure:

| Type | `$data` | Populated by |
|------|---------|--------------|
| `TOO_MANY_ATTEMPTS` | `['retry_after' => int]` | `checkAttempt` step 4 |
| `PASSWORD_POLICY_VIOLATION` | `['failed' => string[]]` | the password policy, listing every enabled requirement that failed |
| `MFA_ATTEMPTS_EXCEEDED` | `['failures' => int]` | `recordJtiFailure` step 3 |
| `ROLE_NOT_FOUND` | `['name' => string]` | the first unknown role in the submitted list |
| `PERMISSION_NOT_FOUND` | `['name' => string]` | the first unregistered permission in the submitted list |
| `REFRESH_TOKEN_REUSED` | `['revoked_count' => int, 'user_id' => string]` | `rotateRefreshToken` step 2 — `revoked_count` from `revokeChain`'s return, `user_id` from the token record reuse was detected on |

Every other type carries `null`. `RECOVERY_CODE_INVALID` and
`RECOVERY_CODE_ALREADY_USED` are called out in the design doc as
explicitly detail-free.

`REFRESH_TOKEN_REUSED` is the one payload that is **read back** rather
than only reported. `CTGTokenLifecycle::rotateRefreshToken` step 2 does:

```php
$revoked = $this->_refreshTokens->revokeChain($record['id'], $now);
throw new CTGUserbaseError('REFRESH_TOKEN_REUSED', null, [
    'revoked_count' => $revoked,
    'user_id'       => $record['user_id'],
]);
```

Both values ride on the error because the reuse path throws **before**
`refresh` has resolved anything: `rotateRefreshToken` step 1 is the only
place that holds the token record, and by the time step 2 throws, that
record is out of scope for every frame above it. `user_id` is what makes
the owner reachable at all — the design doc requires the notification to
go "to the owning account", and without the id the catch frame has no
record to read one from.

`CTGAuthOperations::refresh` step 1 catches it, resolves the owner,
dispatches, and re-throws the **same** error object so nothing about the
failure changes on the way out:

```php
try {
    $rotation = $this->_tokens->rotateRefreshToken($token, $device);
} catch (CTGUserbaseError $e) {
    if ($e->type === 'REFRESH_TOKEN_REUSED') {
        $owner = $this->_users->findById($e->data['user_id']);
        if ($owner !== null) {
            $this->_mail(Mailer::REFRESH_REUSE_DETECTED, $owner['email'], [
                'at'            => $this->_clock->now(),
                'revoked_count' => $e->data['revoked_count'],
            ]);
        }
    }
    throw $e;
}
```

That `findById` is **exactly one** authorized storage read on the reuse
path — the only one, and it exists solely to turn the id into an address.
It is countable, and the amended provenance conformance case asserts the
count: `$users->calls('findById') === 1` after a reuse-detected
`refresh`, which fails any implementation that re-reads the user, walks
the chain a second time, or resolves the owner through some other route.
Nothing else about the failure changes — the chain is already revoked,
the error object is re-thrown unmodified, and the response is a 401
byte-identical to the expired and unknown cases.

The `$owner !== null` guard covers the account having been deleted
between the token's issue and its replay. The dispatch is skipped, the
throw is not: a notification with nowhere to go must not turn a
detected theft into a fatal error, and the security behavior that
matters — chain revocation — already ran inside step 2.

The count means "how many live sessions this detection just ended", not
"how long the chain is" — already-revoked members are chain members but
are not recounted. Because `expose_error_details` is false in
production, neither `revoked_count` nor `user_id` reaches the client; the
account owner learns of the event by mail, which is the only place the
design doc puts it.

---

## Engine Bindings

### JWT — firebase/php-jwt

The design doc fixes an **ordering** the engine does not natively
provide: algorithm before key selection, key before signature, signature
before claim presence, issuer and audience before the time window
(verify, steps 1–11). php-jwt's `JWT::decode` checks `exp`/`iat` inside
the decode call, ahead of any issuer or audience test, and there is no
flag to switch that off. The doc anticipates exactly this: "Disable, or
ignore and independently re-check, any engine-side issuer/audience/expiry
validation that cannot be configured to match this document's ordering
and leeway" (Adaptation Notes → JWT engine).

`issue`:

1. `$issuedAt = $this->_clock->now()`.
2. `$jti = bin2hex($this->_random->bytes(16))` — 32 lowercase hex.
3. Build the payload in the doc's key order, then merge `$extraClaims`.
   Any reserved claim name in `$extraClaims` throws `INVALID_ARGUMENT`
   **before** anything is signed.
4. `\Firebase\JWT\JWT::encode($payload, $secret, 'HS256', $activeKeyId)`
   — the fourth argument is what puts `kid` in the header.
5. Return `['token' => …, 'claims' => $payload]`.

`verify`:

1. `explode('.', $token)` must yield exactly 3 non-empty segments, and
   `JWT::urlsafeB64Decode($segments[0])` must `json_decode` to an array —
   otherwise `TOKEN_MALFORMED`. Base64url handling is the engine's own
   helper, so no segment codec is written here.
2. `$header['alg'] ?? null !== 'HS256'` → `TOKEN_ALGORITHM_MISMATCH`.
   This runs before key selection and before any signature work, so
   `alg: none` and RS256-confusion die here.
3. `$header['kid'] ?? null` absent or not a keyring key →
   `TOKEN_KEY_UNKNOWN`.
4. Set `JWT::$leeway = self::ENGINE_LEEWAY` (a value large enough that
   the engine's `exp`/`nbf`/`iat` comparisons can never fire), call
   `JWT::decode($token, new Key($secret, 'HS256'))`, then restore the
   previous `JWT::$leeway` in a `finally`. `Key`'s single algorithm is
   the "single-element algorithm allowlist" the doc and Release Gate 3
   require. `SignatureInvalidException` → `TOKEN_SIGNATURE_INVALID`;
   any other engine throwable → `TOKEN_MALFORMED`.
5. Convert the returned `stdClass` to a nested array with
   `json_decode(json_encode($decoded), true)` and check the presence of
   all eight reserved claims → `TOKEN_CLAIM_MISSING`. Presence only; no
   format re-validation (verify, step 5).
6.–10. Issuer, audience (scalar or list membership), `exp + leeway`,
   `iat - leeway`, and scope, in that order, with the configured
   `leeway_seconds` applied to steps 8 and 9 only.
11. Return the claim array.

Rotation works because the keyring is consulted by `kid`, and
`activeKeyId` only ever names the signing key.

### TOTP — spomky-labs/otphp

The wrapper owns the window scan and the replay rule; the engine owns
only code derivation. This is the doc's requirement, stated twice: "it
performs the window scan and replay check itself so that the observable
behavior does not vary with the engine's own window semantics"
(Adaptation Notes) and `verify` steps 3–5, which must return the
**matched step** — a value otphp's boolean `verify()` cannot supply.

Per call:

```php
$totp = \OTPHP\TOTP::createFromSecret($secret);
$totp->setDigits($this->_digits);
$totp->setPeriod($this->_period);
$totp->setDigest(strtolower($this->_algorithm));   // 'sha1'|'sha256'|'sha512'
```

Digits, period, and algorithm are set explicitly on **every** call, never
taken from the engine's defaults and never selected by a stored value or
an input.

- `verify(secret, code, lastAcceptedStep)`:
  1. Strip all whitespace; `preg_match('/^[0-9]{N}$/')` with
     `N = totp_digits` else `TOTP_CODE_INVALID`. The code stays a string
     throughout — leading zeros are significant.
  2. `$currentStep = intdiv($this->_clock->now(), $this->_period)`.
  3. For `$step` from `current - window` to `current + window` ascending:
     `$expected = $totp->at($step * $this->_period)`, compared with
     `hash_equals($expected, $code)`. `at()` takes an **explicit
     timestamp**, so otphp's internal clock is never consulted and the
     fixed-clock double governs every case, including the RFC 6238
     Appendix B vectors.
  4. No match → `TOTP_CODE_INVALID`.
  5. `$matched <= $lastAcceptedStep` (when not null) →
     `TOTP_CODE_REPLAYED`.
  6. Return `['valid' => true, 'time_step' => $matched]`.

otphp's `leeway` parameter is **not** used: it returns a boolean and
would hide which step matched, which the replay ledger
(`totp_last_step`) depends on. See [JC-4](#language-specific-decisions).

`generateSecret` is `$this->_random->bytes(20)` base32-encoded per RFC
4648, uppercase, unpadded, via the encoder otphp already ships
(`ParagonIE\ConstantTime\Base32`, a transitive dependency of otphp).

`provisioningUri` builds the doc's exact string rather than calling
otphp's `getProvisioningUri()`, which omits parameters that equal its own
defaults and would therefore emit a different URI than the pinned
conformance case:

```
otpauth://totp/{issuer}:{account}?secret={s}&issuer={issuer}&algorithm={A}&digits={D}&period={P}
```

`{issuer}` and `{account}` are `rawurlencode`d (so `@` becomes `%40`,
matching the pinned case `Acme:user%40example.com`); the query parameters
appear in exactly the order above.

### Password hashing — `Util\CTGPasswordHasher`

- `hash`: `password_hash($plaintext, PASSWORD_ARGON2ID)` when
  `defined('PASSWORD_ARGON2ID')`, otherwise `PASSWORD_BCRYPT`
  (Adaptation Notes → Password hashing: "Argon2id where the platform
  provides it, bcrypt otherwise"). The algorithm and its option array are
  resolved **once, at construction**, and reused for every call.
- `verify`: `password_verify` — constant-time by construction.
- `dummyHash`: computed **once at construction** as
  `$this->hash(bin2hex($random->bytes(32)))` and memoized. Two properties
  fall out mechanically, both of which the conformance cases assert:
  it is stable for the hasher's lifetime, and it carries the identical
  algorithm and parameter fields as any real hash because it *is* a real
  hash produced by the same code path with the same options.
- The password passed to `hash` is never trimmed, normalized, or
  case-folded (Password Policy → Output).

### Secret cipher — `Util\CTGSodiumSecretCipher`

- `encrypt`: `$nonce = $random->bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES)`
  then `$nonce . sodium_crypto_secretbox($plaintext, $nonce, $key)`.
- `decrypt`: split the nonce prefix, `sodium_crypto_secretbox_open`;
  `false` → throw. The operation layer treats a decrypt failure as an
  internal error, never as an invalid code (Ports → SecretCipher).
- `key` is 32 raw octets supplied to the **cipher's own** config, not to
  the library configuration map — the cipher is a substitutable contract,
  so its key is the caller's concern and the doc's config map stays
  exactly as published.

### Bootstrap secret comparison

`hash_equals($config['bootstrap_secret_hash'], hash('sha256', $secret))`
— SHA-256 hex, constant-time (bootstrapAdmin step 3; Release Gate 5).

### Hashing and encoding helpers

Private static helpers on the services that need them, not a public
utility class:

| Purpose | PHP |
|---------|-----|
| SHA-256 hex | `hash('sha256', $value)` — 64 lowercase hex |
| constant-time compare | `hash_equals()` — everywhere, never `===` on secret material |
| hex encode | `bin2hex()` |
| code-point length | `mb_strlen($p, 'UTF-8')` — Unicode code points, not octets |
| Unicode classes | `preg_match('/\p{Lu}/u')`, `/\p{Ll}/u`, `/\p{Nd}/u`, and "neither letter nor digit nor whitespace" as `/[^\p{L}\p{N}\s]/u` |

The Unicode property escapes are what make the Password Policy case "a
password whose only uppercase character is a Cyrillic capital —
accepted" pass.

---

## MySQL Schema

The design doc declares SQL schema out of scope because storage is a
substitutable contract. This spec is where the relational binding lives.
Target: **MySQL 8.0+ / MariaDB 10.5+** (recursive CTEs for chain
resolution, JSON functions for role and permission lists).

```sql
-- charset/collation: utf8mb4 with a binary collation, because every
-- identifier this library compares — emails (pre-lowercased), role
-- names, permission strings, statuses, scopes — is compared by exact,
-- case-sensitive string equality (Validation Rules → Role Names,
-- Permission Strings, Status Values).

CREATE TABLE users (
    id                CHAR(32)        NOT NULL,
    email             VARCHAR(254)    NOT NULL,
    password_hash     VARCHAR(255)    NOT NULL,
    name              VARCHAR(255)        NULL,
    roles             JSON            NOT NULL,
    status            VARCHAR(32)     NOT NULL,
    email_verified_at BIGINT UNSIGNED     NULL,
    totp_secret_enc   VARBINARY(512)      NULL,
    totp_enabled      TINYINT(1)      NOT NULL DEFAULT 0,
    totp_last_step    BIGINT              NULL,
    pending_email     VARCHAR(254)        NULL,
    created_at        BIGINT UNSIGNED NOT NULL,
    updated_at        BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_created (created_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE roles (
    name        VARCHAR(64)     NOT NULL,
    permissions JSON            NOT NULL,
    created_at  BIGINT UNSIGNED NOT NULL,
    updated_at  BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE permissions (
    id         CHAR(32)        NOT NULL,
    name       VARCHAR(128)    NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    updated_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_permissions_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE refresh_tokens (
    id             CHAR(32)        NOT NULL,
    user_id        CHAR(32)        NOT NULL,
    token_hash     CHAR(64)        NOT NULL,
    expires_at     BIGINT UNSIGNED NOT NULL,
    revoked_at     BIGINT UNSIGNED     NULL,
    replaced_by_id CHAR(32)            NULL,
    parent_id      CHAR(32)            NULL,
    user_agent     VARCHAR(512)        NULL,
    ip             VARCHAR(45)         NULL,
    created_at     BIGINT UNSIGNED NOT NULL,
    last_used_at   BIGINT UNSIGNED     NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_refresh_hash (token_hash),
    UNIQUE KEY uq_refresh_parent (parent_id),
    KEY idx_refresh_user (user_id, revoked_at, expires_at),
    KEY idx_refresh_replaced (replaced_by_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE one_time_tokens (
    id         CHAR(32)        NOT NULL,
    user_id    CHAR(32)        NOT NULL,
    purpose    VARCHAR(32)     NOT NULL,
    token_hash CHAR(64)        NOT NULL,
    payload    JSON                NULL,
    expires_at BIGINT UNSIGNED NOT NULL,
    used_at    BIGINT UNSIGNED     NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_ott_purpose_hash (purpose, token_hash),
    KEY idx_ott_user_purpose (user_id, purpose, used_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE recovery_codes (
    id         CHAR(32)        NOT NULL,
    user_id    CHAR(32)        NOT NULL,
    code_hash  CHAR(64)        NOT NULL,
    used_at    BIGINT UNSIGNED     NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_recovery_user_hash (user_id, code_hash),
    KEY idx_recovery_user_unused (user_id, used_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE login_attempts (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    identifier VARCHAR(254)    NOT NULL,
    ip         VARCHAR(45)         NULL,
    success    TINYINT(1)      NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    KEY idx_attempts_identifier (identifier, created_at),
    KEY idx_attempts_success (identifier, success, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE used_jtis (
    jti           CHAR(64)        NOT NULL,
    purpose       VARCHAR(32)     NOT NULL,
    user_id       CHAR(32)        NOT NULL,
    failure_count INT UNSIGNED    NOT NULL DEFAULT 0,
    consumed_at   BIGINT UNSIGNED     NULL,
    expires_at    BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (jti),
    KEY idx_jti_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
```

**The schema seeds nothing.** No `admin` row, no `user` row, no reserved
permission rows. Both reserved roles and all eighteen reserved
permissions are fixed in code
(`CTGPermissionService::ADMIN_PERMISSIONS` / `USER_PERMISSIONS`), and the
doc is explicit that they are "never rows" in storage and must resolve
with storage empty or failing.

**No foreign keys anywhere.** `adminDeleteUser` cascades by *revoking*
refresh tokens and *invalidating* one-time tokens and only then deletes
the user row, and the doc pins the observable partially-stripped state
that a mid-cascade failure leaves behind (Administration — Users: "the
cascade runs before the delete"). An `ON DELETE CASCADE` would delete
rows the doc requires to survive as revoked, and an `ON DELETE RESTRICT`
would refuse the delete outright. Referential integrity is the
operation's job, by design.

### Storage implementation notes

| Concern | Approach |
|---------|----------|
| Id generation | `bin2hex($random->bytes(16))` inside the storage class, for `users`, `refresh_tokens`, `one_time_tokens`, `recovery_codes`, `permissions`. `roles` is keyed by `name`; `used_jtis` by `jti`; `login_attempts` uses `AUTO_INCREMENT` (its record shape has no id). |
| `roles` / `permissions` JSON | `json_encode` of a **list**; decoded with `json_decode($v, true)` and `array_values`. JSON arrays preserve order, which the doc requires ("leaving that role's other permissions and their order unchanged"). |
| `status` column | `VARCHAR`, deliberately **not** `ENUM`: the doc requires an unrecognized stored status (written by a migration or a second writer) to be readable and to fail closed *without being rewritten* (Status Values). `ENUM` would make that state unrepresentable. |
| `users.list` ordering | `ORDER BY created_at ASC, id ASC` — the doc's stable paging tiebreak. |
| `existsWithRole` | `SELECT 1 FROM users WHERE JSON_CONTAINS(roles, JSON_QUOTE(?)) LIMIT 1`. |
| `removeRoleFromAll` | One statement, one round trip — see [the escaping hazard](#json_search-is-a-like-match) below for why the fourth argument is not optional. `'one'` is sufficient because a user's role list is deduplicated, so a name appears at most once. Returns the affected-row count. |
| `countFailuresSince` | `WHERE identifier = ? AND success = 0 AND created_at >= ? AND created_at > COALESCE((SELECT MAX(created_at) FROM login_attempts WHERE identifier = ? AND success = 1), 0)` — strictly more recent than the last success, per the contract's stated semantics. The in-memory double uses the identical strict comparison. |
| `rotateRefreshToken` atomicity | `UNIQUE KEY uq_refresh_parent (parent_id)`. Two concurrent rotations of one token both attempt a successor with the same `parent_id`; exactly one insert survives, and the loser re-reads the presented record, finds it revoked, and takes the reuse path. This is the doc's "unique constraint on `parent_id`" option, made concrete. |
| `revokeChain` | Inside one transaction: a recursive CTE collecting the transitive closure over `parent_id`/`replaced_by_id` in both directions, then one `UPDATE … SET revoked_at = ? WHERE id IN (…) AND revoked_at IS NULL`. Returns the number of rows **this call** actually revoked; already-revoked members count as chain membership but not toward the return value. |
| `renameInRoles` / `removeFromRoles` | Inside one transaction: `SELECT name, permissions FROM roles WHERE JSON_CONTAINS(permissions, JSON_QUOTE(?)) FOR UPDATE`, rewrite each list in PHP preserving order, write back. The row locks are what make a partial cascade unreachable, which is why the doc made these storage operations instead of an operation-layer loop. |
| `findByHash` (recovery codes) | `SELECT … WHERE user_id = ? AND code_hash = ?` with **no** `used_at` predicate. The unused-only variant is gone from the contract: an unused-only lookup returns null for both "never issued" and "already spent" and collapses the distinction `RECOVERY_CODE_INVALID` and `RECOVERY_CODE_ALREADY_USED` exist to draw. **Test-author note:** `uq_recovery_user_hash` is a real uniqueness constraint, so a scripted random source that emits the same octets twice inside one `generate()` produces two identical code hashes and the second insert fails. Script distinct octets per code, or the failure looks like a storage bug rather than a fixture bug. |
| Errors | `CTGDBError` is not translated. There is no error type in the doc's 51-type table for a storage failure, and adding one is forbidden, so it propagates unchanged and reaches the endpoint layer as a non-`CTGUserbaseError` throwable → 500 `"Internal error"`. |

`deleteRole`'s user cascade is `users.removeRoleFromAll($name)` — one
atomic operation, one statement, no paging. "No dangling role name
survives a deletion" is therefore a property of the statement rather than
of a loop that could be interrupted halfway.

#### `JSON_SEARCH` is a LIKE match

`JSON_SEARCH(json, 'one', pattern)` matches its third argument as a
**LIKE pattern**, not as a literal. Role names legally contain `_`
(`/^[a-z0-9][a-z0-9_-]{0,63}$/`, Validation Rules → Role Names), and `_`
is LIKE's single-character wildcard. Passing a role name in unescaped
therefore makes `ops_role` match the stored value `opsxrole`, and
`removeRoleFromAll('ops_role')` silently strips a **different role** from
a user who never held the deleted one — a wrong write, guarded by no
constraint, in the one operation the design doc requires to leave every
other role untouched.

The statement is therefore:

```sql
UPDATE users
   SET roles      = JSON_REMOVE(roles, JSON_UNQUOTE(JSON_SEARCH(roles, 'one', ?, '\\'))),
       updated_at = ?
 WHERE JSON_CONTAINS(roles, JSON_QUOTE(?))
```

- The **third** bound value is the role name with `\`, `%`, and `_` each
  prefixed by a backslash, and the fourth argument `'\\'` declares that
  backslash as the escape character.
- The **fifth** bound value is the role name **unescaped** —
  `JSON_CONTAINS` is an exact-equality test and takes the literal.
- Escaping order matters: escape `\` first, then `%` and `_`, or the
  backslashes introduced by the second pass get escaped by the first.

**Do not "simplify" this by dropping the escape argument.** It looks like
noise, the common case passes without it, and nothing fails loudly when
it is gone. The conformance case that catches its removal: register roles
`ops_role` and `opsxrole`, give one user only `opsxrole`, then
`deleteRole('ops_role')` — that user must still hold `opsxrole`
afterwards, and `modifiedIds()` must not contain their id.

`renameInRoles` and `removeFromRoles` take the same care where they match
permission strings, which may contain any non-whitespace character and so
can carry `%` and `_` too.

---

## Endpoint Binding

Bound to `ctg-php-api-server`. That library satisfies the four
capabilities the design doc's Adaptation Notes → HTTP surface require:
content-type rejection, raw cookie header access, `Set-Cookie` emission
alongside automatic headers, and a bodyless 204.

### Item endpoints

The four item endpoints take their id as a **required query parameter**
on a **singular** path:

| Endpoint | Method(s) | Operation(s) |
|----------|-----------|--------------|
| `/me/session?id=…` | DELETE | `revokeSession` |
| `/admin/user?id=…` | GET, PATCH, DELETE | `adminGetUser`, `adminUpdateUser`, `adminDeleteUser` |
| `/admin/role?name=…` | PUT, DELETE | `updateRole`, `deleteRole` |
| `/admin/permission?name=…` | PUT, DELETE | `updatePermission`, `deletePermission` |

**This is not a binding decision.** These are the paths the design doc's
endpoint table now states, for every implementation in every language —
the carrier latitude that previously let a spec choose is gone, because
two conforming implementations have to be indistinguishable to a client
and a query parameter is the one carrier that works on every stack,
including the filesystem-routed ones with no path-pattern matching.
Implementing these paths is plain conformance to the amended endpoint
table, and nothing here is ours to revisit.

The singular path is what keeps the collection and item endpoints
distinct: collapsing them (`/admin/users?id=…`) would make
`GET /admin/users` mean two different operations depending on whether a
parameter is present, which is a behavior difference rather than a
spelling difference.

### Endpoint file layout

Twenty-five scripts — one per **path**, not one per table row
(api-server Core Concept 1). The design doc's endpoint table has 34
method rows across 25 distinct paths, and api-server binds methods
per-endpoint, so `/me` is one script carrying GET and PATCH,
`/admin/user` is one carrying GET, PATCH, and DELETE, and so on. Scripts
ship in
`endpoints/` and are copied or symlinked into the deployment's document
root.
 Each begins by requiring a deployment-owned wiring file that
returns a composed `CTGUserbaseHttp`.

```
endpoints/
├── bootstrap.php                 # deployment wiring; returns CTGUserbaseHttp
├── auth/
│   ├── register.php              POST /auth/register
│   ├── verify-email.php          POST /auth/verify-email
│   ├── login.php                 POST /auth/login
│   ├── refresh.php               POST /auth/refresh
│   ├── logout.php                POST /auth/logout
│   └── mfa/verify.php            POST /auth/mfa/verify
├── password/
│   ├── forgot.php                POST /password/forgot
│   └── reset.php                 POST /password/reset
├── mfa/
│   ├── setup.php                 POST /mfa/setup
│   ├── confirm.php               POST /mfa/confirm
│   └── disable.php               POST /mfa/disable
├── me/
│   ├── index.php                 GET, PATCH /me
│   ├── password.php              POST /me/password
│   ├── email/
│   │   ├── index.php             POST /me/email
│   │   ├── confirm.php           POST /me/email/confirm
│   │   └── revert.php            POST /me/email/revert
│   ├── sessions.php              GET, DELETE /me/sessions
│   └── session.php               DELETE /me/session?id=
└── admin/
    ├── bootstrap.php             POST /admin/bootstrap
    ├── users.php                 GET, POST /admin/users
    ├── user.php                  GET, PATCH, DELETE /admin/user?id=
    ├── roles.php                 GET, POST /admin/roles
    ├── role.php                  PUT, DELETE /admin/role?name=
    ├── permissions.php           GET, POST /admin/permissions
    └── permission.php            PUT, DELETE /admin/permission?name=
```

`/me` and `/me/email` are directories with an `index.php`, which requires
`DirectoryIndex index.php` (Apache) or the equivalent `index` directive
(nginx) — the same deployment expectation api-server already carries.

`admin/bootstrap.php` (the endpoint) is distinct from `bootstrap.php`
(the wiring include); the wiring file sits outside the document root in a
real deployment.

### Endpoint shape

Every script follows one shape. `POST /auth/login`:

```php
<?php
declare(strict_types=1);

$http = require __DIR__ . '/../bootstrap.php';   // CTGUserbaseHttp

CTGUserbaseEndpoint::init(['cors' => $cors, 'max_body_size' => 65536,
                           'expose_error_details' => $exposeErrorDetails])
    ->POST(function (CTGRequest $request) use ($http) {
        try {
            $result = $http->auth()->login([
                'email'      => $request->params('email'),
                'password'   => $request->params('password'),
                'ip'         => CTGUserbaseHttp::clientIp(),
                'user_agent' => $request->headers('user-agent'),
            ]);
        } catch (CTGUserbaseError $e) {
            $http->failure($e);            // terminates
        }
        if ($result['mfa_required'] === true) {
            return $http->success($result);            // no cookie
        }
        return $http->success(
            ['user' => $result['user'],
             'access_token' => $result['state']['access_token'],
             'access_expires_at' => $result['state']['access_expires_at']],
            200,
            ['Set-Cookie' => CTGUserbaseCookie::refreshCookie(
                $result['state']['refresh_token'],
                $result['state']['refresh_expires_at'] - $http->now())]
        );
    })
    ->requiredBodyParam('email', CTGUserbaseValidators::email())
    ->requiredBodyParam('password', CTGUserbaseValidators::opaque())
    ->run();
```

Administration scripts call `$http->admin()` instead of `$http->auth()`;
nothing else about the shape differs.

Fixed rules across every script:

1. **Authentication** is `->POST($h, ['auth' => true])` plus
   `->onAuth($http->verifier('full'))` — or `verifier('mfa_pending')` on
   `/auth/mfa/verify`. `CTGEndpoint`'s auth gate already emits exactly
   the design doc's 401: status 401, body
   `{"success":false,"result":"Authorization token required"}`, identical
   for a missing, malformed, unverifiable, expired, or wrong-scope token
   (`CTGEndpoint.php:225–245`). Nothing else is needed to satisfy the
   401 half of the Authorization contract.
2. **Permission** is never checked at the endpoint. The operation checks
   it as its own first step and throws `PERMISSION_DENIED`, which maps to
   403 with the operation-failure shape. This is the doc's ruling under
   Endpoint Layer → Authorization, step 2, and Release Gate 8.
3. **The actor** is `$request->claims()` — the verified claim array, from
   the token and never from the request. A `user_id` in a body is never
   read on an authenticated endpoint.
4. **ip and user-agent**: `CTGUserbaseHttp::clientIp()`
   (`$_SERVER['REMOTE_ADDR']`) and `$request->headers('user-agent')`.
   `CTGRequest` exposes headers but has no ip accessor, so the ip is read
   from request-global state **at the endpoint layer only**; the core
   still receives it as an opaque value.
5. **Every parameter** is declared with `requiredBodyParam` /
   `bodyParam` / `requiredQueryParam` / `queryParam`, which produces
   exactly the doc's parameter-failure envelope: 400 with
   `{ "<name>": "Required" }`, all violations reported together
   (`CTGEndpoint.php:254–288`).
6. **Validators** come from `CTGUserbaseValidators`. `password`,
   `new_password`, `current_password`, `token`, `secret`, `code`, and
   `recovery_code` use `opaque()` — a string validator that permits the
   empty string — so that an empty submission produces the core's typed
   error (`PASSWORD_TOO_SHORT`, `RESET_TOKEN_UNKNOWN`,
   `TOTP_CODE_INVALID`) rather than a parameter failure. The design doc
   types those parameters as plain "string" and pins their errors to the
   core ([JC-6](#language-specific-decisions)).
7. **CORS** config is supplied by the deployment. The design doc fixes no
   origin values and no CORS mechanism (Not Part of the API), and
   `CTGEndpoint` requires a policy, so it is deployment configuration
   passed straight through.
8. **The cookie's `Max-Age`** is
   `refresh_expires_at - $http->now()` — the refresh token's *remaining*
   lifetime, per The Refresh Cookie. `$http->now()` reads the injected
   `Clock`, never `time()`: a raw call would put a platform clock outside
   `Util` and `Storage`, which Release Gate 1 forbids, and would make the
   cookie's `Max-Age` unassertable under the fixed-clock double while
   every other timestamp in the same response stayed fixed.
9. **`expose_error_details` has one owner: `CTGUserbaseHttp`.** It is the
   design doc's config key and `toHttpError` is what consumes it. The
   value is *also* handed to `CTGEndpoint`'s own `expose_error_details`
   so that the errors api-server raises before a handler runs — 405, 413,
   the content-type rejection — disclose no more than ours do. Both reads
   come from the single configured value; there is no second setting to
   keep in step.

### JSON-only bodies

The doc requires any non-empty body whose content type is not JSON to be
rejected 400 "before any parameter is read and before any flow runs"
(Request and Response Shapes). `CTGEndpoint` rejects unknown content
types that way already, but it *accepts*
`application/x-www-form-urlencoded` and parses it with `parse_str`
(`CTGEndpoint.php:183–190`).

`CTGUserbaseEndpoint` closes that by overriding the protected extension
point `_getContentType()`: it returns the header unchanged when the media
type is `application/json`, and `application/octet-stream` otherwise. The
base class's own rejection branch then fires — 400, operation-failure
shape, before parameter reading — which is exactly the specified
behavior. An empty body is untouched, because `CTGEndpoint` only inspects
the content type when the raw body is non-empty.

This is the whole CSRF defense; no synchronizer token and no server-side
per-request state exists anywhere in this library.

> **Dependency note.** The override is the sanctioned **interim**. A
> first-class `acceptedContentTypes` option on `CTGEndpoint` is filed as
> item 4 of `php/ctg-php-api-server/TODO-08-19-26.md`; when it ships,
> `CTGUserbaseEndpoint` loses its only method and the endpoint config
> gains `'accepted_content_types' => ['application/json']`.

### Cookie handling

- **Writing**: `['Set-Cookie' => CTGUserbaseCookie::refreshCookie($t, $maxAge)]`
  in the `CTGResponse` custom-headers map. `Set-Cookie` is not one of
  api-server's automatic headers, so the map carries it through
  unmodified (`CTGEndpoint.php:307–309`). One cookie per response is all
  any endpoint here needs.
- **Reading**: `CTGUserbaseCookie::readRefreshCookie($request->headers('cookie'))`
  until `Request.cookies()` ships. That accessor is already specified and
  scheduled as item 1 of
  `php/ctg-php-api-server/TODO-08-19-26.md`; when it lands,
  `readRefreshCookie` keeps its contract and the call site becomes
  `$request->cookies(CTGUserbaseCookie::NAME)`.
- **Header value** produced by `refreshCookie`:
  `refresh_token=<token>; Max-Age=<n>; Path=/auth/refresh; Secure; HttpOnly; SameSite=Strict`.
  `clearRefreshCookie` emits the identical construction with an empty
  value and `Max-Age=0`.
- **Parsing** by `readRefreshCookie`: split on `;`, trim each pair, split
  each pair at its **first** `=`, return the value whose name is exactly
  `refresh_token`, else `null`. `null` or `''` input returns `null`.
  `refresh_token=a=b` returns `a=b`.
- Per-endpoint cookie behavior is the doc's table verbatim: login (`mfa_required:false`)
  sets; login (`true`) sets nothing; `/auth/mfa/verify` sets;
  `/auth/refresh` reads then sets, and **clears** on
  `REFRESH_TOKEN_REUSED`; `/auth/logout` reads then clears;
  `/me/email/revert` clears; everything else leaves it alone.
- The reuse path is the one failure that carries a header:

  ```php
  } catch (CTGUserbaseError $e) {
      $headers = $e->type === 'REFRESH_TOKEN_REUSED'
          ? ['Set-Cookie' => CTGUserbaseCookie::clearRefreshCookie()]
          : [];
      $http->failure($e, $headers);
  }
  ```

  The endpoint decides only that the stored value is now worthless. The
  chain revocation and the `REFRESH_REUSE_DETECTED` dispatch — carrying
  the `revoked_count` the error brought with it — both already happened
  inside `refresh`, and the response stays a 401 byte-identical to the
  expired and unknown cases.
- `/auth/refresh` with no cookie answers **401** with the plain-string
  authentication envelope and never calls the operation.
  `/auth/logout` with no cookie answers **200**
  `{"status":"logged_out"}` and never calls the operation.

### Failure emission

Success responses use `CTGResponse::json()` / `noContent()`. Failure
responses **cannot** use either: `CTGResponse::json` hard-codes
`success: true`, and the only `success: false` emitter in api-server is
`CTGEndpoint::_sendError`, which is `private` and always renders
`CTGServerError::toResult()` — an `array`, so it can neither carry the
plain-string authorization envelope nor the design doc's own type names
(`CTGServerError::TYPES` has no `PERMISSION_DENIED`, and `toResult()`'s
`array` return type cannot be widened by a subclass).

`CTGUserbaseHttp::failure()` therefore emits the failure response
directly and terminates:

```php
public function failure(CTGUserbaseError $e, array $headers = []): never
{
    ['status' => $status, 'envelope' => $envelope] = $this->toHttpError($e);
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    foreach ($headers as $name => $value) {
        // The envelope is always JSON, so the library's own Content-Type
        // wins; a caller-supplied one is skipped rather than emitted as
        // a second, conflicting header line.
        if (strcasecmp($name, 'Content-Type') === 0) { continue; }
        header("{$name}: {$value}");
    }
    echo json_encode(['success' => false, 'result' => $envelope]);
    exit;
}
```

The only headers callers actually pass here are `Set-Cookie` directives —
the clearing directive on a reuse-detected `/auth/refresh`, and on
`/me/email/revert`.

This is correct at that point in the lifecycle: `CTGEndpoint::run` has
already emitted the CORS headers (step 1) and has not yet emitted a
status or body, so the response is complete and well-formed. It is one
call site, and it is the **only** place the library writes output
outside a `CTGResponse`.

`toHttpError` itself is pure and is what the conformance cases assert
against; `failure()` is the thin impure emitter around it.

> **Dependency note.** A
> `CTGResponse::failure(mixed $result, int $status, array $headers = [])`
> factory would let `failure()` return a `CTGResponse` like everything
> else and drop the `exit`. Filed as item 3 of
> `php/ctg-php-api-server/TODO-08-19-26.md`.

### Error-to-HTTP mapping

`toHttpError` implements the design doc's Error-to-HTTP Mapping table
exactly. Two envelope shapes come out of it:

```php
// authentication / authorization failure — a plain string
['status' => 401, 'envelope' => 'Authorization token required']
// operation failure — a map
['status' => 403, 'envelope' => ['type' => 'PERMISSION_DENIED',
                                 'message' => 'Insufficient permissions']]
```

| Error types | Status | `envelope` |
|-------------|--------|-----------|
| the ten `TOKEN_*` verification failures | 401 | `"Authorization token required"` (string) |
| `REFRESH_TOKEN_UNKNOWN`, `REFRESH_TOKEN_EXPIRED`, `REFRESH_TOKEN_REUSED` | 401 | `"Authorization token required"` (string) |
| `PERMISSION_DENIED` | 403 | `"Insufficient permissions"` |
| `INVALID_CREDENTIALS` | 403 | `"Invalid credentials"` |
| `ACCOUNT_LOCKED` | 403 | `"Account locked"` |
| `ACCOUNT_PENDING` | 403 | `"Email address not verified"` |
| `MFA_REQUIRED` | 403 | `"Second factor required"` |
| `MFA_TOKEN_CONSUMED`, `MFA_ATTEMPTS_EXCEEDED` | 403 | `"Re-authentication required"` |
| `TOTP_CODE_INVALID`, `TOTP_CODE_REPLAYED`, `RECOVERY_CODE_INVALID`, `RECOVERY_CODE_ALREADY_USED` | 403 | `"Invalid code"` |
| `TOO_MANY_ATTEMPTS` | 403 | `"Too many attempts"` (+ `details.retry_after`) |
| `TOTP_NOT_ENABLED`, `TOTP_ALREADY_ENABLED`, `TOTP_SETUP_NOT_STARTED`, `EMAIL_CHANGE_NOT_PENDING` | 409 | the type name as the message |
| `EMAIL_ALREADY_IN_USE` | 409 | `"Email address unavailable"` |
| `ROLE_ALREADY_EXISTS` | 409 | `"Role already exists"` |
| `ROLE_RESERVED` | 409 | `"Role is reserved"` |
| `PERMISSION_ALREADY_EXISTS` | 409 | `"Permission already exists"` |
| `PERMISSION_RESERVED` | 409 | `"Permission is reserved"` |
| `ADMIN_EXISTS` | 409 | `"Already initialized"` |
| `RESET_TOKEN_*`, `VERIFICATION_TOKEN_*` | 422 | `"Invalid or expired token"` |
| `EMAIL_INVALID`, `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG`, `PASSWORD_POLICY_VIOLATION`, `INVALID_ARGUMENT` | 422 | the error's own `msg` (+ `details.failed`) |
| `USER_NOT_FOUND`, `SESSION_NOT_FOUND`, `SESSION_NOT_OWNED`, `ROLE_NOT_FOUND`, `PERMISSION_NOT_FOUND` | 404 | `"Resource not found"` |
| `SIGNING_KEY_INVALID` | 500 | `"Internal error"` |

`details` is included in the map-shaped envelope **only** when `expose`
resolves true; `expose` defaults to the constructor's
`expose_error_details`, which is the design doc's config key. The core
always populates `$data`; the endpoint layer decides what escapes.

`toHttpError` must return a status for **every** one of the 51 types
(conformance: "no error type maps to nothing"). Any type not listed above
is a programming error and maps to 500 `"Internal error"`; a conformance
case walks `CTGUserbaseError::TYPES` and asserts a status comes back for
each.

---

## Language-Specific Decisions

Every decision below is a PHP choice the design doc left open. The last
column is the design-doc section that authorizes it. JC-1 through JC-15
were ruled and confirmed; JC-16 and JC-17 arise from the two-class split
and are flagged for ruling.

| # | Decision | Rationale | Design-doc authority |
|---|----------|-----------|----------------------|
| **JC-1** | `"php": ">=8.2"`, not 8.4 | The staging image is PHP 8.3 and nothing here needs an 8.4-only feature. Deviates from the CTG default of targeting 8.4; readonly properties, `never`, and `match` are all available at 8.2. | — (packaging) |
| **JC-2** | Structures are associative arrays, not classes | Data Shapes says "structures are defined by shape"; storage is a substitutable contract whose records cross the boundary in both directions, and record classes would make every double and every storage adapter depend on a PHP-specific type. | Data Shapes; Ports → binding requirement |
| **JC-3** | Two operation classes — `CTGAuthOperations` and `CTGAdminOperations` | Mirrors the design doc's two contract tables. Ruled by the user, superseding the single-class reading this spec originally took from the doc's one flow constructor. | Required — Auth Flows (Core); Required — Administration Flows (Core) |
| **JC-4** | The TOTP window scan is ours; otphp's `leeway` is unused | `verify` must return the matched step and must apply the replay rule against it; otphp's `verify()` returns a bool. Each candidate step is derived with `at($step * $period)` — an explicit timestamp from the injected clock, never the engine's internal clock. | Totp → verify steps 3–6; Adaptation Notes → TOTP engine |
| **JC-5** | `provisioningUri` is built by string construction, not `getProvisioningUri()` | otphp omits parameters equal to its defaults; the doc pins the exact URI including `algorithm`, `digits`, and `period`. URI formatting is not protocol derivation, so building it here does not violate the delegation rule. | Totp → provisioningUri; TOTP — Enrollment case |
| **JC-6** | `opaque()` (empty-permitting) validators on password/token/code parameters | The doc types them "string" and pins their failures to core error types. `CTGValidator::string()` rejects `''` and would turn those into 400 parameter failures. | Endpoint Layer → Parameters; Password Policy |
| **JC-7** | ~~Ids ride as query parameters on singular item paths~~ — **withdrawn; no longer a spec decision** | The user ruled this form normative for every implementation and the design doc's endpoint table now states it outright, so it is conformance rather than latitude. See [Item endpoints](#item-endpoints). | Endpoint Layer → Endpoint Table (amended) |
| **JC-8** | `$data` is the PHP property; `details` is the envelope key | CTG error convention names the payload `data`; the doc names the wire field `details`. `toHttpError` renames at the boundary. | Error Structure; CTG code style |
| **JC-9** | `status` is `VARCHAR`, not `ENUM`; no foreign keys | An unrecognized stored status must be readable and must not be rewritten; a mid-cascade `adminDeleteUser` failure must leave a stripped-but-present account. Both states are unrepresentable under `ENUM` / `ON DELETE` constraints. | Status Values; Administration — Users (cascade-before-delete case) |
| **JC-10** | Timestamps are `int` everywhere — never `DateTimeImmutable` | "A `timestamp` is an integer count of seconds since the Unix epoch." | Data Shapes |
| **JC-11** | `JWT::$leeway` is set wide and restored, and time checks are re-done here | php-jwt validates `exp`/`iat` inside `decode`, ahead of the issuer and audience checks the doc orders before them; the engine offers no switch. | Adaptation Notes → JWT engine |
| **JC-12** | The failure envelope is emitted directly rather than through `CTGResponse` | api-server has no `success:false` factory reachable from a handler, and `CTGServerError::toResult(): array` cannot carry the plain-string authorization envelope. Interim; api-server TODO item 3. | Endpoint Layer → Request and Response Shapes |
| **JC-13** | `CTGUserbaseEndpoint::_getContentType()` override enforces JSON-only | api-server accepts `application/x-www-form-urlencoded`; the doc rejects it. Interim; api-server TODO item 4. | Request and Response Shapes |
| **JC-14** | Storage-generated `CHAR(32)` random-hex ids | The `insert` contracts return the id, so generation is storage-private. Unguessable ids also matter for `/me/session?id=`. Release Gate 1's grep-for-randomness rule is satisfied because storage classes are substitutable contracts. | UserStorage / RefreshTokenStorage `insert`; Release Gates 1 |
| **JC-15** | Contracts keep their design-doc names (`Clock`, `UserStorage`, …) without the `CTG` class prefix | They live in the dedicated `CTG\Userbase\Interfaces` namespace, and a 1:1 name match with the doc's port table is what makes the surface auditable. Every non-interface class does carry the prefix. | Required — Ports table; CTG code style |
| **JC-16** *(flagged)* | `CTGAdminOperations` binds `CTGAuthOperations` and delegates the attempt-delay policy and the shared email/password validation to it | `bootstrapAdmin` must apply `checkAttempt` and must validate email and password, but the doc defines `checkAttempt` exactly once, under Auth Flows. The alternatives are duplicating the rule in two classes or lifting it into a third — both worse. This is a binding the doc does not name, so it is flagged rather than assumed. | bootstrapAdmin steps 2 and 5 (attempt policy under the fixed identifier `"bootstrap"`; "validate `password` against the password policy"); adminCreateUser step 1; Attempt Delay Policy |
| **JC-18** *(new — flagged)* | The thirteen mail event names are constants **on the `Mailer` interface**, not on a separate holder class | The names are the contract between the library and whatever the caller binds, so an implementer writing a mailer has them in the one file they are already opening, and `Mailer::EVENTS` is available for an exhaustiveness assertion. The alternative — a `CTGMailEvents` holder in the root namespace — was rejected as a class that exists only to hold thirteen strings the interface could carry. Flagged because the doc names no constant surface either way. | Mail Events (the closed event set) |
| **JC-17** *(new — flagged)* | One shared configuration map, consumed by both operation constructors, each validating the keys it uses | A value like `password_min_length` must mean one thing across `register` and `adminCreateUser`; two maps would let them drift. Recommended and specified as such, but it is a spec-level structuring choice the doc does not make. | Configuration; Auth Flows → Construction |

---

## Resolved Questions

The nine questions this spec raised at draft time, with their rulings.
Recorded rather than deleted, because each one records a decision the
implementation depends on.

**RQ-1 — the role-deletion cascade had no contract behind it.**
**Resolved in the design doc:** `UserStorage.removeRoleFromAll(role_name) -> count`,
one atomic operation. The spec's earlier `list()` + `update()` paging is
gone; the MySQL implementation is a single `UPDATE`.

**RQ-2 — `redeem` could not distinguish "already used".**
**Resolved in the design doc:** `RecoveryCodeStorage.findByHash(user_id, code_hash)`
returns the record whether or not it has been used, and
`findUnusedByHash` is dropped from the contract entirely. `redeem` is now
one lookup, then a null check, then a `used_at` check.

**RQ-3 — `revokeChain`'s return value.** **Confirmed:** the count of
records whose `revoked_at` this call actually set. Already-revoked
members count as chain membership but not toward the return value.

**RQ-4 — no error type covers a storage failure.** **Confirmed:** none is
added. `CTGDBError` and any other native exception propagate unchanged
and reach the endpoint layer as a non-`CTGUserbaseError` throwable → 500
`"Internal error"`.

**RQ-5 — the caller's ip has no api-server accessor.** **Confirmed:**
`CTGUserbaseHttp::clientIp()` reads `$_SERVER['REMOTE_ADDR']` at the
endpoint layer only. The core still receives the ip as an opaque value
and never reads request-global state, so Core Concept 1 holds. A
`Request.ip()` accessor remains a natural companion to the pending
`Request.cookies()` addition.

**RQ-6 — api-server has no `success:false` response factory.**
**Confirmed:** direct emission plus `exit`, isolated to
`CTGUserbaseHttp::failure()`, with `toHttpError` kept pure. Filed as
api-server TODO item 3.

**RQ-7 — the design doc contradicted itself on `REFRESH_TOKEN_REUSED`.**
**Resolved in the design doc:** the stale 403 `"Session expired"` line is
gone. The whole refresh-failure family is 401
`"Authorization token required"`, as this spec's mapping already had it.

**RQ-8 — `mfaDisable` and `requestEmailChange` as `RECOVERY_CODE_USED`
dispatchers.** **Resolved in the design doc:** the step lists now carry
the dispatch explicitly, matching the Mail Events table. All **four**
flows that can consume a recovery code dispatch
`RECOVERY_CODE_USED` with `{ used_at, remaining }` on the recovery-code
branch and **only** on that branch — a TOTP code satisfies the same step
and dispatches nothing:

| Flow | Dispatches on the recovery-code branch |
|------|----------------------------------------|
| `mfaVerify` | yes |
| `resetPassword` | yes |
| `mfaDisable` | yes |
| `requestEmailChange` | yes |

**RQ-9 — `mfaConfirm` has no attempt delay and no failure cap.**
**Confirmed:** implemented exactly as written. The caller is already
authenticated, already holds `mfa:manage`, and already holds the staged
secret, so there is nothing a rate limit there would protect.

---

## Testing Posture

*Informative.* The design doc's Conformance Test Cases section is the
test source of truth; this spec adds no cases and softens none.

**Conformance suite** — `ctg-php-test` pipelines over the doubles in
`CTG\Userbase\Testing`: fixed clock, scripted random, in-memory storage,
recording mailer, identity cipher, counting hasher (with the deliberate
space in `"hash: dummy"` preserved), parameter-parity hasher. No
database, no HTTP server. The endpoint cases are request-shape-in /
response-shape-out: they call `toHttpError`, the cookie helpers, and the
handler closures directly.

**Staging suite** — `ctg-php-staging` MySQL 8.0 container as the fixture,
with the real `CTGMysql*Storage` classes against `schema/mysql.sql`. The
clock and random source stay fake even in staging so TOTP, expiry, and
exact-token cases remain assertable; the mailer stays a recording double.
Because this package has composer runtime dependencies, the staging image
needs the local Dockerfile override that installs the `zip` extension.

**Release gates** — the ten audits in the design doc's Release Gates
section are part of shipping, in particular: grep for `time()`,
`random_bytes`, `random_int`, and `mt_rand` and expect hits only inside
`CTG\Userbase\Util` and `CTG\Userbase\Storage`; grep for `===` on secret
material and expect `hash_equals` instead; confirm
`new Key(…, 'HS256')` at every decode call site; and confirm no service
constructs a `Util` class rather than receiving one.

---

## Deliberately Out of Scope

Restating the design doc's exclusions, because a PHP spec is where they
would otherwise creep back in:

- No middleware pipeline, router, route table, or dispatch mechanism —
  filesystem routing and per-endpoint declarations only.
- No CORS mechanism or origin values — deployment configuration handed to
  `CTGEndpoint`.
- No transport rate limiting, CSRF component, or CAPTCHA.
- No JWT, HOTP/TOTP, or password-hash implementation of our own.
- No logging port and no audit trail of any kind.
- No SMTP transport, templating, or delivery.
- No scheduled cleanup job for expired rows — an operational task against
  the tables above.
- No role seeding, no migration framework, no configuration loading.
- No `PASSWORD_BREACHED`, no `REFRESH_TOKEN_REVOKED`, no RS256.
- No behavior of any kind that is not in the design doc.

---

## Implementation Order

Follows the design doc's Implementation Checklist; no forward
dependencies.

1. `CTGUserbaseError` — the 51-type map, bidirectional construction,
   `lookup`, `data`.
2. `CTG\Userbase\Interfaces` — the thirteen contracts, then every double
   in `CTG\Userbase\Testing`. Build the doubles now; every case below is
   written against them.
3. Validation rules — email normalization and rule, the password policy
   (length first, then all enabled composition requirements collected
   into one `PASSWORD_POLICY_VIOLATION`), TOTP code format, opaque token
   format, scope allowlist, role name rule, permission string rule, the
   two-sided status rule.
4. Hashing and encoding helpers — SHA-256 hex, `hash_equals`, base32,
   `bin2hex`, recovery-code `normalize`.
5. `CTGJwtService` — eager key and algorithm validation, `issue`,
   `verify` with the ten ordered checks, `activeKeyId`; php-jwt wired
   with a single-element allowlist.
6. `CTGTotpService` — `generateSecret`, `provisioningUri`, `verify`;
   validate against the RFC 6238 Appendix B vectors before going further.
7. `CTGRecoveryCodeService`.
8. `CTGPermissionService` — reserved roles and the eighteen reserved
   permissions, `isRegistered`, `resolvePermissions`, `hasPermission`,
   `mayGrant`, `mayDelegateRole`.
9. `CTGTokenLifecycle`.
10. `CTGAuthOperations` — attempt delay policy, then `startSession` /
    `renewSession`, then the core flows in dependency order.
11. `CTGAdminOperations` — registry CRUD with its cascades, then role
    CRUD with the union check and `removeRoleFromAll`, then
    `adminCreateUser` / `adminUpdateUser` with the Subset Rule, then
    `adminDeleteUser`, `adminListUsers` / `adminGetUser`,
    `bootstrapAdmin`.
12. `CTG\Userbase\Util` — `CTGSystemClock`, `CTGSystemRandom`,
    `CTGPasswordHasher`, `CTGSodiumSecretCipher`.
13. `schema/mysql.sql` and the eight `CTGMysql*Storage` classes.
14. Endpoint layer — `CTGUserbaseValidators`, `CTGUserbaseCookie`,
    `CTGUserbaseHttp`, `CTGUserbaseEndpoint`, then the 25 endpoint
    scripts in table order.
15. Conformance suite — every case in the design doc, against the
    doubles; then the staging suite against the container.

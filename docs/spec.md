# ctg-php-userbase — PHP Implementation Specification

Stage 2 artifact. Implements `design-docs/userbase-design-doc.md`
("CTG Userbase") at commit **`85ddb8f`** — **the sole behavioral
authority**. **Spec revision 2026-08-23**: this revision rebinds the
document from `9a75d84` to `85ddb8f` and carries that commit's twelve
amendments — indexed under the doc's Purpose as *Amendments
(2026-08-23)* — into every section of this spec they reach. Every
behavior in this spec traces to a section of that document; sections are
cited by name rather than by line number, because the document is still
being amended, which is why the commit is named here rather than a date.
Where this spec makes a decision the design doc left to the language
spec, the decision is recorded in
[Language-Specific Decisions](#language-specific-decisions) with the
design-doc section that authorizes it.

This spec adds **no behavior** beyond the design doc. It fixes: the PHP
type surface, the engine bindings, the MySQL schema, the endpoint binding
against **`ctg-php-api-server` 2.1.0**, and the package layout.

---

## Class Inventory

Complete public surface. Contracts are interfaces; everything else is a
class. All files declare `strict_types=1`.

**Static factories.** Every class that carries instance state exposes a
static `init` factory returning `static`, and each one is shown in the
block that declares it. Two deliberate exemptions:

- `CTGUserbaseCookie` and `CTGUserbaseValidators` are **all-static**
  — they hold no state, are never instantiated, and therefore declare no
  constructor and no `init`.
- The `CTG\Userbase\Testing` doubles each expose
  `init(array $config = []): static` alongside a no-argument
  constructor, so a case can write either `new CTGFixedClock()` or
  `CTGFixedClock::init()`. `CTGFixedGrants` is **not** an exemption: it
  is not a contract implementation, but it is instantiable and carries
  both, for the reason given where it is declared.

### Namespace map

| Namespace | Contents |
|-----------|----------|
| `CTG\Userbase` | `CTGUserbaseError`, and the shared result shapes (documented array shapes, not classes) |
| `CTG\Userbase\Services` | The five core services plus the two operation classes |
| `CTG\Userbase\Interfaces` | The fourteen substitutable contracts |
| `CTG\Userbase\Util` | Default production implementations of the non-storage contracts, plus `CTGBase32Codec` |
| `CTG\Userbase\Storage` | The nine MySQL storage classes, over `CTGDB` |
| `CTG\Userbase\Endpoints` | The HTTP surface, bound to `ctg-php-api-server` |
| `CTG\Userbase\Testing` | The conformance test doubles (shipped, not dev-only) |

### `CTG\Userbase` — error

```php
namespace CTG\Userbase;

class CTGUserbaseError extends \Exception
{
    /* Constants */
    public const TYPES = [ /* 53 entries — see Error Types */ ];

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

### `CTG\Userbase\Interfaces` — the fourteen contracts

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
    /* Constants — the closed event set, verbatim from Mail Events.
       The symbolic name IS the wire value: Mailer receives `event` as
       one of these strings, the design doc's Mail Events table names
       exactly these strings, and the recording double and the
       conformance cases compare against them. The constants exist so
       callers write Mailer::MFA_ENABLED, never a bare literal. */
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
    // :: [INT], INT, INT -> [ARRAY]
    // Same records, same order, restricted to those whose group_ids
    // intersect $groupIds. An empty $groupIds matches NOTHING and
    // returns [] — never everything.
    public function listByGroups(array $groupIds, int $limit, int $offset): array;
    // :: STRING -> VOID
    public function delete(string $id): void;
    // :: STRING -> BOOL
    public function existsWithRole(string $roleName): bool;
    // :: STRING -> INT
    // Strip a role name from every user holding it, atomically; returns
    // the number of user records changed
    public function removeRoleFromAll(string $roleName): int;
    // :: INT -> INT
    // Strip a group id from every member's group_ids, atomically,
    // preserving the order of the ids that remain; returns the number
    // of user records changed
    public function removeGroupFromAll(int $groupId): int;
}

interface RoleStorage {
    // :: STRING -> ARRAY|NULL
    public function findByName(string $name): ?array;
    // :: VOID -> [ARRAY]
    public function list(): array;
    // :: ARRAY -> VOID
    public function insert(array $record): void;
    // :: STRING, [STRING], BOOL -> VOID
    // NOTE: replaces BOTH the permission list and the scope flag. There
    //       is no operation that changes one without stating the other
    //       — a role's authority is the pair.
    public function update(string $name, array $permissions, bool $scoped): void;
    // :: STRING -> VOID
    public function delete(string $name): void;
}

interface GroupStorage {
    // :: INT -> ARRAY|NULL
    public function findById(int $id): ?array;
    // :: STRING -> ARRAY|NULL
    public function findByName(string $name): ?array;
    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array;
    // :: [INT] -> [ARRAY]
    // The subset whose ids are in $ids, in name-ascending order; [] for
    // an empty input
    public function listByIds(array $ids): array;
    // :: ARRAY -> INT
    // Assigns the identifier and returns it — ids are storage-assigned
    // and never chosen by a caller
    public function insert(array $record): int;
    // :: INT, ARRAY<STRING,MIXED> -> VOID
    // Partial field map: name and/or roles
    public function update(int $id, array $fields): void;
    // :: INT -> VOID
    public function delete(int $id): void;
    // :: STRING -> INT
    // Strip a role name from every group conferring it, atomically,
    // preserving each group's other roles and their order; returns the
    // number of group records changed
    public function removeRoleFromAll(string $roleName): int;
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
    // :: STRING -> ARRAY|NULL
    // The read side of the session identity binding: the record issued
    // alongside the access token carrying $jti, or null when no record
    // carries it. Exact string equality over the whole table; the caller
    // checks ownership.
    public function findByAccessJTI(string $jti): ?array;
    // :: STRING, STRING -> VOID
    // The write side: records on an already-inserted refresh record the
    // jti of the access token issued with it. Written by startSession and
    // renewSession and nowhere else.
    public function bindAccessJTI(string $id, string $jti): void;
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
    // :: STRING, INT -> INT
    // CONDITIONAL WRITE. Marks the record used only if it is not already
    // marked, and returns the rows it changed: 1 when this call spent the
    // token, 0 when it was already spent or does not exist. The test and
    // the write are one indivisible operation — a binding that reads,
    // decides, then writes does not satisfy this port.
    public function markUsed(string $id, int $at): int;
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

interface UsedJTIStorage {
    // :: STRING -> ARRAY|NULL
    public function find(string $jti): ?array;
    // :: ARRAY -> VOID
    public function insert(array $record): void;
    // :: STRING, INT -> INT
    // CONDITIONAL WRITE, on the same terms as OneTimeTokenStorage::markUsed:
    // 1 when this call claimed the identifier, 0 when it was already
    // claimed or no record exists for it. Indivisible test-and-write.
    public function markConsumed(string $jti, int $at): int;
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

class CTGJWTService
{
    /* Constants */
    public const RESERVED_CLAIMS = ['iss','aud','sub','permissions','scoped_permissions','group_ids','scope','iat','exp','jti'];
    public const GRANT_KEYS      = ['permissions','scoped_permissions','group_ids'];
    public const SCOPES = ['full', 'mfa_pending'];

    // The value `JWT::$leeway` is set to for the duration of a decode
    // call, so the engine's own exp/nbf/iat comparisons can never fire
    // and this service's ordered checks are the only ones that decide.
    // `JWT::$timestamp` is pinned to the injected clock across the same
    // call, so the engine never reads wall time either; both are saved
    // and restored in a finally. See Engine Bindings → JWT.
    // NOTE: not a policy value — the configured leeway_seconds is what
    //       steps 8 and 9 of verify() apply.
    // NOTE: this was 315360000 (ten years) and that was too small — the
    //       engine compares `$timestamp - $leeway >= exp`, so any token
    //       more than the leeway out of range still fired. Half of
    //       PHP_INT_MAX cannot be exceeded by any representable
    //       timestamp, and `$timestamp ± ENGINE_LEEWAY` stays an int
    //       (no float overflow) for every timestamp under 2^62.
    public const ENGINE_LEEWAY = PHP_INT_MAX >> 1;

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: algorithm, keyring, active_key_id, issuer, audience,
    //           leeway_seconds, clock, random
    // NOTE: validates eagerly; throws SIGNING_KEY_INVALID / INVALID_ARGUMENT
    public function __construct(array $config);

    // :: STRING, GRANTS, STRING, INT, ?ARRAY -> {token:STRING, claims:ARRAY}
    // NOTE: $grants is a GRANTS array — all three of GRANT_KEYS must be
    //       present or INVALID_ARGUMENT is thrown before anything is
    //       signed. The service does not resolve roles, does not read
    //       groups, and does not enforce the two lists' disjointness.
    public function issue(string $subject, array $grants, string $scope, int $ttlSeconds, ?array $extraClaims = null): array;

    // :: STRING, ?STRING -> ARRAY
    public function verify(string $token, ?string $requiredScope = null): array;

    // :: VOID -> STRING
    public function activeKeyId(): string;

    // Static Factory Method :: ARRAY -> ctgJWTService
    public static function init(array $config): static;
}

class CTGTOTPService
{
    public const DIGITS = [6, 7, 8];
    public const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: totp_digits, totp_period, totp_algorithm, totp_window,
    //           totp_issuer_label, clock, random, base32
    // NOTE: `base32` is a CTGBase32Codec instance, injected like every
    //       other Util citizen — never constructed in here
    public function __construct(array $config);

    // :: VOID -> STRING
    public function generateSecret(): string;

    // :: STRING, STRING -> STRING
    public function provisioningURI(string $secret, string $accountLabel): string;

    // :: STRING, STRING, ?INT -> {valid:BOOL, time_step:INT}
    public function verify(string $secret, string $code, ?int $lastAcceptedStep = null): array;

    public static function init(array $config): static;
}

class CTGPermissionService
{
    // Sixteen entries: four resource families, four verbs each, in this
    // order. `groups:*` is LAST because it was appended — the order is
    // pinned by conformance cases and must not be resorted.
    public const ADMIN_PERMISSIONS = [
        'users:read','users:create','users:update','users:delete',
        'roles:read','roles:create','roles:update','roles:delete',
        'permissions:read','permissions:create','permissions:update','permissions:delete',
        'groups:read','groups:create','groups:update','groups:delete',
    ];
    public const USER_PERMISSIONS = [
        'profile:read','profile:update','password:change',
        'email:change','mfa:manage','sessions:manage',
    ];
    public const RESERVED_ROLES = ['admin', 'user'];

    // Both reserved roles are unscoped, fixed in code, and cannot be
    // made scoped by any route (Reserved Roles).
    public const RESERVED_ROLE_SCOPED = false;

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: roles (RoleStorage), groups (GroupStorage),
    //           permissions (PermissionStorage)
    // NOTE: any of the three absent -> INVALID_ARGUMENT at construction
    public function __construct(array $config);

    // :: [STRING], [INT] -> [STRING]
    // Direct roles first, then each group's roles in group order;
    // deduplicated by first occurrence. An id naming no group
    // contributes nothing and is not an error.
    public function effectiveRoles(array $roleNames, array $groupIds): array;

    // :: [STRING] -> [STRING]
    public function resolvePermissions(array $roleNames): array;

    // :: [STRING], [INT] -> GRANTS
    // {permissions, scoped_permissions, group_ids} — the two permission
    // lists disjoint, global subsuming scoped; group_ids echoed as
    // stored, deduplicated by first occurrence, never filtered
    public function resolveGrants(array $roleNames, array $groupIds): array;

    // :: ARRAY, STRING -> BOOL
    // Reads claims.permissions and NOTHING else. A permission present
    // only in claims.scoped_permissions never satisfies it.
    public function hasPermission(array $claims, string $permission): bool;

    // :: ARRAY, STRING -> BOOL
    // Stage 1 of every target-ful check: either list satisfies it
    public function hasPermissionInAnyForm(array $claims, string $permission): bool;

    // :: ARRAY, STRING, [INT] -> BOOL
    // Stage 2: global authority, or scoped authority plus a non-empty
    // intersection between $targetGroupIds and claims.group_ids
    public function hasPermissionOver(array $claims, string $permission, array $targetGroupIds): bool;

    // :: ARRAY, [STRING], ?BOOL -> BOOL
    // $scoped defaults to false — the global form. Global form tests
    // hasPermission per entry; scoped form tests
    // hasPermissionInAnyForm per entry. The permissions:create widening
    // is tested with hasPermission in BOTH forms.
    public function mayGrant(array $actor, array $permissions, bool $scoped = false): bool;

    // :: ARRAY, STRING -> BOOL
    public function mayDelegateRole(array $actor, string $roleName): bool;

    // :: ARRAY, ARRAY -> BOOL
    // True when mayDelegateRole holds for every name in $group['roles']
    public function mayDelegateGroup(array $actor, array $group): bool;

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
    public function claimJTI(string $jti, string $purpose, string $userId, int $expiresAt): void;

    // :: STRING, STRING, STRING, INT -> INT
    public function recordJTIFailure(string $jti, string $purpose, string $userId, int $expiresAt): int;

    public static function init(array $config): static;
}
```

### `CTG\Userbase\Services\CTGAuthOps` — the Auth Flows table

```php
namespace CTG\Userbase\Services;

class CTGAuthOps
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

    // :: ARRAY -> ARRAY|NULL
    // Session Identity: the caller's own refresh record, resolved from the
    // presented access token's `jti` claim, or NULL when it cannot be
    // identified. Positional, like checkAttempt/startSession/renewSession
    // — it takes a claim array, not an operation input map.
    public function sessionOfActor(array $actor): ?array;

    /* Authentication lifecycle — no permission required */

    // :: {email:STRING, password:STRING, name?:?STRING, ip:?STRING} -> {status:STRING}
    public function register(array $input): array;

    // :: {token:STRING} -> profile
    public function verifyEmail(array $input): array;

    // :: {email:STRING, password:STRING, ip:?STRING, user_agent?:?STRING} -> loginResult
    public function login(array $input): array;

    // :: {mfa_token:STRING, code?:STRING, recovery_code?:STRING, ip:?STRING, user_agent?:?STRING} -> authenticated
    public function verifyMFA(array $input): array;

    // :: {refresh_token:STRING, ip:?STRING, user_agent?:?STRING} -> authenticated
    public function refresh(array $input): array;

    // :: {refresh_token:STRING} -> {status:STRING}
    public function logout(array $input): array;

    // :: {email:STRING, ip:?STRING} -> {status:STRING}
    public function forgotPassword(array $input): array;

    // :: {token:STRING, new_password:STRING, code?:STRING, recovery_code?:STRING, ip:?STRING} -> {status:STRING}
    public function resetPassword(array $input): array;

    /* Email-token operations — no permission required */

    // :: {token:STRING} -> profile
    // NOTE: revokes EVERY session — unauthenticated, so no caller session
    //       is identifiable and nothing is spared
    public function confirmEmailChange(array $input): array;

    // :: {token:STRING} -> {status:STRING}
    public function revertEmailChange(array $input): array;

    /* Self-service — each gated by one reserved `user` permission */

    // :: {actor:ARRAY} -> {provisioning_uri:STRING, secret:STRING}   [mfa:manage]
    public function setupMFA(array $input): array;

    // :: {actor:ARRAY, code:STRING} -> {recovery_codes:[STRING]}     [mfa:manage]
    public function confirmMFA(array $input): array;

    // :: {actor:ARRAY, password:STRING, code?:STRING, recovery_code?:STRING} -> profile   [mfa:manage]
    public function disableMFA(array $input): array;

    // :: {actor:ARRAY, current_password:STRING, new_password:STRING} -> {status:STRING}   [password:change]
    // NOTE: spares the session sessionOfActor($actor) names; a NULL spares nothing
    public function changePassword(array $input): array;

    // :: {actor:ARRAY} -> [sessionSummary]                          [sessions:manage]
    // NOTE: `current` is true for the record sessionOfActor($actor) names
    public function listSessions(array $input): array;

    // :: {actor:ARRAY, session_id:STRING} -> {status:STRING}          [sessions:manage]
    public function revokeSession(array $input): array;

    // :: {actor:ARRAY} -> {status:STRING, count:INT}                [sessions:manage]
    // NOTE: spares the session sessionOfActor($actor) names; a NULL spares nothing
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

### `CTG\Userbase\Services\CTGAdminOps` — the Administration Flows table

```php
namespace CTG\Userbase\Services;

class CTGAdminOps
{
    public const ADMIN_LIST_DEFAULT_LIMIT = 50;
    public const ADMIN_LIST_MAX_LIMIT = 200;

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes the same shared configuration map as CTGAuthOps,
    // plus the bound CTGAuthOps instance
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

    // :: {actor:ARRAY, name:STRING, permissions:[STRING], scoped:BOOL} -> roleEntry   [roles:create]
    // NOTE: `scoped` is REQUIRED and is never coerced or defaulted
    public function createRole(array $input): array;

    // :: {actor:ARRAY, name:STRING, permissions:[STRING], scoped:BOOL} -> roleEntry   [roles:update]
    // NOTE: `scoped` is REQUIRED and is never coerced or defaulted
    public function updateRole(array $input): array;

    // :: {actor:ARRAY, name:STRING} -> {status:STRING}                [roles:delete]
    public function deleteRole(array $input): array;

    // :: {actor:ARRAY} -> [groupEntry]                                [groups:read]
    public function listGroups(array $input): array;

    // :: {actor:ARRAY, group_id:INT} -> groupEntry                    [groups:read]
    public function getGroup(array $input): array;

    // :: {actor:ARRAY, name:STRING, roles?:[STRING]} -> groupEntry    [groups:create]
    public function createGroup(array $input): array;

    // :: {actor:ARRAY, group_id:INT, name?:STRING, roles?:[STRING]} -> groupEntry   [groups:update]
    public function updateGroup(array $input): array;

    // :: {actor:ARRAY, group_id:INT} -> {status:STRING}               [groups:delete]
    public function deleteGroup(array $input): array;

    // :: {actor:ARRAY, group_id:INT, user_id:STRING} -> {status:STRING}   [groups:update]
    public function addGroupMember(array $input): array;

    // :: {actor:ARRAY, group_id:INT, user_id:STRING} -> {status:STRING}   [groups:update]
    public function removeGroupMember(array $input): array;

    // :: {actor:ARRAY} -> [permissionEntry]                           [permissions:read]
    public function listPermissions(array $input): array;

    // :: {actor:ARRAY, name:STRING} -> permissionEntry                [permissions:create]
    public function createPermission(array $input): array;

    // :: {actor:ARRAY, name:STRING, new_name:STRING} -> permissionEntry  [permissions:update]
    // NOTE: validates BOTH `name` and `new_name` against the permission
    //       string rule as step 1 — before the reserved check and
    //       before any registry lookup. A malformed `name` is
    //       INVALID_ARGUMENT, never PERMISSION_NOT_FOUND.
    public function updatePermission(array $input): array;

    // :: {actor:ARRAY, name:STRING} -> {status:STRING}                [permissions:delete]
    public function deletePermission(array $input): array;

    /* The two-stage check — see The Two-Stage Check and the
       Missing-Target Rule. Private, declared once, called from every
       target-ful operation in this class. */

    // :: ARRAY, STRING -> VOID
    // Stage 1. Throws PERMISSION_DENIED before any storage is read.
    private function _requireAnyForm(array $actor, string $permission): void;

    // :: ARRAY, STRING, ?ARRAY, [INT], STRING -> VOID
    // Stage 2 plus the Missing-Target Rule. $record is the loaded
    // target or null; $targetGroupIds is its membership ([$group['id']]
    // when the target is a group). Throws $notFoundType or
    // PERMISSION_DENIED per the rule when $record is null, and
    // PERMISSION_DENIED when overlap fails.
    private function _requireOver(array $actor, string $permission, ?array $record, array $targetGroupIds, string $notFoundType): void;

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

class CTGBase32Codec
{
    // RFC 4648 §6 alphabet, uppercase, no padding
    public const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes nothing; the config argument exists so the class is
    // constructed like every other Util citizen
    public function __construct(array $config = []);

    // :: STRING -> STRING
    // Raw octets to uppercase unpadded base32
    public function encode(string $bytes): string;

    // :: STRING -> STRING
    // Uppercase unpadded base32 to raw octets
    // NOTE: throws INVALID_ARGUMENT on a character outside ALPHABET
    public function decode(string $text): string;

    // Static Factory Method :: ARRAY -> ctgBase32Codec
    public static function init(array $config = []): static;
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

Each takes `['db' => CTGDB, 'random' => RandomSource, 'clock' => Clock]`
and implements the matching contract. Schema in
[MySQL Schema](#mysql-schema).

**All three keys are required on all nine**, including the storages that
never stamp a time and the ones whose every time-bearing method already
takes an `at` argument — the same uniform terms `random` is already bound
on, and the design doc's The Storage Ports and the Time Source states it
that way. An absent or wrongly typed `clock` is `INVALID_ARGUMENT` at
construction, naming the binding, exactly as `db` and `random` already
are. **There is no default, no `?? CTGSystemClock::init()` fallback, and
no wall-clock read anywhere in `CTG\Userbase\Storage`**: a fallback is a
`time()` call a conformance run can neither see nor replace, which is
what Release Gate 1 greps for and what the amended gate now names the
storage layer as the most likely site of.

Three statements in this namespace stamp a time on their own account,
and all three take it from `$this->_clock->now()`:
`CTGMySQLUserStorage::removeRoleFromAll` and
`CTGMySQLGroupStorage::removeRoleFromAll` (each writes `updated_at` on
the rows it strips) and `CTGMySQLRecoveryCodeStorage::replaceAllForUser`
(which writes `created_at` on the codes it inserts). Every other
timestamp any storage writes arrives as an `at` argument from the caller.

```php
namespace CTG\Userbase\Storage;

class CTGMySQLUserStorage           implements Interfaces\UserStorage { public function __construct(array $config); public static function init(array $config): static; /* contract methods */ }
class CTGMySQLRoleStorage           implements Interfaces\RoleStorage { /* … */ }
class CTGMySQLGroupStorage          implements Interfaces\GroupStorage { /* … */ }
class CTGMySQLPermissionStorage     implements Interfaces\PermissionStorage { /* … */ }
class CTGMySQLRefreshTokenStorage   implements Interfaces\RefreshTokenStorage { /* … */ }
class CTGMySQLOneTimeTokenStorage   implements Interfaces\OneTimeTokenStorage { /* … */ }
class CTGMySQLRecoveryCodeStorage   implements Interfaces\RecoveryCodeStorage { /* … */ }
class CTGMySQLLoginAttemptStorage   implements Interfaces\LoginAttemptStorage { /* … */ }
class CTGMySQLUsedJTIStorage        implements Interfaces\UsedJTIStorage { /* … */ }
```

These are `Util`-class citizens in the same sense: instantiated by the
caller, passed in by interface, never reached for from inside a service.

### `CTG\Userbase\Endpoints` — endpoint layer

```php
namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGAPIServer;
use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\APIServer\CTGServerError;
use CTG\APIServer\CTGValidator;
use CTG\Userbase\CTGUserbaseError;

// All-static; never instantiated, so no constructor and no init
class CTGUserbaseCookie
{
    public const NAME = 'refresh_token';
    public const PATH = '/auth';

    // :: STRING, INT -> STRING
    // Complete Set-Cookie header value with HttpOnly, Secure,
    // SameSite=Strict, Path, and Max-Age
    public static function refreshCookie(string $token, int $maxAgeSeconds): string;

    // :: VOID -> STRING
    // Same construction, empty value, Max-Age=0
    public static function clearRefreshCookie(): string;
}

class CTGUserbaseHTTP
{
    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: auth_operations (CTGAuthOps),
    //           admin_operations (CTGAdminOps),
    //           jwt (CTGJWTService),
    //           clock (Interfaces\Clock),
    //           expose_error_details (BOOL, default false)
    public function __construct(array $config);

    // :: VOID -> ctgAuthOps
    public function auth(): CTGAuthOps;

    // :: VOID -> ctgAdminOps
    public function admin(): CTGAdminOps;

    // :: VOID -> INT
    // Current time from the bound Clock — the endpoint layer's only
    // time source, used for the cookie's Max-Age computation
    // NOTE: never time() — Release Gate 1 confines the platform clock
    //       to CTG\Userbase\Util
    public function now(): int;

    // The wire-type collapse: internal type => the type the envelope
    // reports. A type absent from this map goes out under its own name.
    // NOTE: the map is the ONLY place the collapse happens; the thrown
    //       CTGUserbaseError keeps its precise type all the way out
    public const WIRE_TYPES = ['SESSION_NOT_OWNED' => 'SESSION_NOT_FOUND'];

    // :: ctgUserbaseError, ?BOOL -> {status:INT, envelope:ARRAY|STRING}
    // Pure mapping — the design doc's toHTTPError. The envelope's `type`
    // is WIRE_TYPES[$e->type] ?? $e->type; nothing else reads that map.
    public function toHTTPError(CTGUserbaseError $e, ?bool $expose = null): array;

    // :: STRING -> (STRING -> ARRAY)
    // Builds the onAuth verifier for one required scope
    // NOTE: returns the claim ARRAY on success and THROWS CTGUserbaseError
    //       otherwise — api-server 2.0 turns a throw and a non-ARRAY
    //       return into the same 401, so the two are indistinguishable
    public function verifier(string $requiredScope): callable;

    // :: ARRAY, STRING -> ARRAY
    // Builds the CTGAPIServer config map one entry-point file hands to
    // CTGAPIServer::init: the deployment's cors and max_body_size, this
    // object's expose_error_details, acceptedContentTypes forced to
    // ['application/json'], and onAuth bound to verifier($requiredScope)
    // NOTE: the one place the JSON-only posture is written — no entry
    //       point repeats it and none can widen it
    // NOTE: every entry point gets a verifier, public ones included; it
    //       is invoked only for a method carrying ['auth' => true]
    public function buildServerConfig(array $deployment, string $requiredScope = 'full'): array;

    // :: MIXED, INT, ARRAY<STRING,STRING|[STRING]> -> ctgResponse
    public function success(mixed $result, int $status = 200, array $headers = []): CTGResponse;

    // :: ARRAY<STRING,STRING|[STRING]> -> ctgResponse
    public function noContent(array $headers = []): CTGResponse;

    // :: ctgUserbaseError, ARRAY<STRING,STRING|[STRING]> -> NEVER
    // Turns a core error into what the client sees and THROWS it — every
    // failure shape, without exception
    // NOTE: a MAP-shaped envelope becomes new CTGServerError(type, message,
    //       status, details, headers)
    // NOTE: the plain-STRING 401 envelope becomes
    //       CTGServerError::unauthenticated(message, headers), the only
    //       producer of api-server 2.1's STRING result form
    // NOTE: the lifecycle emits either one, gates details against the
    //       server's expose_error_details, and sends the error's headers
    // NOTE: the call site stays `return $http->failure($e)` — the return
    //       is dead syntax kept for symmetry with success() / noContent()
    public function failure(CTGUserbaseError $e, array $headers = []): never;

    // :: VOID -> STRING|NULL
    public static function clientIp(): ?string;

    public static function init(array $config): static;
}

// One class per URL, all-static; never instantiated, so no constructor
// and no init. One method per HTTP verb the path binds, named for the
// verb, each returning a CTGEndpoint that declares its own parameters
// and then binds that one verb. Twenty-eight of them; the full list is
// Endpoint file layout.
class CTGUserbaseAuthLogin
{
    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /auth/login
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint;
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
    // Group names share the role name rule verbatim (Validation Rules
    // → Group Names). It is a separate method rather than an alias so
    // that the one sentence the design doc says to change if the rules
    // ever diverge has exactly one call site here.
    public static function groupName(): CTGValidator;

    // :: VOID -> ctgValidator
    // A storage-assigned integer; no format rule beyond being an int.
    // CTGValidator::int() accepts the decimal-string form a query
    // parameter always arrives in.
    public static function groupId(): CTGValidator;

    // :: VOID -> ctgValidator
    // STRICT boolean: is_bool only. NOT CTGValidator::bool(), which
    // preps the strings "true"/"false" into booleans — the design doc
    // requires `scoped: "true"` to be a 400 keyed `scoped`, uncoerced
    // (Role Scope Flag). Used for `scoped` and nothing else.
    public static function strictBool(): CTGValidator;

    // :: VOID -> ctgValidator
    public static function permissionString(): CTGValidator;

    // :: VOID -> ctgValidator
    // A list whose every entry satisfies the permission string rule
    public static function permissionStringList(): CTGValidator;

    // :: VOID -> ctgValidator
    // Exact-match allowlist of pending | active | locked
    public static function status(): CTGValidator;

    // :: VOID -> ctgValidator
    // Lenient boolean for `email_verified`, whose strictness the design
    // doc does not pin. `scoped` must NOT use it — see strictBool().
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
class CTGCountingHasher    implements Interfaces\PasswordHasher { public function verifyCalls(): int; public function calls(string $method): int; }
class CTGParityHasher      implements Interfaces\PasswordHasher { }
class CTGIdentityCipher    implements Interfaces\SecretCipher   { }
class CTGRecordingMailer   implements Interfaces\Mailer         { public function sent(): array; public function throwOnSend(bool $on): static; }
class CTGFixedGrants       { /* claim and grant fixtures — see below; not a contract implementation */ }
class CTGMemoryUserStorage         implements Interfaces\UserStorage {
    // NOTE: holds memberships itself and has no referential integrity,
    //       so it must do by hand what the MySQL binding's foreign keys
    //       do: delete() drops the user's memberships with the record,
    //       and every group_ids it returns is sorted ASCENDING BY ID,
    //       matching CTGMySQLUserStorage's assembly order. It is also
    //       the only binding in which a membership can name a group
    //       that does not exist — which is where the design doc's
    //       unknown-group rule is asserted.
    // :: STRING -> INT
    public function calls(string $method): int;
    // :: VOID -> [STRING]
    // Ids passed to update() or delete(), in call order, duplicates kept
    public function modifiedIds(): array;
}
class CTGMemoryRoleStorage         implements Interfaces\RoleStorage         { public function calls(string $method): int; }
class CTGMemoryGroupStorage        implements Interfaces\GroupStorage {
    // NOTE: assigns storage-assigned integer ids that are STABLE within
    //       a case — a counter reset at construction, not a hash or a
    //       random — because conformance asserts a token's group_ids
    //       claim by value. findByName enforces name uniqueness and
    //       insert returns the id it assigned, per the contract.
    // :: STRING -> INT
    public function calls(string $method): int;
    // :: VOID -> [INT]
    // Ids passed to update() or delete(), in call order, duplicates kept
    public function modifiedIds(): array;
}
class CTGMemoryPermissionStorage   implements Interfaces\PermissionStorage   { public function calls(string $method): int; }
class CTGMemoryRefreshTokenStorage implements Interfaces\RefreshTokenStorage { public function calls(string $method): int; }
class CTGMemoryOneTimeTokenStorage implements Interfaces\OneTimeTokenStorage {
    // NOTE: models the conditional write — markUsed() returns 1 only when
    //       it finds the record unspent and changes it, and 0 on every
    //       later call and for an unknown id, leaving the used_at the
    //       first call wrote untouched.
    // :: STRING -> INT
    public function calls(string $method): int;
    // :: ?BOOL -> $this
    // Forces markUsed() to change nothing and return 0 while findByHash()
    // still reports the record unspent — the arranged disagreement between
    // the read and the write, which is the only way a single-process run
    // can exercise the race the conditional write exists to close.
    public function forceUnchanged(bool $on = true): static;
}
class CTGMemoryRecoveryCodeStorage implements Interfaces\RecoveryCodeStorage { public function calls(string $method): int; }
class CTGMemoryLoginAttemptStorage implements Interfaces\LoginAttemptStorage { public function calls(string $method): int; }
class CTGMemoryUsedJTIStorage      implements Interfaces\UsedJTIStorage {
    // NOTE: models the conditional write — markConsumed() returns 1 only
    //       when it finds the identifier unclaimed and changes it, and 0
    //       on every later call and for an unknown jti, leaving the
    //       consumed_at the first call wrote untouched.
    // :: STRING -> INT
    public function calls(string $method): int;
    // :: ?BOOL -> $this
    // Forces markConsumed() to change nothing and return 0 while find()
    // still reports consumed_at null — the same arranged disagreement.
    public function forceUnchanged(bool $on = true): static;
}
```

**Every storage double assigns ids, and honours a caller-supplied one
where the port allows.** `CTGMemoryUserStorage::insert` and
`CTGMemoryGroupStorage::insert` both keep a non-empty `id` present on the
record they are handed and mint one only when the key is absent or empty
— `CTGMemoryUserStorage` a `u`-prefixed counter, `CTGMemoryGroupStorage`
its stable integer counter. This is what lets a case seed a world with
ids it can name, and it matches `CTGMySQLUserStorage`, whose `insert`
mints a random hex id only when the caller supplied none. `GroupStorage`
is still storage-assigned as a *contract*: `insert` returns the id it
stored, no library caller supplies one, and a case that does is stating
a fixture, not exercising a route. The two doubles must agree on this —
a double that silently overwrote a supplied id would make the same
fixture mean different things on the two sides.

Every double additionally exposes `throwOn(string $method): static`, so
the design doc's "storage double set to throw on any method" release
gates (Release Gates 7, 8, and 9; Reserved Roles cases) are expressible.

`CTGFixedGrants` is not a contract implementation and holds no storage.
It builds the **claim arrays** the scoped-authority cases are written
against, so that a case naming an actor does not have to hand-assemble
three keys and risk omitting one:

```php
namespace CTG\Userbase\Testing;

class CTGFixedGrants
{
    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes: issuer?, audience?, scope? — the claim-envelope
    //           defaults every claims() call inherits
    public function __construct(array $config = []);

    // :: {permissions?:[STRING], scoped_permissions?:[STRING],
    //     group_ids?:[INT], sub?:STRING, scope?:STRING} -> ARRAY
    // Returns a full claim array. Every absent list defaults to [],
    // never to an absent key — the Three List Claims Are Always
    // Present rule holds for fixtures too, so a case that means
    // "absent" must delete the key deliberately.
    public function claims(array $parts = []): array;

    // :: {permissions?:[STRING], scoped_permissions?:[STRING],
    //     group_ids?:[INT]} -> GRANTS
    // The three-key GRANTS array, for handing straight to issue()
    public function grants(array $parts = []): array;

    // Static Factory Method :: ARRAY -> ctgFixedGrants
    public static function init(array $config = []): static;
}
```

It is **instantiable, with instance methods and an `init`**, like every
other `Testing` citizen. Making it all-static was considered and
refused: the two exemptions from the `init` rule elsewhere in this spec
(`CTGUserbaseCookie`, `CTGUserbaseValidators`) are pure functions of
their arguments with nothing a deployment could configure, whereas a
claim envelope carries an issuer, an audience, and a scope that a case
may want to fix once and reuse. Holding those on a constructed instance
is what keeps a case from repeating them, and it keeps the `Testing`
namespace uniform: every class in it is constructed and passed, none is
reached for statically.

It exists for the same reason the `calls()` surface does: the design
doc's scoped cases name actors like "`scoped_ua` holds `users:read` and
`users:update` only in `scoped_permissions`, with `group_ids: [1]`",
and an actor assembled by hand in each case is one omitted
`scoped_permissions` key away from a test that passes for the wrong
reason.

### The recording surface

`calls(string $method): int` returns how many times that contract method
has been invoked on the double since it was constructed; an unrecorded
method name returns `0`. It is on **every** memory double, uniformly, so
a case never has to ask which doubles happen to count.
`CTGMemoryUserStorage` adds `modifiedIds(): array`, the ids passed to
`update()` or `delete()` in call order.

These exist because a family of conformance assertions is about **how
many times** something was touched, not about the value that came back,
and is otherwise inexpressible:

| Assertion | Expressed as |
|-----------|--------------|
| `redeem` resolves a code in a **single** lookup — the whole reason `findUnusedByHash` was dropped | `$recoveryCodes->calls('findByHash') === 1` |
| `deleteRole` strips the name via **one** atomic operation per side, not a scan | `$users->calls('removeRoleFromAll') === 1` and `$groups->calls('removeRoleFromAll') === 1` and `$users->calls('list') === 0` |
| `deleteGroup` strips the id via **one** atomic operation | `$users->calls('removeGroupFromAll') === 1` |
| An idempotent membership call writes **nothing** | `$users->calls('update') === 0` after re-adding an existing member |
| Non-holders are **never written** by a role-deletion cascade | `$users->modifiedIds()` contains no non-holder id |
| `register` performs the **same hashing work on every branch** — the parity that closes the account-existence timing oracle | `$hasher->calls('hash') === 1` after each of the four branches: fresh, pending resend, active collision, locked collision |
| A second consumption of a one-time token is decided by the **write**, not the read | `$oneTimeTokens->forceUnchanged()` then `consumeOneTimeToken` — the purpose's already-used error, and the record is not returned |
| A second claim of a JTI is decided by the **write**, not the read | `$usedJTIs->forceUnchanged()` then `claimJTI` — `MFA_TOKEN_CONSUMED`, and through `verifyMFA` no session is started |

The same surface covers the design doc's several "assert that `update` is
never called" cases — the unknown-stored-status, zero-roles, and
idempotent-membership families — which currently need a bespoke double
per case. `CTGMemoryGroupStorage` carries `modifiedIds()` for the same
reason `CTGMemoryUserStorage` does: the group-side role-deletion cascade
has to leave non-conferring groups unwritten, and "unwritten" is only
assertable by recording which ids were touched.

---

## Pinned Dependencies

The CTG zero-dependency rule is suspended for exactly two packages,
because the design doc **mandates delegation**: "A conforming
implementation must not implement these protocols itself"
(Core Concepts 2; Not Part of the API — "Own JWT encoder/decoder", "Own
HOTP/TOTP algorithm"; Adaptation Notes).

| Dependency | Constraint | Why | Design-doc authority |
|-----------|-----------|-----|----------------------|
| `firebase/php-jwt` | `^7.0` | RFC 7519 signing/verification | Adaptation Notes → JWT engine |
| `spomky-labs/otphp` | `^11.3` | RFC 6238/4226 code derivation | Adaptation Notes → TOTP engine |
| `ext-sodium` | bundled | `SecretCipher` AEAD | Adaptation Notes → Storage (the cipher is a contract) |
| `ext-json`, `ext-mbstring`, `ext-pdo` | bundled | envelopes, code-point counting, storage | — |
| `ctg/php-db` | `^2.0` (path/lib) | `CTGDB` storage implementations | binding decision, this spec |
| `ctg/php-api-server` | `^2.1` (path/lib) | endpoint layer | binding decision, this spec |
| `ctg/php-test` | `^2.2` dev | conformance + staging suites | CTG standard |

`ctg/php-api-server` is pinned at `^2.1`, tag **2.1.0** (commit
`0c6a082`). 1.1.0 delivered the four additions this spec originally
worked around — `CTGRequest::cookies()`, list-valued custom response
headers with `Set-Cookie` as contract, `CTGResponse::raw()`, and the
`acceptedContentTypes` config key. 2.0.0 delivers the three the endpoint
layer still worked around after that: the **open `CTGServerError` type
set**, so this library's own error type names reach the client through
the library's own envelope; **headers on a thrown typed error**; and
**`CTGAPIServer::compose()`**, which makes a parameter belong to the
method that declared it. It is a breaking major — the namespace,
`CTGCORSPolicy`, the three `CTGResponse` factories, the config's owner,
and `run()`'s owner all moved — and `^2.1` excludes 1.x deliberately:
there is no shim and no alias, so nothing in this spec is written
against both.

**2.1.0 is additive over 2.0.0** — no signature changed, no behavior
changed, and every response this library emitted under 2.0 is
byte-identical under 2.1. It delivers the one thing the 2.0 binding still
worked around: `CTGServerError::unauthenticated(message, headers)` and
the **string result form** it alone produces, read back through
`isStringResult()`. That is what makes the design doc's authorization
envelope, `{"success":false,"result":"Authorization token required"}`,
throwable, which removes the last returned `CTGResponse::initRaw()` from
this library and collapses `failure()` to one shape. See
[Failure emission](#failure-emission) and
[JC-24](#language-specific-decisions).

`firebase/php-jwt` is pinned at `^7.0`, installed at **7.1.0**. It was
originally `^6.10`, and the range was withdrawn: **CVE-2025-45769**
(advisory `PKSA-y2cr-5h3j-g3ys`, "php-jwt contains weak encryption") has
an affected range of `<7.0.0`, so every version `^6.10` could select was
covered by a published advisory. A credential library does not pin into
such a range, and composer 2.10 refuses to install it. `^7.0` is a
breaking major for this spec in one respect only — see
[Engine Bindings → JWT](#jwt--firebasephp-jwt) for the three 7.x
behaviors the binding now accounts for, and JC-28.

**Nothing else.** No PSR interfaces, no UUID package, no mail library, no
framework, and **no base32 package** — including
`ParagonIE\ConstantTime\Base32`, which arrives as a transitive
dependency of otphp and is deliberately not used. The suspension is for
exactly two packages, each because the design doc mandates delegating a
protocol; base32 is an alphabet and a bit-regrouping loop, so it is
`Util\CTGBase32Codec` (see Engine Bindings → TOTP). Relying on
a transitive dependency would also mean a package we do not pin could
change `generateSecret`'s output, which conformance asserts
byte-for-byte.

### composer.json

Package name follows the sibling convention (`ctg/php-db`,
`ctg/php-api-server`):

```json
{
    "name": "ctg/php-userbase",
    "version": "1.0.0",
    "description": "Complete user-base management: identity, TOTP MFA, JWT sessions with rotating refresh, role-based authorization with scoped roles and groups, and administration",
    "type": "library",
    "license": "MIT",
    "repositories": [
        {
            "type": "path",
            "url": "lib/ctg-php-test",
            "options": { "symlink": true }
        }
    ],
    "autoload": {
        "psr-4": {
            "CTG\\Userbase\\": "src/",
            "CTG\\DB\\": "lib/ctg-php-db/src/",
            "CTG\\APIServer\\": "lib/ctg-php-api-server/src/"
        }
    },
    "autoload-dev": {
        "psr-4": {
            "CTG\\Test\\": "lib/ctg-php-test/src/"
        }
    },
    "require": {
        "php": ">=8.2",
        "ext-json": "*",
        "ext-mbstring": "*",
        "ext-pdo": "*",
        "ext-sodium": "*",
        "firebase/php-jwt": "^7.0",
        "spomky-labs/otphp": "^11.3"
    },
    "require-dev": {
        "ctg/php-test": "^2.2"
    }
}
```

There is **no `files` autoload entry.** api-server 2.0's recommended
layout loads its endpoint producers that way because it writes them as
named functions, which PSR-4 cannot autoload. This library writes them as
static methods on per-URL classes in `CTG\Userbase\Endpoints`, so the
existing PSR-4 map already reaches them and an entry point names a class
rather than requiring a path. See [Endpoint file layout](#endpoint-file-layout)
and [JC-25](#language-specific-decisions).

`ctg/php-test` is **`require-dev`**, and `CTG\Test\` is mapped in
**`autoload-dev`**, because it is the test framework and nothing in
`src/` references it. The dependency table already marks it `dev`; this
is the manifest saying the same thing, so that installing this package
into an application does not put a test framework on its autoloader.
`CTG\Userbase\Testing` is **not** dev-only and stays in `autoload` — the
doubles ship, because a downstream package binding these ports writes
its own cases against them.

The **`repositories`** entry is what makes `require-dev`'s
`ctg/php-test` resolvable: no `ctg/*` package is published to Packagist,
so a `path` repository pointing at the vendored copy is the only way the
constraint can be satisfied. It is needed for `ctg/php-test` alone —
`ctg/php-db` and `ctg/php-api-server` are not `require`d at all, they are
reached by PSR-4 into `lib/`. The `autoload-dev` mapping is kept even
though the path package supplies its own: the two agree, and the map is
what the spec reads as the authority on where `CTG\Test\` lives.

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
│   ├── Interfaces/      (14 interfaces, one file each)
│   ├── Services/        (CTGJWTService, CTGTOTPService,
│   │                     CTGPermissionService, CTGRecoveryCodeService,
│   │                     CTGTokenLifecycle, CTGAuthOps,
│   │                     CTGAdminOps)
│   ├── Util/            (CTGSystemClock, CTGSystemRandom,
│   │                     CTGPasswordHasher, CTGSodiumSecretCipher,
│   │                     CTGBase32Codec)
│   ├── Storage/         (9 CTGMySQL*Storage)
│   ├── Endpoints/       (CTGUserbaseCookie, CTGUserbaseHTTP,
│   │                     CTGUserbaseValidators at the root; the 28
│   │                     all-static per-URL producer classes in
│   │                     lowercase route folders mirroring public/ —
│   │                     auth/, auth/mfa/, mfa/, password/, me/,
│   │                     me/email/, admin/, admin/group/ — loaded via
│   │                     a composer classmap entry so folder names
│   │                     match URL segments while the namespace stays
│   │                     flat CTG\Userbase\Endpoints)
│   └── Testing/         (15 doubles + CTGFixedGrants)
├── schema/
│   └── mysql.sql
├── bootstrap.php        (deployment wiring template; outside public/)
├── public/              (28 entry-point files — see Endpoint file layout)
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
| `[int]` | `array<int,int>` | list, sequential integer keys, order significant |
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
    'name' => ?string, 'roles' => array<int,string>,
    'group_ids' => array<int,int>, 'status' => string,
    'email_verified_at' => ?int, 'totp_secret_enc' => ?string,
    'totp_enabled' => bool, 'totp_last_step' => ?int,
    'pending_email' => ?string, 'created_at' => int, 'updated_at' => int,
];
$refreshTokenRecord = [
    'id','user_id','token_hash','expires_at','revoked_at','replaced_by_id',
    'parent_id','access_jti','user_agent','ip','created_at','last_used_at',
];   // access_jti: ?string — the jti of the access token issued alongside
     // this record, written by bindAccessJTI and read by findByAccessJTI
$oneTimeTokenRecord = ['id','user_id','purpose','token_hash','payload','expires_at','used_at','created_at'];
$recoveryCodeRecord = ['id','user_id','code_hash','used_at','created_at'];
$loginAttemptRecord = ['identifier','ip','success','created_at'];
$usedJTIRecord      = ['jti','purpose','user_id','failure_count','consumed_at','expires_at'];
$roleRecord         = ['name','permissions','scoped','created_at','updated_at'];
$groupRecord        = ['id','name','roles','created_at','updated_at'];
$permissionRecord   = ['id','name','created_at','updated_at'];

$grants       = ['permissions','scoped_permissions','group_ids'];   // GRANTS
$claims       = ['iss','aud','sub','permissions','scoped_permissions','group_ids','scope','iat','exp','jti'];
$sessionState = ['access_token','access_expires_at','refresh_token','refresh_expires_at'];
$authenticated= ['user' => $profile, 'state' => $sessionState];
$profile      = ['id','email','name','roles','group_ids','totp_enabled','email_verified'];
$sessionSummary = ['id','ip','user_agent','created_at','last_used_at','current'];
$roleEntry      = ['name','permissions','scoped','reserved'];
$groupEntry     = ['id','name','roles'];
$permissionEntry= ['id','name','reserved'];
```

`$groupRecord['id']` and `$userRecord['group_ids']`'s entries are PHP
`int`, not numeric strings, everywhere above the storage boundary. A
storage class that returns `"7"` is non-conforming: `hasPermissionOver`
intersects the two lists, and `in_array` under `strict_types` still
compares loosely unless the third argument is passed — so the
intersection is specified as `array_intersect` over two `int` lists and
the storage class is where the cast happens. See
[JC-19](#language-specific-decisions).

`$userRecord['group_ids']` is **assembled** by the storage class, not
stored as a column: memberships are rows in a junction table (see
[Why membership is a junction table](#why-membership-is-a-junction-table)).
Nothing above the storage boundary knows that — the key is present on
every user record, ordered ascending by id, and `[]` when the user
belongs to no group.

#### The three list claims, and `group_ids`, are always present

`permissions`, `scoped_permissions`, and `group_ids` are written into
every issued token including the MFA challenge, and an empty one is `[]`
— never an absent key, never `null`. `verify` step 5's presence check
covers all three. The same rule governs `$userRecord['group_ids']` and
`$profile['group_ids']`: the key is always there, and `[]` is the whole
of "belongs to no group". This is the "key always present" rule above,
applied to the three keys most likely to be dropped by a JSON round trip
that turns an empty PHP list into an omitted field.

#### GRANTS

`$grants` is the structure `resolveGrants` produces and `issue` signs.
It is named, because three methods take or return it and a bare `ARRAY`
in their signatures says nothing about which three keys:

```
GRANTS :: { permissions: ARRAY<STRING>,
            scoped_permissions: ARRAY<STRING>,
            group_ids: ARRAY<INT> }
```

`GRANTS` is the name used in the Hindley-Milner signature comments of
`CTGJWTService::issue`, `CTGPermissionService::resolveGrants`, and
`CTGFixedGrants::grants`. It is a **notation**, not a class: like every
other shape here it is a plain PHP array (see
[JC-2](#language-specific-decisions)), and nothing checks it at runtime
beyond `issue`'s presence test.

All three keys are always present, and an empty one is `[]` — the same
rule the three list claims follow, for the same reason. `issue`
validates only that presence: it does not resolve, does not read group
storage, and does not enforce the two lists' disjointness, which is
`resolveGrants`'s job (Jwt Service → issue).

`Login result` is the one discriminated union
(Data Shapes → `mfa_required` Is a Discriminant):

```php
// challenge branch — exactly these three keys
['mfa_required' => true,  'mfa_token' => string, 'mfa_expires_at' => int]
// completed branch — exactly these three keys
['mfa_required' => false, 'user' => $profile, 'state' => $sessionState]
```

`verifyMFA` and `refresh` return `$authenticated` and carry **no**
`mfa_required` key at all.

Lists returned by the library (`permissions`, `roles`, `[profile]`) are
always re-indexed with `array_values` before returning, so a JSON encode
never turns a filtered list into an object.

---

## Configuration Map

One PHP associative array, keys exactly as the design doc's Configuration
section names them. Nothing is read from the environment by the library.
`CTGAuthOps` and `CTGAdminOps` consume the **same map** —
one deployment configuration, validated identically by both constructors,
so a value can never mean two things ([JC-17](#language-specific-decisions)).

| Key | PHP type | Default | Validated at construction by |
|-----|----------|---------|------------------------------|
| `issuer` | `string` | required | JWT, operations (non-empty) |
| `audience` | `string` | required | JWT, operations (non-empty) |
| `algorithm` | `string` | `'HS256'` | JWT (must be `HS256`) |
| `keyring` | `array<string,string>` | required | JWT (non-empty; each secret ≥ 32 octets) |
| `active_key_id` | `string` | required | JWT (must be a keyring key) |
| `leeway_seconds` | `int` | `30` | JWT, operations (≥ 0) |
| `access_ttl` | `int` | `900` | operations (> 0) |
| `mfa_pending_ttl` | `int` | `300` | operations (> 0) |
| `refresh_ttl` | `int` | `1209600` | TokenLifecycle (> 0) |
| `one_time_ttl` | `array<string,int>` | per Purpose Values | TokenLifecycle |
| `totp_digits` | `int` | `6` | TOTP (6, 7, or 8) |
| `totp_period` | `int` | `30` | TOTP (> 0) |
| `totp_algorithm` | `string` | `'SHA1'` | TOTP (SHA1/SHA256/SHA512) |
| `totp_window` | `int` | `1` | TOTP (≥ 0) |
| `totp_issuer_label` | `string` | required | TOTP (non-empty) |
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
| `cipher` | `Interfaces\SecretCipher` | `CTGAuthOps` |
| `base32` | `Util\CTGBase32Codec` | `CTGTOTPService` |
| `mailer` | `Interfaces\Mailer` | both |
| `users`, `roles`, `groups`, `permissions`, `refresh_tokens`, `one_time_tokens`, `recovery_codes`, `login_attempts`, `used_jtis` | the nine storage contracts | both |

The binding key stays `groups` — it names the **port**, which the design
doc calls `GroupStorage`. The MySQL binding of that port spans two
tables (`user_groups` and `user_group_members`); that is a fact about
`CTGMySQLGroupStorage` and `CTGMySQLUserStorage`, not about the map.
Nine storage contracts, ten tables.
| `jwt`, `totp`, `permission_service`, `recovery`, `token_lifecycle` | the five core services | both |
| `auth_operations` | `CTGAuthOps` | `CTGAdminOps` only |

The nine storage classes are **not** configured from this map: each is
constructed by the deployment with its own
`['db' => …, 'random' => …, 'clock' => …]` and is then bound here by
interface. The `clock` a storage takes is the same instance this map
carries — `bootstrap.php` passes one `Clock` to the storages and to the
services alike — but it arrives through the storage's own constructor,
because a storage is a `Util`-class citizen the caller builds and hands
in (see [the Storage section](#ctguserbasestorage--ctgdb--mysql-implementations)).

`CTGTOTPService` checks `base32` the same way it checks `clock` and
`random`: `instanceof Util\CTGBase32Codec`, `INVALID_ARGUMENT` naming it
when absent. It is a concrete class rather than an interface — there is
one correct base32 and nothing to substitute — but it is bound and
checked like a contract so that no service constructs it.

Each constructor checks the bindings **it** consumes with `instanceof`
and throws `INVALID_ARGUMENT` **naming the absent binding** in `msg`
(Eager Construction Validation: "Auth flows with any port unbound —
`INVALID_ARGUMENT` naming the missing binding").

---

## Operation Mapping

Design-doc operation → PHP method. Names are carried across unchanged
except where a row says otherwise.

**Acronyms are UPPERCASE in every PHP identifier** — class, interface,
method, property, and constant — matching `CTGDB` and `CTGDBConn` in the
sibling libraries. So the doc's `Jwt` service is `CTGJWTService`, its
`Totp` service is `CTGTOTPService`, `UsedJtiStorage` is
`UsedJTIStorage`, and `toHttpError` is `toHTTPError`. Two things are
deliberately **not** swept:

- **`Id` is a word, not an acronym.** `findById`, `$userId`,
  `active_key_id`, and `group_ids` keep their spelling.
- **snake_case data keys are not identifiers.** `mfa_token`,
  `provisioning_uri`, `group_ids`, `used_jtis`, and every other record,
  claim, config, and envelope key is a wire value fixed by the design
  doc and is left exactly as the doc writes it. Renaming one would be a
  behavior change, not a style change.

Where a mapping table's left column names a design-doc section or
constructor (`Jwt(config)`, `Totp(config)`), it keeps the doc's own
spelling — that column cites the document, and the right-hand column is
where our convention applies.

### Jwt Service → `Services\CTGJWTService`

| Design doc | PHP | Adaptation |
|-----------|-----|-----------|
| `Jwt(config)` | `__construct(array $config)` | class named `CTGJWTService` (CTG class-prefix convention) |
| `init(config)` | `static init(array): static` | |
| `issue(subject, grants, scope, ttl_seconds, extra_claims?)` | `issue(string, array, string, int, ?array): array` | `$grants` is a [GRANTS](#grants) array; returns `['token'=>string,'claims'=>array]` |
| `verify(token, required_scope)` | `verify(string, ?string): array` | `required_scope` nullable — the doc's step 10 says "if supplied" |
| `activeKeyId()` | `activeKeyId(): string` | |

### Totp Service → `Services\CTGTOTPService`

| Design doc | PHP | Adaptation |
|-----------|-----|-----------|
| `Totp(config)` / `init` | `__construct` / `init` | |
| `generateSecret()` | `generateSecret(): string` | |
| `provisioningURI(secret, account_label)` | `provisioningURI(string, string): string` | |
| `verify(secret, code, last_accepted_step?)` | `verify(string, string, ?int): array` | returns `['valid'=>true,'time_step'=>int]`; failure throws |

### Permission Service → `Services\CTGPermissionService`

| Design doc | PHP | Adaptation |
|-----------|-----|-----------|
| `Permissions(config)` / `init` | `__construct` / `init` | class named `CTGPermissionService`; binds three storages |
| `effectiveRoles(role_names, group_ids)` | `effectiveRoles(array, array): array` | |
| `resolvePermissions(role_names)` | `resolvePermissions(array): array` | |
| `resolveGrants(role_names, group_ids)` | `resolveGrants(array, array): array` | returns the three-key Grants array |
| `hasPermission(claims, permission)` | `hasPermission(array, string): bool` | |
| `hasPermissionInAnyForm(claims, permission)` | `hasPermissionInAnyForm(array, string): bool` | |
| `hasPermissionOver(claims, permission, target_group_ids)` | `hasPermissionOver(array, string, array): bool` | third argument is `array<int,int>` |
| `mayGrant(actor, permissions, scoped?)` | `mayGrant(array, array, bool = false): bool` | the doc's optional `scoped?` becomes a defaulted parameter, not a nullable one — there is no third state |
| `mayDelegateRole(actor, role_name)` | `mayDelegateRole(array, string): bool` | |
| `mayDelegateGroup(actor, group)` | `mayDelegateGroup(array, array): bool` | takes the loaded group **record**, not an id — the doc's signature reads `mayDelegateGroup(actor, group)` and the caller has already loaded it |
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
| `claimJTI(jti, purpose, user_id, expires_at)` | `claimJTI(string, string, string, int): void` |
| `recordJTIFailure(jti, purpose, user_id, expires_at)` | `recordJTIFailure(string, string, string, int): int` |

**The row count is the arbiter in both single-use consumptions, and the
preceding read only chooses which error to report.**

- `consumeOneTimeToken` resolves the token, then
  `$changed = $this->_oneTimeTokens->markUsed((string) $record['id'],
  $this->_clock->now())`. A `$changed` of `0` throws the **already-used
  error for the purpose** — the same type `resolveOneTimeToken` step 2
  raises: `RESET_TOKEN_USED` for `password_reset`,
  `VERIFICATION_TOKEN_INVALID` for every other purpose. No new error type
  is introduced for the losing caller: the client-visible fact is the
  same one a token spent long ago produces. The record is **not**
  returned.
- `claimJTI` keeps its read (a record whose `consumed_at` is non-null is
  `MFA_TOKEN_CONSUMED` before anything is written) and keeps its insert,
  then `$changed = $this->_usedJTIs->markConsumed($jti,
  $this->_clock->now())`. A `$changed` of `0` throws `MFA_TOKEN_CONSUMED`
  on the strength of the write alone.

A caller whose read saw the record unspent and whose write changed
nothing therefore fails exactly as one presenting a long-spent token
does. `verifyMFA` reaches `claimJTI` **before** `startSession`, so a
losing caller starts no session, writes no refresh chain, and is handed
no access token. Refresh rotation needs none of this: `rotateRefreshToken`
is made atomic by `uq_refresh_parent`, the third single-use ledger and
the only one whose guarantee is a uniqueness rule rather than a
conditional write.

### Auth Flows → `Services\CTGAuthOps`

All 24 Auth Flow operations map to the method of the identical
name, taking one `array $input` and returning `array` — **except**
`checkAttempt`, `startSession`, `renewSession`, and `sessionOfActor`,
whose design-doc signatures are positional and are kept positional:

| Design doc | PHP |
|-----------|-----|
| `checkAttempt(identifier)` | `checkAttempt(string $identifier): void` |
| `startSession(user, device)` | `startSession(array $user, array $device): array` |
| `renewSession(user, refresh_token)` | `renewSession(array $user, array $refreshToken): array` |
| `sessionOfActor(actor)` | `sessionOfActor(array $actor): ?array` |
| every other flow, e.g. `login({…})` | `login(array $input): array` |

`sessionOfActor` is positional for the reason the other three are: it
takes a claim array rather than an operation input map, and it is not an
endpoint-reachable operation. It is nonetheless **public**, because the
design doc's Auth Flows contract table lists it, and because
`listSessions` / `revokeOtherSessions` / `changePassword` are not its
only conceivable consumers — a trusted process holding a claim set can
ask the same question.

`logout` returns `array` (`['status' => 'logged_out']`), never `void`.
`revokeSession` returns `['status' => 'revoked']` even though its
endpoint answers 204 — the endpoint discards the body, the core does not
change shape.

#### Session identity, and the input that is gone

**`current_refresh_token` is not an input to any operation in this
library.** It was removed from `changePassword`, `listSessions`,
`revokeOtherSessions`, and `confirmEmailChange`, and no new operation may
take it. The refresh token is delivered in a cookie scoped to the
authentication path (`Path=/auth`) and is presented nowhere else — to
`/auth/refresh` and `/auth/logout`, and to nothing this operation set can
be reached through — so the parameter could not be filled by any
conforming client; a signature carrying it describes
behavior the system does not have.

The caller's own session is resolved instead from the access token the
caller already presented:

```php
// :: ARRAY -> ARRAY|NULL
public function sessionOfActor(array $actor): ?array
{
    $jti = $actor['jti'] ?? null;
    if (!is_string($jti) || $jti === '') { return null; }
    $record = $this->_refreshTokens->findByAccessJTI($jti);
    if ($record === null) { return null; }
    if ((string) $record['user_id'] !== (string) ($actor['sub'] ?? '')) { return null; }
    return $record;
}
```

The binding it reads is written at issue time and nowhere else:
`startSession` step 5 and `renewSession` step 5 each call
`$this->_refreshTokens->bindAccessJTI($record['id'],
$access['claims']['jti'])` after `issue` and before returning, so the
newest access token always names the newest live record and the binding
follows a rotation chain forward.

**Every consumer treats a `null` the same way: nothing is spared.**

| Operation | With a record | With `null` |
|-----------|---------------|-------------|
| `changePassword` | `revokeAllForUser($user['id'], $now, $mine['id'])` — the caller's chain survives | `revokeAllForUser($user['id'], $now)` — every session, the caller's included |
| `listSessions` | `current` is `true` on that record and `false` on every other | every summary carries `current: false` |
| `revokeOtherSessions` | revokes every active record but that one, returning the count | revokes every active record, returning the count |
| `confirmEmailChange` | *(unreachable — the operation is unauthenticated and has no actor)* | `revokeAllForUser($user['id'], $now)`, unconditionally |

A mismatched `user_id` is treated as `null` rather than as an error: it
is not reachable without a forged token, and the fail-closed answer is to
spare nothing. `revokeSession` is untouched by this — it names a session
by id and its ownership check is against `actor['sub']`, not against the
caller's own session.

`confirmEmailChange` is the one operation the amendment moves rather than
rewires. It is unauthenticated, reached by presenting an emailed
single-use token, so there is no `actor`, no `jti`, and nothing for
Session Identity to resolve; it therefore revokes **every** session
unconditionally and takes no input by which one could be spared.
`revertEmailChange` already did, and is unchanged.

#### `register` performs the same hashing work on every branch

`register`'s collision and resend branches call
`$this->_hasher->hash($password)` and **discard the result** before
branching on the existing record's status, so `hash` is invoked exactly
once per accepted registration attempt whatever branch is taken — fresh,
pending resend, active collision, or locked collision. The fresh branch
stores what it hashed; the other three throw it away.

This is not decoration. A password KDF is the dominant cost of the
operation, so a branch that skips it answers measurably faster, and the
difference is an account-existence oracle on an unauthenticated endpoint
— the same oracle `login` closes by verifying against `dummyHash()` on
its no-user branch. It is audited by **counting invocations of the bound
hasher**, never by wall-clock measurement: `$hasher->calls('hash') === 1`
on each branch (see [The recording surface](#the-recording-surface)), and
Release Gate 4 now names `register` alongside `login`.

#### `name` is bounded at 255, in the four operations that write it

When `name` is present it must be a string of at most **255 characters**,
measured as Unicode code points — `mb_strlen($name, 'UTF-8') > 255` is
the rejection — and there is no pattern, no character class, and no
normalization of any kind. Over-long is `INVALID_ARGUMENT` with a message
naming `name` and the limit, which the mapping already sends out as 422.

The check lives in the **operations**, all four of them:
`CTGAuthOps::register`, `CTGAuthOps::updateProfile`,
`CTGAdminOps::adminCreateUser`, and `CTGAdminOps::adminUpdateUser` — the
complete set of writers of the field — so the rule holds for a caller
reaching the core directly and not only for one arriving over HTTP. 255
is the width `users.name` gives the column, so it is the point past which
the value cannot be stored at all; without the rule the same input is a
storage fault surfacing as an unhandled 500 on an authenticated,
self-inflicted request.

**No endpoint-layer `name` validator is added, and the four `name`
parameters keep `CTGValidator::string()`.** The design doc permits an
endpoint validator to bound the same value as an *additional* check, but
adding one here would turn the specified 422 `INVALID_ARGUMENT` into a
400 parameter failure keyed `name` for exactly the inputs the conformance
cases pin at the operation level — a change to the observable status, not
a second line of defence. See
[JC-29](#language-specific-decisions).

### Administration Flows → `Services\CTGAdminOps`

All 21 rows map to the method of the identical name, taking one
`array $input` and returning `array`. No name adaptations — the seven
group operations are **unprefixed** (`listGroups`, `getGroup`,
`createGroup`, `updateGroup`, `deleteGroup`, `addGroupMember`,
`removeGroupMember`), following the role and permission families rather
than the `admin*`-prefixed user family, exactly as the design doc names
them.

`group_id` is the input key on all five id-taking group operations, and
it is an `int`. `user_id` on the two membership operations is a
`string`, because user ids are strings everywhere in this document.

### Endpoint Layer

| Design doc | PHP |
|-----------|-----|
| `toHTTPError(auth_error, expose?)` | `CTGUserbaseHTTP::toHTTPError(CTGUserbaseError, ?bool): array` |
| `refreshCookie(token, max_age_seconds)` | `CTGUserbaseCookie::refreshCookie(string, int): string` |
| `clearRefreshCookie()` | `CTGUserbaseCookie::clearRefreshCookie(): string` |
| `readRefreshCookie(cookie_header_value)` | **is** `CTGRequest::cookies(CTGUserbaseCookie::NAME)`, i.e. `cookies('refresh_token'): ?string` — there is no `CTGUserbaseCookie::readRefreshCookie`, and this library parses no cookie header of its own. api-server's accessor applies the design doc's parsing rules verbatim; see [Cookie handling](#cookie-handling) |
| Endpoint definitions | one producer method per row, one entry-point file per path — [Endpoint file layout](#endpoint-file-layout) |

`updatePermission` is the one administration operation whose **step
order** the spec restates, because it is observable and easy to invert:
validate `name` and `new_name` (`INVALID_ARGUMENT`), then the reserved
check (`PERMISSION_RESERVED`), then `findByName` (`PERMISSION_NOT_FOUND`),
then the `new_name` collision check (`PERMISSION_ALREADY_EXISTS`), then
the rename and its cascade into roles.

---

## Error Types

`CTGUserbaseError::TYPES`, verbatim from the design doc's Error Types
table. Fifty-three entries; the codes are the contract.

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
    'GROUP_NOT_FOUND'            => 6008,
    'GROUP_ALREADY_EXISTS'       => 6009,
];
```

The two group types are **appended**. No existing code is renumbered,
and none may be: 6000–6007 must still resolve to the types they resolved
to before groups existed, which a conformance case asserts over the
whole 6xxx range rather than over the two new entries alone.

There is deliberately **no** `GROUP_NAME_INVALID`. A bad group name is
`INVALID_ARGUMENT`, because the group name rule *is* the role name rule
(Validation Rules → Group Names).

`PASSWORD_BREACHED`, `REFRESH_TOKEN_REVOKED`, and `GROUP_NAME_INVALID`
**must not be added** (Error Construction: those absences are deliberate
guards, each pinning a decision the design doc argues for explicitly).

Construction rules (Error Structure):

- `new CTGUserbaseError('TOKEN_EXPIRED')` and `new CTGUserbaseError(1007)`
  produce identical objects.
- An unknown name or code throws `\InvalidArgumentException` at
  construction — PHP's native argument error, matching "raises the
  platform's native argument error immediately".
- `$msg` defaults to the type name when `null` is passed.
- `$data` is the design doc's `details` map. The property is named `data`
  per the CTG error convention; the **envelope key stays `details`**, set
  by `toHTTPError`. `$data` is `null` when the type carries no details.
- The integer code goes to `parent::__construct($msg, $code)`, so
  `getCode()` returns it. `\Exception::$code` is not redeclared.
- `lookup()` returns `null` for an unrecognized key (`CTGDBError`
  precedent); it never throws.

Details payloads, per Error Structure:

| Type | `$data` | Populated by |
|------|---------|--------------|
| `TOO_MANY_ATTEMPTS` | `['retry_after' => int]` | `checkAttempt` step 4 |
| `PASSWORD_POLICY_VIOLATION` | `['failed' => string[]]` | the password policy, listing every enabled requirement that failed |
| `MFA_ATTEMPTS_EXCEEDED` | `['failures' => int]` | `recordJTIFailure` step 3 |
| `ROLE_NOT_FOUND` | `['name' => string]` | the first unknown role in the submitted list |
| `PERMISSION_NOT_FOUND` | `['name' => string]` | the first unregistered permission in the submitted list |
| `GROUP_NOT_FOUND` | `null` | — carries **no** details; it is raised for an identifier the caller already holds, exactly like `USER_NOT_FOUND`. A group's `roles` list fails with `ROLE_NOT_FOUND`, which carries its own name. |
| `GROUP_ALREADY_EXISTS` | `null` | — carries **no** details |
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

`CTGAuthOps::refresh` step 1 catches it, resolves the owner,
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

Everything below is written against **firebase/php-jwt 7.x**, read from
the installed 7.1.0 source rather than from its README. Four changes
between 6.11.1 and 7.1.0 touch this binding — the HMAC key-length floor
enforced on both `sign` and `verify`, numeric validation of `iat`/`nbf`/
`exp` on both `decode` (7.0) and `encode` (7.1), `ExpiredException`
carrying its evaluation timestamp, and `#[\SensitiveParameter]` on the
key arguments. Each is bound where it lands. What did **not** change is
the part this binding depends on most: `JWT::$leeway` and
`JWT::$timestamp` are still public statics and `decode` still reads them,
so the doc's "ignore and independently re-check" instruction is carried
out the same way it was under 6.x.

`issue`:

0. Every key in `self::GRANT_KEYS` must be present in `$grants` —
   `array_key_exists`, not `isset`, and not a truthiness test, because
   `[]` is a legitimate value for all three. A missing key throws
   `INVALID_ARGUMENT` before anything else happens. Nothing else about
   `$grants` is validated: disjointness is `resolveGrants`'s
   responsibility and the signer signs what it is handed.
1. `$issuedAt = $this->_clock->now()`.
2. `$jti = bin2hex($this->_random->bytes(16))` — 32 lowercase hex.
3. Build the payload in the doc's key order — `iss`, `aud`, `sub`,
   `permissions`, `scoped_permissions`, `group_ids`, `scope`, `iat`,
   `exp`, `jti` — taking the three list claims from `$grants`, then
   merge `$extraClaims`. Any reserved claim name in `$extraClaims`
   throws `INVALID_ARGUMENT` **before** anything is signed; the
   `RESERVED_CLAIMS` constant now carries ten names, so
   `extra_claims: { scoped_permissions: [...] }` and
   `extra_claims: { group_ids: [...] }` are rejected on the same branch
   `permissions` already was.
   The three list claims are written with `array_values`, so an empty
   one encodes as `[]` and never as `{}`. A PHP list that has been
   filtered without re-indexing JSON-encodes as an object, and a claim
   arriving back as an object would fail every `in_array` against it —
   silently, and only for the users whose lists happened to be filtered.
4. `\Firebase\JWT\JWT::encode($payload, $secret, 'HS256', $activeKeyId)`
   — the fourth argument is what puts `kid` in the header. The signature
   is `encode(array $payload, $key, string $alg, ?string $keyId = null,
   ?array $head = null): string`, unchanged from 6.x apart from a
   `#[\SensitiveParameter]` attribute on `$key` (which redacts the secret
   from stack traces and changes no call shape).
   Two 7.x behaviors reach this call:
   - **The HMAC key floor.** `sign()` now calls `validateHmacKeyLength`,
     which reads the digest width out of the algorithm name
     (`(int) str_replace('SHA', '', $algorithm)`) and throws
     `DomainException('Provided key is too short')` when
     `strlen($key) * 8` is under it — 256 bits, i.e. **32 octets**, for
     HS256. `verify()` calls the same helper, so the floor applies on
     decode as well as on signing. This is the same floor the design doc
     already imposes eagerly (construction step 3;
     [Configuration Map](#configuration-map) — "each secret ≥ 32
     octets"), and because every keyring secret passes that check before
     the service exists, both engine-side call sites are
     **unreachable through this service's public surface**. It is stated
     because the eager check is now load-bearing in a second way: relax it
     and the failure stops being a typed `SIGNING_KEY_INVALID` at
     construction and becomes an untyped engine `DomainException` out of
     `issue`, at signing time, with a generic message.
   - **Numeric `nbf`/`iat`/`exp` on encode** (new in 7.1.0):
     `UnexpectedValueException('Payload nbf must be a number')` and its
     two siblings, thrown before anything is signed. `iat` and `exp` are
     built here from the clock and are always `int`. **`nbf` is not a
     reserved claim name**, so `extra_claims: { nbf: "soon" }` reaches
     the engine and throws. `issue` therefore wraps the `encode` call and
     maps `UnexpectedValueException` to `INVALID_ARGUMENT` — a caller
     error about the claims it supplied, which is what the doc's
     `extra_claims` contract already calls that class of failure. No
     other engine exception is caught here: the eager constructor checks
     make the rest unreachable, and an unreachable one escaping untyped
     is the correct loud failure. See JC-28.
5. Return `['token' => …, 'claims' => $payload]`.

`verify`:

1. `explode('.', $token)` must yield exactly **three** segments, of
   which the **header and the payload must be non-empty** — the
   signature segment may be empty at this step — and
   `JWT::urlsafeB64Decode($segments[0])` must `json_decode` to an array;
   otherwise `TOKEN_MALFORMED`. In PHP that is
   `count($segments) !== 3 || $segments[0] === '' || $segments[1] === ''`,
   and `$segments[2]` is deliberately not tested. Base64url handling is
   the engine's own helper, so no segment codec is written here.
   *Reason the signature is not required to be non-empty here:* a token
   of three segments with nothing in the third is exactly what an
   `alg: none` forgery looks like, and it must reach step 2 to be
   rejected as `TOKEN_ALGORITHM_MISMATCH`. Rejecting it here as malformed
   would make that outcome unreachable and would report the wrong reason
   for the most important forgery this service refuses. Nothing is
   weakened: the signature is still verified at step 4, and an empty one
   cannot verify.
2. `$header['alg'] ?? null !== 'HS256'` → `TOKEN_ALGORITHM_MISMATCH`.
   This runs before key selection and before any signature work, so
   `alg: none` and RS256-confusion die here.
3. `$header['kid'] ?? null` absent or not a keyring key →
   `TOKEN_KEY_UNKNOWN`.
4. Save `JWT::$leeway` and `JWT::$timestamp`, set
   `JWT::$leeway = self::ENGINE_LEEWAY` (large enough that the engine's
   `exp`/`nbf`/`iat` comparisons can never fire — see the warning below,
   because the obvious values are **not** large enough) and
   `JWT::$timestamp = $this->_clock->now()`, call
   `JWT::decode($token, new Key($secret, 'HS256'))`, and restore **both**
   statics in a `finally`. `Key`'s single algorithm is the
   "single-element algorithm allowlist" the doc and Release Gate 3
   require. `SignatureInvalidException` → `TOKEN_SIGNATURE_INVALID`;
   any other engine throwable → `TOKEN_MALFORMED`.

   **`ENGINE_LEEWAY` must be enormous, not merely generous.** The engine
   compares `($timestamp - static::$leeway) >= $payload->exp` and
   `floor($payload->nbf) > ($timestamp + static::$leeway)`. A leeway of
   ten years neutralizes those only for tokens whose `exp`/`nbf` is
   within ten years of the pinned timestamp; a token expired *longer ago*
   than the leeway still throws `ExpiredException` inside `decode`, and a
   token dated further ahead than the leeway still throws
   `BeforeValidException`. Both then land in the catch-all as
   `TOKEN_MALFORMED`, where the doc requires `TOKEN_EXPIRED` (step 8) and
   `TOKEN_NOT_YET_VALID` (step 9). This is not hypothetical for the
   conformance suite: a case that pins `exp` to a small literal, or `iat`
   to a far-future one, against a realistic fixed clock is exactly the
   shape that trips it. `PHP_INT_MAX >> 1` is the value because no
   representable timestamp can close the gap, and because
   `$timestamp ± (PHP_INT_MAX >> 1)` stays an integer rather than
   overflowing to float for any timestamp under 2^62.

   Both statics are public and both survive 7.x unchanged
   (`JWT::$leeway`, `JWT::$timestamp`, read at the top of `decode` as
   `\is_null(static::$timestamp) ? \time() : static::$timestamp`), so
   there is no new mechanism to bind and no alternative to fall back to.
   Pinning `$timestamp` is **belt to `$leeway`'s braces**: the wide
   leeway already makes every engine-side time comparison unreachable,
   and pinning the timestamp additionally makes the statement "no wall
   clock decides anything in this library" literally true of the engine's
   internals rather than true only by arithmetic. Restoring both is not
   optional — they are process-global mutable state on a third-party
   class, and a `verify` that threw without restoring would leave every
   later decode in the process, including another library's, running with
   a ten-year leeway and a frozen clock.

   `Key`'s constructor is unchanged in 7.x —
   `new Key($keyMaterial, $algorithm)`, throwing `TypeError` for
   non-string/non-OpenSSL material and `InvalidArgumentException` for
   empty material or algorithm. The engine's `$supported_algs` grew a
   `PS256` entry in 7.1.0; step 2 above is what keeps the engine's
   supported set from ever being this service's accepted set.

   **What 7.x decides before the signature check.** `decode` now
   rejects a non-numeric `iat`, `nbf`, or `exp` with
   `UnexpectedValueException` — and it does so *after* decoding the
   payload but *before* verifying the signature. Under the catch-all
   above that becomes `TOKEN_MALFORMED`, which is the right error for
   it. It is nonetheless a literal departure from the design doc's
   step 5, which says the payload's claims are checked for **presence
   only** and that "no claim's format is re-validated here". The
   departure is confined to the three time claims, it can only be
   triggered by a token this service signed (the doc's own step-5
   argument: reaching the payload check requires a keyring secret), and
   `issue` cannot produce such a token — `iat` and `exp` are ints and
   `nbf` is rejected at issue time. So the state is unreachable in
   practice and the ordering difference is unobservable. Recorded as
   JC-28 rather than left to be discovered.

   `ExpiredException` gained `getTimestamp()` in 7.0, returning the
   timestamp the expiry was judged against. This service never sees the
   exception — with `ENGINE_LEEWAY` at half of `PHP_INT_MAX` the engine's
   expiry branch is unreachable, and `TOKEN_EXPIRED` is decided at step 8
   against the injected clock — but the accessor is a useful confirmation
   when auditing the binding by hand: under a pinned `JWT::$timestamp` it
   returns the injected clock's value, which is the direct evidence that
   the engine is not reading wall time.
5. Convert the returned `stdClass` to a nested array with
   `json_decode(json_encode($decoded), true)` and check the presence of
   all **ten** reserved claims — `permissions`, `scoped_permissions`,
   and `group_ids` among them — with `array_key_exists`, →
   `TOKEN_CLAIM_MISSING`. Presence only; no format re-validation
   (verify, step 5) — with the one 7.x caveat recorded at step 4, which
   `issue` cannot produce. An empty list **is** present: `[]` passes and only
   an absent key fails, which is why the check is `array_key_exists`
   and never `isset` (which is false for `null`) or `!empty`.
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

`generateSecret` is
`$this->_base32->encode($this->_random->bytes(20))` — twenty raw octets
rendered per RFC 4648 §6, uppercase and unpadded, by the injected
`Util\CTGBase32Codec`.

**The codec is ours, not otphp's.** otphp ships
`ParagonIE\ConstantTime\Base32` as a transitive dependency, and reaching
for it would make a package this spec does not pin part of our public
behavior: the pinned-dependency table names exactly two packages, each
because the design doc *mandates* delegating a protocol, and base32 is
not one of those. It is a 32-character alphabet and a bit-regrouping
loop — the standard library can do it, so under the CTG zero-dependency
rule it does. A transitive dependency is also not a dependency we
control: otphp is free to drop or replace it in a patch release, and
`generateSecret`'s output is asserted byte-for-byte by conformance
cases.

`CTGBase32Codec` is a `Util` citizen and obeys the `Util` guardrail
without exception: it is **instantiable**, constructed by the caller,
passed into `CTGTOTPService` by the configuration map, and never reached
for statically from inside a service. It has no state to speak of, which
is exactly the argument that would make it a static helper — and that
argument is refused here for the same reason it is refused for
`CTGSystemClock`, which also has no state. Substitutability is a
property of the binding, not of whether the class happens to need a
field.

No test double is specified for it. The codec is a total,
deterministic function of its input with no clock, no randomness, and no
storage, so there is nothing a double could vary; conformance asserts
its output directly against the RFC 4648 §10 vectors, and every case
that reaches it through `CTGTOTPService` uses the real one.

`provisioningURI` builds the doc's exact string rather than calling
otphp's `getProvisioningUri()`, which omits parameters that equal its own
defaults and would therefore emit a different URI than the pinned
conformance case:

```
otpauth://totp/{issuer}:{account}?secret={s}&issuer={issuer}&algorithm={A}&digits={D}&period={P}
```

`{issuer}` and `{account}` are `rawurlencode`d (so `@` becomes `%40`,
matching the pinned case `Acme:user%40example.com`); the query parameters
appear in exactly the order above.

**The URI is the contract; rendering it is the client's job.** Every
authenticator application enrolls by scanning a QR code whose payload is
exactly this `otpauth://` string, and the client — web page or mobile
screen — draws that code from the string `setupMFA` hands it. This
library never produces an image. Doing so would put a presentation
concern and an image-encoding dependency inside a credential operation,
for an artifact the client can generate on its own, and the pinned
dependency table suspends the zero-dependency rule for exactly two
packages, each because the design doc mandates delegating a *protocol* —
neither of which a QR encoder is. otphp ships no QR generation either,
so there is nothing here to decline to use.

Conformance asserts on the URI string, never on a rendering of it:
`provisioningURI` is a total function of the secret, the account label,
and the three configured parameters, which is what makes the pinned case
assertable byte-for-byte. `setupMFA` returns `provisioning_uri` and
`secret` and nothing else — no `qr`, no `qr_url`, no data URI — and an
implementation that adds one has added surface the design doc does not
define.

### Password hashing — `Util\CTGPasswordHasher`

Constructed like every other `Util` citizen, and its configuration map is
declared here because nothing else in this spec states it:

```php
CTGPasswordHasher::init([
    'random'  => Interfaces\RandomSource,   // required — INVALID_ARGUMENT naming it when absent or wrongly typed
    'algo'    => string|int,                // optional — a password_hash() algorithm constant
    'options' => array,                     // optional — that algorithm's option array; defaults to []
]);
```

`algo` defaults to `PASSWORD_ARGON2ID` where the platform defines it and
`PASSWORD_BCRYPT` otherwise, resolved once at construction. `random` is
required even though nothing hashes with it: it is what `dummyHash` is
built from, and a hasher with no random source could not produce a dummy
that is a real hash of an unguessable value. The key is not part of the
library configuration map — like `CTGSodiumSecretCipher`'s `key`, it
belongs to the binding, which the caller constructs and passes in.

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
| base32 | **not** a private helper — `Util\CTGBase32Codec`, injected into `CTGTOTPService`. It is the one encoding here whose output is part of the observable surface (`generateSecret`, and therefore the provisioning URI), so it is a bound, substitutable citizen rather than a private static like the four above. |
| code-point length | `mb_strlen($p, 'UTF-8')` — Unicode code points, not octets |
| Unicode classes | `preg_match('/\p{Lu}/u')`, `/\p{Ll}/u`, `/\p{Nd}/u`, and "neither letter nor digit nor whitespace" as `/[^\p{L}\p{N}\s]/u` |

The Unicode property escapes are what make the Password Policy case "a
password whose only uppercase character is a Cyrillic capital —
accepted" pass.

---

## Groups, Scoped Roles, and the Two-Stage Check

Everything in this section is the design doc's Core Concept 10,
Targetless and Target-ful Checks, the Missing-Target Rule, and the
Subset Rule, bound to PHP. It adds no behavior; it fixes where the
behavior lives so that it is written **once**.

### Resolution

`effectiveRoles` and `resolveGrants` live on `CTGPermissionService` and
are the only places group storage is read on an authorization path.

```php
// :: [STRING], [INT] -> [STRING]
public function effectiveRoles(array $roleNames, array $groupIds): array
```

1. Append every entry of `$roleNames` in order.
2. For each id in `$groupIds` in order, `$this->_groups->findById($id)`.
   `null` contributes nothing — no throw, no write, next id.
   `findById` takes an `int`, so a caller holding a numeric string has
   already violated the record shape.
3. Deduplicate keeping the **first** occurrence, then `array_values`.

Dedup keeping first occurrence is
`array_values(array_unique($all, SORT_STRING))` — `array_unique`
preserves the first occurrence and the original keys, so the
`array_values` is not cosmetic. The sort flag is written out even though
`SORT_STRING` is the default, because the companion call in
`resolveGrants` needs `SORT_REGULAR` over a list of `int` and the two
sitting a few lines apart with one flag stated and the other implied is
how the wrong one gets copied.

```php
// :: [STRING], [INT] -> GRANTS
public function resolveGrants(array $roleNames, array $groupIds): array
```

1. Canonicalize the membership **first**:

   ```php
   $ids = array_values(array_unique($groupIds, SORT_REGULAR));
   sort($ids);   // deduplicated and rendered ascending by id (the set rule)
   ```

   Then `$effective = $this->effectiveRoles($roleNames, $ids)` — the
   canonical list, not the stored one, so role resolution order does not
   vary with the order storage returned..
2. Partition `$effective` in place into the unscoped names and the
   scoped names, preserving `$effective`'s order **within each part**.
   A reserved role is unscoped (`RESERVED_ROLE_SCOPED`). A name that
   resolves to nothing goes into neither part and is dropped.
3. `$permissions = $this->resolvePermissions($unscoped)`.
4. `$scoped = array_values(array_diff($this->resolvePermissions($scopedNames), $permissions))`
   — the disjointness rule, subtraction in **one direction only**.
   `array_diff` preserves keys, so the `array_values` is required or the
   claim JSON-encodes as an object.
5. Return
   `['permissions' => $permissions, 'scoped_permissions' => $scoped,
     'group_ids' => $ids]` — the same canonical list steps 1–4 used.

**The set rule.** Membership is a *set*, not an ordered list: nothing
reads the order of `group_ids`, and the only question ever asked of it
is whether two lists intersect. Rendering it in one canonical order —
ascending by id, duplicates removed — makes two tokens for the same
memberships byte-identical whatever order storage returned, which is
what lets a conformance case pin the claim exactly. The design doc's
case is `resolveGrants(["reader"], [5, 1])` → `group_ids` is `[1, 5]`,
**not** `[5, 1]`.

`sort()` on a list of `int` compares numerically, which is why
[JC-19](#language-specific-decisions)'s cast at the storage boundary is
load-bearing here too: a list of numeric *strings* would sort
lexicographically and put `10` before `9`. `SORT_REGULAR` on
`array_unique` is explicit for the same reason — its default is
`SORT_STRING`, which would collapse nothing here but would compare the
wrong way if the cast were ever missed.

The membership is **canonicalized, not filtered**: an id naming no group
survives canonicalization and stays in `group_ids`. A read path does not
repair storage, and the same posture already governs unknown role names
and unrecognized statuses. Reordering is not repair — no id is added,
removed, or resolved by it.

*Where the unknown-group rule is reachable.* Under the MySQL binding it
is not: `fk_members_group` makes a membership naming a nonexistent group
structurally impossible, so the state cannot be constructed. The rule is
still normative and still implemented — it is asserted against
`CTGMemoryGroupStorage`, which has no referential integrity, and the
staging suite cannot cover it.

Step 2 reads each name's role definition once. The partition and
`resolvePermissions` therefore both consult role storage; a conforming
implementation may resolve each name once and reuse the record, and must
not treat a second read as a behavioral difference.

### The predicates

```php
public function hasPermission(array $claims, string $permission): bool
public function hasPermissionInAnyForm(array $claims, string $permission): bool
public function hasPermissionOver(array $claims, string $permission, array $targetGroupIds): bool
```

- All three are **pure on the arrays they are handed** and read no
  storage. Release Gate 7 is asserted by running each with every storage
  double set to throw.
- Every list membership test is
  `in_array($needle, $list, true)` — **strict**. `strict_types=1`
  governs parameter coercion, not `in_array`'s internal comparison, and
  a loose `in_array` makes the permission `"0"` match, and makes the
  integer `0` match a claim list containing any non-numeric string on
  PHP 7. Strict comparison is not a style choice here.
- A claim key that is absent, `null`, or not an array yields `false`
  rather than a warning: each predicate guards with
  `is_array($claims[$k] ?? null)` before testing. "Absence never grants"
  is the design doc's phrasing and this is its mechanical form.
- `hasPermissionOver` clause 2 is
  `in_array($permission, $claims['scoped_permissions'], true)
   && array_intersect($targetGroupIds, $claims['group_ids']) !== []`.
  Both operands of the intersection are `int` lists (see
  [JC-19](#language-specific-decisions)); `array_intersect` compares as
  strings, which is exact for integers and is why the storage boundary
  is where the cast belongs.
- An empty `$targetGroupIds` can only be satisfied by clause 1, and an
  empty `claims.group_ids` makes clause 2 unsatisfiable. Neither is a
  special case in the code — the intersection is empty either way.

```php
public function mayGrant(array $actor, array $permissions, bool $scoped = false): bool
public function mayDelegateRole(array $actor, string $roleName): bool
public function mayDelegateGroup(array $actor, array $group): bool
```

`mayGrant`'s widening test is `hasPermission($actor, 'permissions:create')`
in **both** forms — never `hasPermissionInAnyForm`. `permissions:create`
is targetless, so a scoped-only holder of it gets no widening. This is
the one place where writing the "more permissive" predicate would be an
easy and silent escalation, so it is called out here rather than left to
be inferred from the signature.

`mayDelegateRole` is the only predicate in the family that reads
storage: it must know both what the role confers **and** whether the
role is scoped, so it reads the role definition and passes the role's
form as `mayGrant`'s third argument. The binding of that argument is
three-way and is stated in full because two of the three branches never
read a row:

| `roles.findByName($name)` | `scoped` passed to `mayGrant` |
|---------------------------|-------------------------------|
| a reserved name (`admin`, `user`) | `RESERVED_ROLE_SCOPED` (false), with **no** storage read |
| a stored role | `$role['scoped']` |
| `null` — an unresolvable name | **`false`** |

The `null` branch is `false` rather than "unspecified": the name
confers `[]`, `mayGrant` returns true over an empty list in either form,
and the third argument is therefore not observable — but it still has to
be *a* value, and passing the global form keeps the branch from being a
place where a later edit could quietly widen something. An unresolvable
name, and a role that confers nothing, are delegable by anyone.
`mayDelegateGroup` reads role storage only through `mayDelegateRole`,
never the target user, and never writes.

### The two-stage check, written once

Every target-ful operation on `CTGAdminOps` uses the same two
private steps. They are declared once and are the only place either
stage's semantics appear:

```php
// :: ARRAY, STRING -> VOID
private function _requireAnyForm(array $actor, string $permission): void
{
    if (!$this->_permissions->hasPermissionInAnyForm($actor, $permission)) {
        throw new CTGUserbaseError('PERMISSION_DENIED');
    }
}

// :: ARRAY, STRING, ?ARRAY, [INT], STRING -> VOID
private function _requireOver(
    array $actor,
    string $permission,
    ?array $record,
    array $targetGroupIds,
    string $notFoundType
): void {
    if ($record === null) {
        // The Missing-Target Rule. Stage 1 already established that the
        // actor holds the permission in SOME form, so the only question
        // left is whether they hold it globally.
        throw new CTGUserbaseError(
            $this->_permissions->hasPermission($actor, $permission)
                ? $notFoundType
                : 'PERMISSION_DENIED'
        );
    }
    if (!$this->_permissions->hasPermissionOver($actor, $permission, $targetGroupIds)) {
        throw new CTGUserbaseError('PERMISSION_DENIED');
    }
}
```

Every target-ful operation is then literally:

```php
$this->_requireAnyForm($actor, 'users:update');          // before any read
$user = $this->_users->findById($userId);                 // the read it does anyway
$this->_requireOver($actor, 'users:update', $user, $user['group_ids'] ?? [], 'USER_NOT_FOUND');
```

and for a group target the fourth argument is `[$group['id']]` — a
group's membership, for scoping purposes, is itself.

Three properties follow mechanically, and each is a design-doc
requirement that would otherwise have to be re-argued at seven call
sites:

- **Stage 1 precedes every read.** `_requireAnyForm` touches no storage,
  so an actor holding neither form is refused having caused no storage
  access, and the existence of a user or a group is never observable to
  a caller with no authority.
- **Absent and foreign are the same observation.** For a scoped-only
  actor, `_requireOver` throws `PERMISSION_DENIED` on a `null` record
  and `PERMISSION_DENIED` on a non-overlapping record — the same type,
  the same `null` details, and therefore byte-identical responses.
- **A global holder still gets 404.** The `hasPermission` branch is what
  keeps the pre-groups behavior exactly as it was for every actor whose
  authority is global, which is every actor an installation without
  scoped roles has.

`_requireOver` never takes an id and re-reads. It is handed the record
the operation loaded for its own reasons, which is what makes "no extra
read is introduced by scoping" a property of the signature.

### Which operation takes which form

| Form | Operations | First step |
|------|-----------|-----------|
| **Targetless (installation)** | `listRoles`, `createRole`, `updateRole`, `deleteRole`, `listPermissions`, `createPermission`, `updatePermission`, `deletePermission`, `createGroup`, `adminCreateUser`, `bootstrapAdmin` (secret-gated) | `hasPermission` — a scoped permission never satisfies it |
| **Targetless (self-service)** | `getProfile`, `updateProfile`, `changePassword`, `requestEmailChange`, `setupMFA`, `confirmMFA`, `disableMFA`, `listSessions`, `revokeSession`, `revokeOtherSessions` | `hasPermission` — same predicate, same reason |
| **Target-ful** | `adminGetUser`, `adminUpdateUser`, `adminDeleteUser`, `getGroup`, `updateGroup`, `deleteGroup`, `addGroupMember`, `removeGroupMember` | `_requireAnyForm`, then `_requireOver` after the load |
| **Filtered listing** | `adminListUsers`, `listGroups` | narrow the result rather than refuse |

`adminCreateUser` is targetless on the design doc's explicit ruling: a
user who does not exist yet is in no group, so a scoped-only holder of
`users:create` cannot create users, exactly as a scoped-only holder of
`groups:create` cannot create groups.

`bootstrapAdmin` is unchanged — it is secret-gated and has no actor, so
neither stage applies to it.

**Every self-service operation on `CTGAuthOps` is targetless.**
Its subject is `actor.sub` — the caller themselves — which is not a
target a scope could be measured against, so the check is a plain
`hasPermission` as step 0, **before** `$this->_users->findById($actor['sub'])`:

```php
if (!$this->_permissions->hasPermission($actor, 'profile:read')) {
    throw new CTGUserbaseError('PERMISSION_DENIED');
}
$user = $this->_users->findById($actor['sub']);
```

`_requireAnyForm` and `_requireOver` are **not** used by any of the ten,
and `CTGAuthOps` does not hold them — they are private to
`CTGAdminOps`. The consequence is the one the design doc states
outright: one of the six reserved `user` permissions composed into a
**scoped** role confers nothing at all. A user whose only `profile:read`
arrives scopewise is refused `PERMISSION_DENIED` by `getProfile`, and
user storage is never read. That is a configuration mistake failing
closed, not a scoped grant applying within the user's own groups — the
alternative reading, in which a self-service permission is satisfied
because the caller trivially shares every group with themselves, would
make `scoped` mean nothing for the whole `user` family.

The `mfa_pending` challenge token satisfies none of them, since all
three of its lists are empty; the ten are reachable only from a `full`
scope token, which is the endpoint layer's job and unchanged.

### The group-definition gates

Membership is not the only place a group operation carries a second gate
beyond the permission check. All three definition operations do, and
each sits at a different position relative to `_requireOver`, which is
the part an implementation gets wrong silently:

| Operation | Subset-Rule gate | Position |
|-----------|------------------|----------|
| `createGroup` | `mayDelegateRole($actor, $r)` for **every submitted** `$r` | No `_requireOver` at all — `createGroup` is targetless, so the gate follows a plain `hasPermission($actor, 'groups:create')` and the role-name validation, and precedes the `findByName` uniqueness check |
| `updateGroup` | `mayDelegateRole($actor, $r)` for every `$r` in **`union(current, submitted)`** | **After** `_requireOver($actor, 'groups:update', $group, [$groupId], 'GROUP_NOT_FOUND')` — the union needs `$group['roles']`, which only exists once the target is loaded |
| `deleteGroup` | `mayDelegateGroup($actor, $group)` over the group's **current** contents | **After** `_requireOver($actor, 'groups:delete', …)`, and both must pass; either failure is `PERMISSION_DENIED` |

The union, not the delta, for the reason `updateRole` checks the union:
narrowing a group strips authority from every member at once, so removal
is guarded exactly as tightly as addition. `updateGroup` applies the
gate only when `roles` is present in the input — an input carrying only
`name` touches no authority and needs no Subset-Rule check.

On any failure **nothing is written**: a group carrying a new name and
its old roles is not a reachable state, so `updateGroup` validates the
name, resolves every role, and runs the union gate before it writes
either field.

### The membership carve-out

`addGroupMember` and `removeGroupMember` authorize against the **group**,
never the user. The order of the five steps is normative and is what
makes the target substitution unexpressible:

1. `_requireAnyForm($actor, 'groups:update')`.
2. `$group = $this->_groups->findById($groupId)`.
3. `_requireOver($actor, 'groups:update', $group, [$groupId], 'GROUP_NOT_FOUND')`.
4. `mayDelegateGroup($actor, $group)`, else `PERMISSION_DENIED`.
5. `$user = $this->_users->findById($userId)`; `null` throws
   `USER_NOT_FOUND` — **unconditionally**, whatever form the actor holds
   `groups:update` in.

Step 5 is the documented carve-out from the Missing-Target Rule, and it
is a carve-out precisely because the user is not the authorization
target: a caller who has passed steps 1–4 is already authorized over the
group and may name any user in the installation. It does **not** go
through `_requireOver`, and an implementation that routes it through
`_requireOver` for symmetry has changed behavior.

Then the idempotent write:

```php
$ids = $user['group_ids'];
$has = in_array($groupId, $ids, true);
// add:    if ($has) { return ['status' => 'member_added']; }     // no write
// remove: if (!$has) { return ['status' => 'member_removed']; }  // no write
```

An add appends; a remove filters and re-indexes with `array_values`,
preserving the order of the ids that remain. Both return their status
whether or not a write happened — the conformance case asserts
`$users->calls('update') === 0` on the no-op branch, which is only
expressible because the no-op returns before the write rather than
writing the same value back.

### Listings under scoped-only authority

```php
// adminListUsers
if ($this->_permissions->hasPermission($actor, 'users:read')) {
    $rows = $this->_users->list($limit, $offset);
} elseif (in_array('users:read', $actor['scoped_permissions'] ?? [], true)) {
    $rows = $this->_users->listByGroups($actor['group_ids'] ?? [], $limit, $offset);
} else {
    throw new CTGUserbaseError('PERMISSION_DENIED');
}
```

`listGroups` has the identical three-branch shape over `groups:read`,
`$this->_groups->list()`, and
`$this->_groups->listByIds($actor['group_ids'] ?? [])`.

The filtering happens **in storage**, not after the read. Filtering a
page of 50 down to the ones the actor may see is not a page of anything:
`offset` would skip rows the actor cannot see, `limit` would return
short pages, and the two together make paging non-terminating. This is
the entire reason `listByGroups` is on the contract rather than being a
`array_filter` in the operation, and an implementation that calls
`list()` and filters is non-conforming even though it returns the same
first page.

An actor in no group receives an empty list, not an error. Both
`listByGroups([])` and `listByIds([])` return `[]` by contract, so the
empty case needs no branch of its own.

**`listPermissions` contains a registry read failure; nothing else in
this library does.** Step 1 assembles the twenty-two reserved entries
with no storage read at all, because the reserved permissions are defined
in code and are never rows. Step 2 reads the registry through a private
`_registeredPermissions()`, which returns `[]` when the port throws — the
failure is contained in that one step and does not propagate — and step 3
appends what came back, ordered by name ascending, each with
`reserved: false`. The containment exists so the part of the answer with
no storage dependency stays readable when the registry is unavailable,
and so an administrator diagnosing a broken deployment can still see what
the system defines for itself. It is **one method wide and must not be
generalized**: every other operation in this library propagates a storage
failure unchanged, `listRoles` included, and the conformance cases assert
both halves — `listPermissions` against a throwing registry **succeeds**
with exactly the twenty-two reserved entries, `listRoles` against a
throwing role storage **propagates**. The consequence is stated rather
than left implicit: a caller cannot distinguish an empty registry from an
unreachable one by reading this response.

`listRoles` and `listPermissions` do **not** filter. They are targetless,
so a scoped-only holder of `roles:read` is refused with
`PERMISSION_DENIED` rather than handed a narrowed list.

### `group_ids` is not writable from the user side

`adminCreateUser`, `adminUpdateUser`, `register`, and `updateProfile`
all reject a `group_ids` key with `INVALID_ARGUMENT`. The check is
`array_key_exists('group_ids', $input)` — a present key with the value
`[]` is still a rejection, because the rejection is about the key being
addressable at all, not about the value being non-empty.

`adminCreateUser` and `bootstrapAdmin` insert with `group_ids => []`,
and `register` likewise. Membership moves through the two membership
operations and nowhere else, so there is exactly one guarded path to it
and the target of the check is always the group.

`updateProfile`'s existing rejection list — `email`, `roles`, `status`,
and every credential field — gains `group_ids` and is otherwise
unchanged.

### Cascades

| Trigger | Calls | Once? |
|---------|-------|-------|
| `deleteRole($name)` | `users.removeRoleFromAll($name)` | exactly once, whatever the number of holders |
| `deleteRole($name)` | `groups.removeRoleFromAll($name)` | exactly once, whatever the number of conferring groups |
| `deleteGroup($id)` | `users.removeGroupFromAll($id)`, **then** `groups.delete($id)` | exactly once, whatever the number of members |
| `deletePermission` / `updatePermission` | `permissions.removeFromRoles` / `renameInRoles` | unchanged — **no group-side pass** |

The role-deletion cascade is now **two** storage calls, one per side, and
both are required. Leaving the name in groups would reopen the side door
the user-side cascade closes, one level up: a caller holding
`roles:create` but not the deleted role's permissions could re-create the
name and every group that once conferred it would light up again for
every member at once. The conformance assertion is
`$users->calls('removeRoleFromAll') === 1` **and**
`$groups->calls('removeRoleFromAll') === 1` — three holders and two
groups must not produce five calls.

`deleteGroup`'s two steps are **ordered by the design doc**: step 1 is
`users.removeGroupFromAll(group_id)`, step 2 is the group record
delete (Group Deletion Cascade). This spec's order is therefore plain
conformance, not a binding decision.

The doc gives the reason, and the MySQL binding is exactly the case it
names: `fk_members_group ON DELETE CASCADE` means deleting the row first
would remove the membership rows itself, so `removeGroupFromAll` would
report `0` — "a storage binding whose group deletion removes memberships
on its own would otherwise report zero". The final state is the same
either way; the count is not, and the conformance case
(`$users->calls('removeGroupFromAll') === 1`, returning the member
count) is written against the count. The port call is the contract; the
constraint is the backstop.

The design doc pins the case this covers, and it is worth naming because
it looks like a gap: a user with `roles: []` who belongs to a group
conferring `warehouse`, where `warehouse` grants `inventory:write`,
picks up an `updatePermission` rename at their next token issue and a
`deletePermission` removal likewise — while the **group record is never
written**. The conformance assertion is that neither cascade issues a
write to group storage at all (`$groups->calls('update') === 0`), which
is the sharp form of "no group-side pass".

The permission cascades deliberately add nothing. A group holds role
names, never permission strings, so a rename or a delete changes what the
group's roles confer without touching the group record. `renameInRoles`
and `removeFromRoles` are the whole cascade and a group-side pass would
be behavior this spec is not permitted to add.

`adminDeleteUser` gains no membership step. The design doc's reason —
"deleting the record removes its memberships with it" — is satisfied by
`fk_members_user ON DELETE CASCADE`, so the membership rows go with the
user row in the same statement, and there is no group-side roster to
strip. `CTGMemoryUserStorage::delete` must drop the user's memberships
for the same reason, since it has no constraint to do it.

### The zero-roles gate

`login`, `verifyMFA`, and `refresh` evaluate
`$this->_permissions->effectiveRoles($user['roles'], $user['group_ids'])`
and throw `ACCOUNT_LOCKED` when the result is `[]`. The stored `roles`
list being empty is **not** by itself a lock: a user drawing every role
from a group authenticates normally. Nothing is written on this path —
the conformance case asserts `$users->calls('update') === 0` across the
whole rejected login.

`startSession` and `renewSession` both call
`resolveGrants($user['roles'], $user['group_ids'])` and hand the result
to `issue` unchanged. Because both re-resolve on every renewal, a role
change, a group edit, a membership change, and a flip of a role's
`scoped` flag all reach an active client within one `access_ttl`.

The `mfa_pending` challenge token is issued with
`['permissions' => [], 'scoped_permissions' => [], 'group_ids' => []]` —
three empty lists, present as keys, **including for a user who belongs
to groups**. Carrying the user's memberships would hand a
half-authenticated token the material a scoped check is decided on.

---

## MySQL Schema

The design doc declares SQL schema out of scope because storage is a
substitutable contract. This spec is where the relational binding lives.
Target: **MySQL 8.0+ / MariaDB 10.5+** (recursive CTEs for chain
resolution, JSON functions for role and permission lists). Ten tables:
`users`, `roles`, `user_groups`, `user_group_members`, `permissions`,
`refresh_tokens`, `one_time_tokens`, `recovery_codes`,
`login_attempts`, `used_jtis`.

**Membership is a relation, not a list value.** A user's group
memberships are rows in a junction table keyed by both ids, not a JSON
column on the user row — see
[Why membership is a junction table](#why-membership-is-a-junction-table)
below. Roles and permissions stay JSON lists, because a role's
permission list is an **ordered value belonging to the role**, while a
membership is an edge between two id-keyed entities that both exist
independently. The two are not the same shape and are not stored the
same way.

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
    -- NOT NULL with no DEFAULT: `scoped` is a required field on both
    -- definition operations, so there is no value a writer that omitted
    -- it should get. A column default would supply one.
    scoped      TINYINT(1)      NOT NULL,
    created_at  BIGINT UNSIGNED NOT NULL,
    updated_at  BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The GROUP ENTITY table. Named `user_groups` rather than `groups`
-- because GROUPS is a reserved word in MySQL 8.0 (the window-frame
-- unit), and a table whose every statement needs backticks is a
-- standing trap: the first statement written without them is a syntax
-- error found at runtime. `user_groups` needs no quoting anywhere and
-- reads correctly next to `user_group_members`.
CREATE TABLE user_groups (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name       VARCHAR(64)     NOT NULL,
    roles      JSON            NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    updated_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_user_groups_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The MEMBERSHIP relation. The composite primary key is what makes
-- membership idempotent by construction: a user cannot be in a group
-- twice, so `addGroupMember` is an INSERT IGNORE and needs no read to
-- decide. idx_members_group is the index the membership filter and the
-- membership cascade both drive from.
CREATE TABLE user_group_members (
    user_id  CHAR(32)        NOT NULL,
    group_id BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (user_id, group_id),
    KEY idx_members_group (group_id),
    CONSTRAINT fk_members_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_members_group
        FOREIGN KEY (group_id) REFERENCES user_groups (id) ON DELETE CASCADE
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
    -- The session identity binding: the jti of the access token issued
    -- alongside this record, written by bindAccessJTI at issue time and
    -- read by findByAccessJTI. CHAR(32) because a jti is
    -- bin2hex(random->bytes(16)), the same width used_jtis.jti carries.
    -- NULLable, because the record exists for the instant between insert
    -- and bind, and because a record minted before this column existed
    -- carries none — which Session Identity treats as "cannot identify
    -- the caller" and therefore as sparing nothing.
    access_jti     CHAR(32)            NULL,
    user_agent     VARCHAR(512)        NULL,
    ip             VARCHAR(45)         NULL,
    created_at     BIGINT UNSIGNED NOT NULL,
    last_used_at   BIGINT UNSIGNED     NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_refresh_hash (token_hash),
    UNIQUE KEY uq_refresh_parent (parent_id),
    KEY idx_refresh_user (user_id, revoked_at, expires_at),
    KEY idx_refresh_replaced (replaced_by_id),
    -- findByAccessJTI searches the whole table by exact string equality,
    -- on every "all sessions except mine" call. A plain index, not
    -- UNIQUE: a jti is unique by construction, but uniqueness here would
    -- be a constraint the schema cannot usefully enforce over NULLs and
    -- would turn a re-bind into a write failure rather than a no-op.
    KEY idx_refresh_access_jti (access_jti)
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
    -- CHAR(32): a jti is bin2hex(random->bytes(16)) — 16 octets, 32 hex
    -- characters — as a property of how CTGJWTService::issue generates it.
    -- CHAR(64) is the width of a SHA-256 hex digest, which this column
    -- does not hold; the two are not interchangeable, and the wider one
    -- would pad.
    jti           CHAR(32)        NOT NULL,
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
permission rows, and — because the library defines no groups at all —
no group rows. Both reserved roles and all twenty-two reserved
permissions are fixed in code
(`CTGPermissionService::ADMIN_PERMISSIONS` / `USER_PERMISSIONS`), and the
doc is explicit that they are "never rows" in storage and must resolve
with storage empty or failing.

**The two membership foreign keys are the only foreign keys in the
schema, and they are deliberate.** Everywhere else the doc pins an
observable partially-stripped state that a constraint would make
unrepresentable. Membership is the opposite case: there is no state in
which a membership row should outlive either end of it, and a membership
naming a user or a group that does not exist is not a state this library
can produce or repair. `ON DELETE CASCADE` on both sides is therefore
the relational statement of a rule the design doc already makes —
"deleting the record removes its memberships with it".

One consequence is worth stating plainly: **the foreign key makes a
membership referencing a nonexistent group structurally impossible in
MySQL.** The design doc's unknown-group rule — an id that resolves to
nothing contributes nothing, raises nothing, and is echoed unchanged
into `group_ids` — therefore remains reachable only through
`CTGMemoryGroupStorage`, which has no referential integrity. The rule is
still normative and still implemented; the conformance cases that pin it
run against the memory doubles, and the staging suite cannot construct
the state to test it.

**No other foreign keys.** `adminDeleteUser` cascades by *revoking*
refresh tokens and *invalidating* one-time tokens and only then deletes
the user row, and the doc pins the observable partially-stripped state
that a mid-cascade failure leaves behind (Administration — Users: "the
cascade runs before the delete"). An `ON DELETE CASCADE` would delete
rows the doc requires to survive as revoked, and an `ON DELETE RESTRICT`
would refuse the delete outright. Referential integrity is the
operation's job, by design.


#### Why membership is a junction table

Roles live in a JSON list on the user row; memberships do not. The two
look alike in the design doc — both are lists on the user record — and
storing them the same way was considered and rejected.

A role name is an **ordered value belonging to the user**: it names
something that may or may not exist, the design doc requires an unknown
name to contribute nothing rather than to be an error, and the order of
the list is observable. That is a value, and a JSON list is how this
schema stores values.

A membership is an **edge between two id-keyed entities that both exist
independently**. `users` has a primary key, `user_groups` has a primary
key, and a membership is the pair. Storing it as a value on one end
means the database cannot state the one invariant that actually holds —
that both ends exist — and every operation that depends on it has to
re-establish it in PHP. The junction table lets the schema say it once:

- **Integrity is declared, not maintained.** `fk_members_group` makes a
  membership naming a deleted group unrepresentable, and
  `fk_members_user` does the same for a deleted user. Under a JSON
  column both are ordinary states the application has to avoid producing
  and has to tolerate reading.
- **The cascades become single statements with the right return
  value.** `removeGroupFromAll` is `DELETE … WHERE group_id = ?`, whose
  affected-row count *is* the number of users changed. Under a JSON
  column it was an `UPDATE` that had to find an integer's index inside a
  JSON array and splice it out while preserving the order of the rest —
  which `JSON_SEARCH` cannot do at all (it matches strings only) and
  `JSON_ARRAYAGG` cannot do deterministically (its element order is
  unspecified). The only working form needed `JSON_TABLE`, which raised
  the MariaDB floor to 10.6 for one statement.
- **The membership filter is indexed and pages correctly.**
  `listByGroups` is an `EXISTS` over `idx_members_group`. Under a JSON
  column it was an OR of `JSON_CONTAINS` calls — a full table scan, with
  one predicate per supplied id, on the one query whose whole reason for
  existing is that filtering after the read breaks paging.
- **Membership is idempotent by construction.** `PRIMARY KEY (user_id,
  group_id)` means a user cannot be in a group twice, so `addGroupMember`
  is an `INSERT IGNORE` and the design doc's idempotence requirement is a
  property of the key rather than of a `in_array` check the application
  has to remember to write.
- **The reserved-word problem disappears with the name.** `GROUPS` is
  reserved in MySQL 8.0; `user_groups` is not, needs no quoting
  anywhere, and reads correctly beside `user_group_members`.

What it costs, stated: a user record is no longer one row, so reading
one costs a second query, and `users.update($id, ['group_ids' => …])`
reconciles child rows inside a transaction instead of writing a column.
The port contract is unchanged either way — `UserStorage` still has
exactly the methods the design doc lists, `group_ids` is still a key on
the user record shape, and nothing above the storage boundary knows
which of the two shapes is underneath.

### Storage implementation notes

| Concern | Approach |
|---------|----------|
| Time | The bound `Clock`. `$this->_clock->now()` is the only time source in this namespace, and only three statements need one (`users.removeRoleFromAll`, `user_groups.removeRoleFromAll`, `recovery_codes.replaceAllForUser`); every other timestamp arrives as an `at` argument. All nine classes take the binding regardless — the uniform construction shape, and what makes Release Gate 1's grep for `time()` a whole-namespace assertion rather than a per-class one. |
| Id generation | `bin2hex($random->bytes(16))` inside the storage class, for `users`, `refresh_tokens`, `one_time_tokens`, `recovery_codes`, `permissions` — **minted only when the record handed to `insert` carries no `id`, or an empty one.** A non-empty supplied id is kept and returned, which is what lets a fixture name the rows it seeded; the memory doubles do the same, and the two must agree. `roles` is keyed by `name`; `used_jtis` by `jti`; `login_attempts` and **`user_groups`** use `AUTO_INCREMENT`. Group ids are the one identifier the design doc types as an `int` and requires storage to assign, so `GroupStorage::insert` returns `(int) $db->lastInsertId()` — never a random hex id, and never a caller-supplied value. `user_group_members` has no surrogate id; its key is the pair. |
| JSON list columns | `users.roles`, `roles.permissions`, and `user_groups.roles`: `json_encode` of a **list**; decoded with `json_decode($v, true)` and `array_values`. JSON arrays preserve order, which the doc requires ("leaving that role's other permissions and their order unchanged"). `group_ids` is **not** among them — it is assembled from the junction, below. |
| `group_ids` element type | Entries are cast to `int` **in the storage class** — `(int) $row['group_id']`. PDO returns integer columns as strings under some drivers, and `hasPermissionOver` intersects that list against the token's, so a `"7"` would silently fail to overlap `7`. One guard, at the boundary. See [JC-19](#language-specific-decisions). |
| `group_ids` assembly | A **second query**, never a `JSON_ARRAYAGG` or `GROUP_CONCAT` in the row query: `SELECT user_id, group_id FROM user_group_members WHERE user_id IN (…) ORDER BY user_id, group_id ASC`, grouped in PHP. `JSON_ARRAYAGG`'s element order is unspecified in MySQL 8.0 and cannot be pinned with `ORDER BY`, and a `group_ids` whose order varies between reads makes `effectiveRoles`'s output order — which conformance cases assert exactly — non-deterministic. `findById` / `findByEmail` issue the same query for one id. `list` and `listByGroups` issue it once for the whole page, so a page costs two round trips regardless of its size. A user with no rows gets `[]`, never a missing key. |
| `group_ids` assembly — the empty page | **A page with zero rows skips the second query entirely and returns `[]`.** `IN ()` is a syntax error, exactly as it is in `listByGroups` and `listByIds`, so the same guard applies at the same place: build the id list, return early if it is empty, otherwise query. This is reachable on any `list`/`listByGroups` whose offset is past the end and on `listByGroups` for an actor whose groups nobody is in — both ordinary outcomes, not edge cases, which is why the guard is stated rather than left to the `IN` clause builder. `findById` / `findByEmail` cannot hit it: they return `null` before assembling anything. |
| `group_ids` ordering | **Ascending by `group_id`**, always — `ORDER BY group_id ASC` on the assembly query, with no `position` column on the junction. This is the design doc's set rule, not a binding choice: membership is a set rendered ascending by id. `resolveGrants` canonicalizes again on its own input, so the two agree by construction rather than by coincidence. See [JC-23](#language-specific-decisions) for why the order comes from the query rather than a stored position. |
| `roles.scoped` | `TINYINT(1)`, read back as `(bool)` in the storage class. The record shape types it `bool`, so a storage class returning `0`/`1` is non-conforming: `mayDelegateRole` passes it straight into `mayGrant`'s `bool` parameter, and under `strict_types=1` an `int` there is a `TypeError` rather than a silent coercion — which is the good failure, but it is a failure. |
| `status` column | `VARCHAR`, deliberately **not** `ENUM`: the doc requires an unrecognized stored status (written by a migration or a second writer) to be readable and to fail closed *without being rewritten* (Status Values). `ENUM` would make that state unrepresentable. |
| `users.list` ordering | `ORDER BY created_at ASC, id ASC` — the doc's stable paging tiebreak. |
| `LIMIT` / `OFFSET` binding | **Bound as placeholders; `CTGDB` already binds them as integers.** `CTGDBConn::_bindValues` routes every value through `_resolveType`, whose `is_int($value) => [$value, PDO::PARAM_INT]` arm means a PHP `int` is bound `PDO::PARAM_INT` with no annotation at the call site (`ctg-php-db/src/CTGDBConn.php`). That matters because `PDO::PARAM_STR` on a `LIMIT` placeholder emits `LIMIT '50'`, which MySQL rejects — the classic emulated-prepares failure. The storage classes therefore pass `$limit` and `$offset` as plain `int`s and interpolate nothing. `CTGDBQuery`'s builder route is safe by a different mechanism: `limit(int)` / `offset(int)` are `int`-typed setters stored in `?int` properties and interpolated, so a non-integer cannot reach the SQL there either. |
| `existsWithRole` | `SELECT 1 FROM users WHERE JSON_CONTAINS(roles, JSON_QUOTE(?)) LIMIT 1`. |
| `listByGroups` | `SELECT u.* FROM users u WHERE EXISTS (SELECT 1 FROM user_group_members m WHERE m.user_id = u.id AND m.group_id IN (…)) ORDER BY u.created_at ASC, u.id ASC LIMIT ? OFFSET ?` — one placeholder per id. `EXISTS` rather than a `JOIN` so no `DISTINCT` is needed: a user in two of the supplied groups must appear once, and a join that returned them twice would corrupt the page. The predicate is in the `WHERE` clause, so `limit` and `offset` page over the filtered set and a page of 50 is a page of 50. The correlated `EXISTS` drives from `PRIMARY KEY (user_id, group_id)` — it probes by `user_id` prefix for each candidate row, which is what the composite key's leading column is for; `idx_members_group` is not what serves this query, it serves `removeGroupFromAll`'s `WHERE group_id = ?`. An empty `$groupIds` returns `[]` **without issuing a query** — the contract says an empty list matches nothing, and `IN ()` is a syntax error. |
| `removeGroupFromAll` | `DELETE FROM user_group_members WHERE group_id = ?`, returning the affected-row count — which is exactly the number of user records changed, because the primary key makes at most one row per (user, group). One statement, one round trip, no read-modify-write, and no ordering concern: removing an edge cannot disturb the order of the edges that remain. |
| `removeGroupFromAll` vs the FK | `fk_members_group ON DELETE CASCADE` already removes those rows when the group row is deleted, so in MySQL the explicit call is redundant. **It is still normative and still called.** `CTGAdminOps::deleteGroup` issues `users.removeGroupFromAll($id)` **before** `groups.delete($id)`, so the count is observed while the rows are still there; the port method is the contract every storage binding implements, `CTGMemoryUserStorage` has no referential integrity and needs it, and the design doc pins a conformance case that counts the call exactly once. Reordering the two — or dropping the call because the FK covers it — makes the count zero and the case fail, which is the case doing its job. |
| Membership writes | `users.update($id, ['group_ids' => $new])` reconciles the junction inside one transaction: `DELETE FROM user_group_members WHERE user_id = ? AND group_id NOT IN (…)` then `INSERT IGNORE INTO user_group_members (user_id, group_id) VALUES …`. `INSERT IGNORE` is what makes a re-add a no-op at the storage layer, and the composite primary key is what makes `INSERT IGNORE` correct rather than lossy. The operation layer still returns before calling `update` at all on an idempotent no-op, so `calls('update') === 0` holds — the storage-level idempotence is a second line, not the first. A `$new` of `[]` deletes every row for the user; `NOT IN ()` is a syntax error, so the empty case is an unconditional `DELETE … WHERE user_id = ?` with no second clause. **`INSERT IGNORE` downgrades foreign-key violations to warnings**, so a `group_id` naming no group would be silently dropped rather than refused. That is unreachable through the library — every membership write is downstream of `addGroupMember`/`removeGroupMember`, which load the group by id and refuse with `GROUP_NOT_FOUND` or `PERMISSION_DENIED` before any write — but it is worth knowing that the constraint is not the thing refusing it, the operation is. A caller writing the junction directly gets no error and no row. |
| `GroupStorage.removeRoleFromAll` | The `users.removeRoleFromAll` statement with `user_groups` in place of `users` — **including the inline LIKE-escape literal, and the same escape character**. Group role lists hold role names, which legally contain `_`, so the hazard below applies to this statement identically and for the same reason. |
| `GroupStorage.list` / `listByIds` | `ORDER BY name ASC`. `listByIds` is `WHERE id IN (…)` with one placeholder per id, in the same name order; an empty input returns `[]` without a query. |
| `GroupStorage.delete` | `DELETE FROM user_groups WHERE id = ?`. `fk_members_group` removes any surviving membership rows, which after `deleteGroup`'s explicit cascade is none — the constraint is the backstop for a row written outside this library, not the mechanism. |
| `removeRoleFromAll` | One statement, one round trip, **three** bound values and one inline `'&#124;'` escape literal — see [the escaping hazard](#json_search-is-a-like-match) below for why `JSON_SEARCH`'s escape argument is not optional and why it is a literal rather than a placeholder (MySQL refuses the placeholder). `'one'` is sufficient because a user's role list is deduplicated, so a name appears at most once. Returns the affected-row count. |
| `countFailuresSince` | `WHERE identifier = ? AND success = 0 AND created_at >= ? AND created_at > COALESCE((SELECT MAX(created_at) FROM login_attempts WHERE identifier = ? AND success = 1), 0)` — strictly more recent than the last success, per the contract's stated semantics. The in-memory double uses the identical strict comparison. **The strict `>` is a deliberate reading of "since the last success", and it decides the same-second case:** a failure recorded in the same whole second as a success is **not** counted. Timestamps are whole seconds ([JC-10](#language-specific-decisions)), so a failed attempt immediately following a success within one second is indistinguishable from one preceding it, and the two readings differ. `>` was chosen because the alternative counts a failure that may have happened *before* the success against the user, which is a lockout the operator cannot explain. Both bindings must agree, which is why the double's comparison is named here rather than left to whatever the implementation happens to write. |
| `rotateRefreshToken` atomicity | `UNIQUE KEY uq_refresh_parent (parent_id)`. Two concurrent rotations of one token both attempt a successor with the same `parent_id`; exactly one insert survives, and the loser re-reads the presented record, finds it revoked, and takes the reuse path. This is the doc's "unique constraint on `parent_id`" option, made concrete. |
| `OneTimeTokenStorage.markUsed` | **A conditional UPDATE, and its affected-row count is the return value.** `UPDATE one_time_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL` — `$this->_db->execute(...)` returns the rows changed, which is `1` when this call spent the token and `0` when it was already spent or the id names nothing. No read, no `SELECT … FOR UPDATE`, no transaction: the predicate and the write are one statement, which is what makes single-use true rather than merely likely. The `used_at` a losing caller carries is never written, so the timestamp on the record stays the one the caller that actually spent it wrote. |
| `UsedJTIStorage.markConsumed` | The same shape over the JTI ledger: `UPDATE used_jtis SET consumed_at = ? WHERE jti = ? AND consumed_at IS NULL`, returning the affected-row count — `1` for the caller that claimed the identifier, `0` for every later caller and for an unknown jti. The `PRIMARY KEY (jti)` makes the row unique; the `consumed_at IS NULL` predicate is what makes the claim exclusive. |
| `RefreshTokenStorage.bindAccessJTI` / `findByAccessJTI` | `UPDATE refresh_tokens SET access_jti = ? WHERE id = ?` and `SELECT * FROM refresh_tokens WHERE access_jti = ? LIMIT 1`, the latter driving from `idx_refresh_access_jti`. The read searches the **whole table** and applies no `user_id`, `revoked_at`, or `expires_at` predicate — ownership is the caller's check (`sessionOfActor` step 3), and a revoked or expired record still being returned is correct: the caller is asking which record its token named, not whether that record is live. |
| Transactions | **Raw `START TRANSACTION` / `COMMIT` / `ROLLBACK` through `$this->_db->execute()`**, wrapped in `try`/`catch` with the `ROLLBACK` in the catch and a re-throw after it. A storage class is handed a `CTGDB`, and `CTGDB` exposes no transaction handle and no `CTGDBConn` — there is no `begin()`/`commit()` API to call, so the statements are the API. Every multi-statement storage operation uses this form: `users.update` reconciling the junction, `replaceAllForUser`, `renameInRoles`, `removeFromRoles`, and `revokeChain`. |
| `revokeChain` | **Two statements inside one transaction**, not one. First a recursive-CTE `SELECT` collecting the transitive closure over `parent_id`/`replaced_by_id` in both directions, read into PHP; then `UPDATE … SET revoked_at = ? WHERE id IN (…) AND revoked_at IS NULL` with one bound placeholder per collected id. It is two statements because `WITH RECURSIVE … UPDATE` — a CTE feeding an `UPDATE` in a single statement — is **MariaDB 10.6+** and would raise the engine floor for this one cascade; MySQL 8.0 supports it but the floor has to hold for both. The transaction is what makes the pair atomic, and it is required for that reason rather than for the read. Returns the number of rows **this call** actually revoked; already-revoked members count as chain membership but not toward the return value, which is why the `revoked_at IS NULL` predicate is on the `UPDATE` and not on the `SELECT`. |
| `renameInRoles` / `removeFromRoles` | Inside one transaction: `SELECT name, permissions FROM roles WHERE JSON_CONTAINS(permissions, JSON_QUOTE(?)) FOR UPDATE`, rewrite each list in PHP preserving order, write back. The row locks are what make a partial cascade unreachable, which is why the doc made these storage operations instead of an operation-layer loop. |
| `findByHash` (recovery codes) | `SELECT … WHERE user_id = ? AND code_hash = ?` with **no** `used_at` predicate. The unused-only variant is gone from the contract: an unused-only lookup returns null for both "never issued" and "already spent" and collapses the distinction `RECOVERY_CODE_INVALID` and `RECOVERY_CODE_ALREADY_USED` exist to draw. **Test-author note:** `uq_recovery_user_hash` is a real uniqueness constraint, so a scripted random source that emits the same octets twice inside one `generate()` produces two identical code hashes and the second insert fails. Script distinct octets per code, or the failure looks like a storage bug rather than a fixture bug. |
| Errors | `CTGDBError` is not translated. There is no error type in the doc's 53-type table for a storage failure, and adding one is forbidden, so it propagates unchanged and reaches the endpoint layer as a non-`CTGUserbaseError` throwable → 500 `"Internal error"`. |

`deleteRole` cascades on **both** sides: `users.removeRoleFromAll($name)`
and `groups.removeRoleFromAll($name)`, each one atomic operation, one
statement, no paging. "No dangling role name survives a deletion" is
therefore a property of two statements rather than of a loop that could
be interrupted halfway, and it holds for group records as well as user
records. `deleteGroup`'s cascade is `users.removeGroupFromAll($id)`,
under the same rule.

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
   SET roles      = JSON_REMOVE(roles, JSON_UNQUOTE(JSON_SEARCH(roles, 'one', ?, '|'))),
       updated_at = ?
 WHERE JSON_CONTAINS(roles, JSON_QUOTE(?))
```

**Three** bound values and one SQL literal, in this order:

| # | Value | Consumed by |
|---|-------|-------------|
| 1 | the role name **escaped** — every `&#124;`, `%`, and `_` prefixed with `&#124;` | `JSON_SEARCH`'s pattern |
| — | the one-character SQL literal `'&#124;'`, written into the statement text | `JSON_SEARCH`'s escape-character argument |
| 2 | `updated_at` | the `SET` |
| 3 | the role name **unescaped** | `JSON_CONTAINS`, an exact-equality test that takes the literal |

- **The escape character is a pipe, `|`, not a backslash — and it is a
  literal in the statement text, not a bound parameter.** The literal is
  not a preference: **MySQL refuses the placeholder there.**
  `JSON_SEARCH`'s escape-character argument must be a constant the server
  can read while preparing the statement, so a `?` in that position is a
  syntax error at prepare time and the statement never runs. An earlier
  revision of this spec bound it, which was unimplementable as written;
  this row is the correction. The pipe is still the right character for
  the reason it always was: a `'\\'` literal means different things under
  different `sql_mode` settings — `NO_BACKSLASH_ESCAPES` changes how the
  server reads backslashes in string literals — and it is additionally
  double-escaped by the time it has been through a PHP string, a SQL
  literal, and LIKE, which is three layers to get right in a value one
  character long. A pipe has no meaning in any of the three, so there is
  nothing to escape and nothing to read twice, and writing it inline
  costs nothing a bound value would have bought.
- A pipe is safe to *use* as the escape character because it cannot
  appear in a role name (`/^[a-z0-9][a-z0-9_-]{0,63}$/`). It is nonetheless
  escaped in value 1 alongside `%` and `_`, because `removeRoleFromAll`
  is a storage method and must not assume its argument passed the
  operation layer's validation.
- Escaping order matters: escape the pipe first, then `%` and `_`, or
  the escape characters introduced by the later passes get escaped by
  the first.

**Do not "simplify" this by dropping the escape argument.** It looks like
noise, the common case passes without it, and nothing fails loudly when
it is gone. The conformance case that catches its removal: register roles
`ops_role` and `opsxrole`, give one user only `opsxrole`, then
`deleteRole('ops_role')` — that user must still hold `opsxrole`
afterwards, and `modifiedIds()` must not contain their id.

`CTGMySQLGroupStorage::removeRoleFromAll` is the **same statement over
`user_groups`**, with the same three bound values in the same order and
the same inline `'|'` escape literal. Both statements must use the same escape
character: a group's `roles` list holds role names, a group conferring
`opsxrole` must survive `deleteRole('ops_role')` untouched, and two
statements matching the same values by two different rules is a
difference nothing would surface. The conformance case is the one above
with a group in place of the user, and
`CTGMemoryGroupStorage::modifiedIds()` is what expresses it.

**`renameInRoles` and `removeFromRoles` have no such hazard**, and it is
worth saying so rather than gesturing at "the same care": they never
build a LIKE pattern. Each selects with `JSON_CONTAINS(permissions,
JSON_QUOTE(?))` — exact equality, wildcards inert — then rewrites the
decoded list in PHP with a strict `===` comparison per entry. A
permission string may carry `%` and `_` freely and neither is ever
interpreted. The only reason those two need care is transactional, not
lexical: the `FOR UPDATE` row locks, below.

## Endpoint Binding

Bound to `ctg-php-api-server` **2.1.0** (tag `2.1.0`, commit `0c6a082`).
That library satisfies the four capabilities the design doc's Adaptation
Notes → HTTP surface require, each as first-class surface: content-type
rejection (`acceptedContentTypes`, a **server** config key in 2.0),
cookie reading (`CTGRequest::cookies()`), `Set-Cookie` emission alongside
the automatic headers (custom response headers, `Set-Cookie` named as
contract), and a bodyless 204 (`CTGResponse::initNoContent()`).

2.0.0 adds three things this layer needs that the doc's capability list
does not name:

- **An open `CTGServerError` type set.** Any non-empty string is a valid
  error type, so this library's own type names — `PERMISSION_DENIED`,
  `GROUP_NOT_FOUND`, `TOTP_CODE_REPLAYED` — go out verbatim in the
  library's own failure envelope. Under 1.1 they could not, which is the
  whole reason the 1.1 binding hand-built every failure body.
- **Headers on a thrown typed error.** A `CTGServerError` carries a
  header map, so a failure that must also set a cookie no longer has to
  be a hand-built body returned from the handler.
- **Per-URL composition.** `CTGAPIServer::compose()` merges several
  single-verb `CTGEndpoint` values into one served method map, so a
  parameter belongs to the method that declared it rather than to
  whichever binding happened to sit next to it.

2.1.0 adds one more, and it is the one the 2.0 binding was still
working around:

- **A throwable plain-string failure envelope.**
  `CTGServerError::unauthenticated($message, $headers)` is the sole
  producer of 2.1's **string result form**, whose `result` field is the
  message itself rather than a `{type, message}` map. The design doc's
  authorization envelope is exactly that shape, so it is now a thrown
  error like every other failure, carrying its own `Set-Cookie` when the
  case needs one.

**Three renames run through every code block below**, and they are
mechanical: the namespace is `CTG\APIServer`, the policy class is
`CTGCORSPolicy`, and the three response factories are `initJSON`,
`initNoContent`, and `initRaw`. **This library uses only the first two.**
`CTGResponse::initRaw()` had exactly one call site under the 2.0 binding
— the plain-string 401 envelope — and 2.1 removed the need for it. See
[Failure emission](#failure-emission).

### Item endpoints

The five item endpoints take their id as a **required query parameter**
on a **singular** path, and the one relationship endpoint carries both
identifiers the same way:

| Endpoint | Method(s) | Operation(s) |
|----------|-----------|--------------|
| `/me/session?id=…` | DELETE | `revokeSession` |
| `/admin/user?id=…` | GET, PATCH, DELETE | `adminGetUser`, `adminUpdateUser`, `adminDeleteUser` |
| `/admin/group?id=…` | GET, PATCH, DELETE | `getGroup`, `updateGroup`, `deleteGroup` |
| `/admin/role?name=…` | PUT, DELETE | `updateRole`, `deleteRole` |
| `/admin/permission?name=…` | PUT, DELETE | `updatePermission`, `deletePermission` |
| `/admin/group/member?id=…&user_id=…` | POST, DELETE | `addGroupMember`, `removeGroupMember` |

The membership endpoint is the design doc's relationship form: a
singular noun naming the relationship, with both identifiers as query
parameters, `id` being the **group** because the group is what the
operation authorizes against. The parameter order carries no meaning.

`/admin/group?id=` uses **PATCH**, not PUT, because both of its body
fields are optional and an omitted one is untouched — the same
convention `/admin/user?id=` follows. `/admin/role?name=` keeps PUT
because its body is the role's complete intended state, and now that
`scoped` is required alongside `permissions`, that is more literally
true than it was. A present `roles` list on `PATCH /admin/group` still
replaces the stored list wholesale: PATCH governs which fields are
addressed, not how a present list is applied.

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

Two files per path, in two places, because 2.0 splits **declaring** an
endpoint from **serving** one.

**Twenty-eight entry-point files under `public/`** — one per **path**,
not one per table row. The design doc's endpoint table has 41 method rows
across 28 distinct paths, and filesystem routing resolves a path to a
file, so `/me` is one file carrying GET and PATCH, `/admin/user` is one
carrying GET, PATCH, and DELETE, and so on. `public/` is the deployment's
document root. Each file requires the deployment-owned wiring file, which
sits **outside** the document root and returns the composed
`CTGUserbaseHTTP` together with the deployment's own CORS and body-size
values, then builds one `CTGAPIServer`, composes that path's producers,
and runs.

**Forty-one producer methods across twenty-eight classes in
`src/Endpoints/`**, filed in lowercase route folders that mirror
`public/` one-to-one (`src/Endpoints/auth/mfa/` ↔ `public/auth/mfa/`;
class names unchanged — the folder is organizational, carried by a
composer `classmap` entry rather than PSR-4, so a new endpoint file
needs a `composer dump-autoload`) — one method per table row, named for
its HTTP verb,
each returning a `CTGEndpoint` that declares its own parameters and binds
that one verb. `compose()` merges them. This is what makes a path with
three methods three independent declarations rather than one endpoint
whose parameters have to be untangled by declaration order.

The two halves line up one-to-one: `public/admin/user.php` composes
`CTGUserbaseAdminUser::GET`, `::PATCH`, and `::DELETE`.

```
bootstrap.php                     # deployment wiring; returns
                                  # [CTGUserbaseHTTP, deployment map]
                                  # (outside the document root)
public/
├── auth/
│   ├── register.php              POST /auth/register
│   ├── verify-email.php          POST /auth/verify-email
│   ├── login.php                 POST /auth/login
│   ├── refresh.php               POST /auth/refresh
│   ├── logout.php                POST /auth/logout
│   └── mfa/verify.php            POST /auth/mfa/verify   [mfa_pending scope]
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
    ├── groups.php                GET, POST /admin/groups
    ├── group/
    │   ├── index.php             GET, PATCH, DELETE /admin/group?id=
    │   └── member.php            POST, DELETE /admin/group/member?id=&user_id=
    ├── permissions.php           GET, POST /admin/permissions
    └── permission.php            PUT, DELETE /admin/permission?name=
```

`/me`, `/me/email`, and `/admin/group` are directories with an
`index.php`, which requires `DirectoryIndex index.php` (Apache) or the
equivalent `index` directive (nginx) — the same deployment expectation
api-server already carries. `/admin/group` is a directory rather than a
`group.php` for the reason `/me/email` is: it has a child path
(`/admin/group/member`), and a file and a directory cannot share a name.
`/admin/user` stays a flat `user.php` because it has none.

`public/admin/bootstrap.php` (the endpoint) is distinct from
`bootstrap.php` (the wiring include). Under 2.0 they can no longer
collide: the wiring file is one directory above the document root, and
the entry point reaches it as `dirname(__DIR__, 2) . '/bootstrap.php'`.

The producer classes carry the same 28 names, path-derived and prefixed:
`CTGUserbase` + the path segments in `PascalCase` with acronyms
uppercased (`MFA`), the query parameter contributing nothing to the name.
A method is named for its verb and nothing else, so `compose()`'s
argument list reads as the table row it implements. **All twenty-eight
are named here** — the rule alone left four of them ambiguous, and a
producer whose name a reader has to derive is a producer an entry point
can name wrongly:

| Path | Class | Methods |
|------|-------|---------|
| `/auth/register` | `CTGUserbaseAuthRegister` | `POST` |
| `/auth/verify-email` | `CTGUserbaseAuthVerifyEmail` | `POST` |
| `/auth/login` | `CTGUserbaseAuthLogin` | `POST` |
| `/auth/refresh` | `CTGUserbaseAuthRefresh` | `POST` |
| `/auth/logout` | `CTGUserbaseAuthLogout` | `POST` |
| `/auth/mfa/verify` | `CTGUserbaseAuthMFAVerify` | `POST` |
| `/password/forgot` | `CTGUserbasePasswordForgot` | `POST` |
| `/password/reset` | `CTGUserbasePasswordReset` | `POST` |
| `/mfa/setup` | `CTGUserbaseMFASetup` | `POST` |
| `/mfa/confirm` | `CTGUserbaseMFAConfirm` | `POST` |
| `/mfa/disable` | `CTGUserbaseMFADisable` | `POST` |
| `/me` | `CTGUserbaseMe` | `GET`, `PATCH` |
| `/me/password` | `CTGUserbaseMePassword` | `POST` |
| `/me/email` | `CTGUserbaseMeEmail` | `POST` |
| `/me/email/confirm` | `CTGUserbaseMeEmailConfirm` | `POST` |
| `/me/email/revert` | `CTGUserbaseMeEmailRevert` | `POST` |
| `/me/sessions` | `CTGUserbaseMeSessions` | `GET`, `DELETE` |
| `/me/session?id=` | `CTGUserbaseMeSession` | `DELETE` |
| `/admin/bootstrap` | `CTGUserbaseAdminBootstrap` | `POST` |
| `/admin/users` | `CTGUserbaseAdminUsers` | `GET`, `POST` |
| `/admin/user?id=` | `CTGUserbaseAdminUser` | `GET`, `PATCH`, `DELETE` |
| `/admin/roles` | `CTGUserbaseAdminRoles` | `GET`, `POST` |
| `/admin/role?name=` | `CTGUserbaseAdminRole` | `PUT`, `DELETE` |
| `/admin/groups` | `CTGUserbaseAdminGroups` | `GET`, `POST` |
| `/admin/group?id=` | `CTGUserbaseAdminGroup` | `GET`, `PATCH`, `DELETE` |
| `/admin/group/member?id=&user_id=` | `CTGUserbaseAdminGroupMember` | `POST`, `DELETE` |
| `/admin/permissions` | `CTGUserbaseAdminPermissions` | `GET`, `POST` |
| `/admin/permission?name=` | `CTGUserbaseAdminPermission` | `PUT`, `DELETE` |

Twenty-eight classes, forty-one methods — the design doc's endpoint table
row for row. `CTGUserbaseMeSessions` (plural, the collection) and
`CTGUserbaseMeSession` (singular, the item) differ by one character and
bind different verbs at different paths; so do `CTGUserbaseAdminGroups` /
`CTGUserbaseAdminGroup`, `CTGUserbaseAdminRoles` /
`CTGUserbaseAdminRole`, `CTGUserbaseAdminUsers` / `CTGUserbaseAdminUser`,
and `CTGUserbaseAdminPermissions` / `CTGUserbaseAdminPermission`. That is
the singular-path convention under [Item endpoints](#item-endpoints)
carried into the class names, and it is exactly why the list is written
out.

### Endpoint shape

Every path follows one shape, in two halves.

**The entry-point file.** `public/auth/login.php`, and every one of the
other twenty-seven differs only in which producers it names:

```php
<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogin;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 2) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([CTGUserbaseAuthLogin::POST($http)])
    ->run();
```

**`dirname(__DIR__, 2)` is depth-dependent, and four files are deeper.**
`public/auth/login.php` sits two levels below the package root; the
nested ones — `public/auth/mfa/verify.php`,
`public/me/email/index.php` and its two siblings, and
`public/admin/group/index.php` and `member.php` — sit three, and write
`dirname(__DIR__, 3)`. It is the only line in an entry-point file that is
not identical across all twenty-eight, which is reason enough to say so
here rather than let a copied file resolve to the wrong directory.

`$deployment` carries the two values this library does not own — `cors`
and `max_body_size`. `buildServerConfig` supplies the other three, so no
entry point states `acceptedContentTypes`, `expose_error_details`, or
`onAuth`, and no entry point can get one of them wrong. `bootstrap.php`
returns both — the wired `CTGUserbaseHTTP` and that deployment map — as a
two-element list, so a single `require` is the whole of an entry point's
setup. A path binding several methods composes several producers:

```php
CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([
        CTGUserbaseAdminUser::GET($http),
        CTGUserbaseAdminUser::PATCH($http),
        CTGUserbaseAdminUser::DELETE($http),
    ])
    ->run();
```

**The producer.** `src/Endpoints/auth/CTGUserbaseAuthLogin.php`:

```php
<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

class CTGUserbaseAuthLogin
{
    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /auth/login
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('email', CTGUserbaseValidators::email())
            ->requiredBodyParam('password', CTGUserbaseValidators::opaque())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    $result = $http->auth()->login([
                        'email'      => $request->params('email'),
                        'password'   => $request->params('password'),
                        'ip'         => CTGUserbaseHTTP::clientIp(),
                        'user_agent' => $request->headers('user-agent'),
                    ]);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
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
            });
    }
}
```

Administration producers call `$http->admin()` instead of
`$http->auth()`; nothing else about the shape differs.

**Parameters are declared before the verb, and that ordering is
normative.** Under api-server 2.0 a parameter declaration is *captured by
the next binding*, so a `requiredBodyParam` written after `->POST(...)`
is an **orphan** and `compose()` rejects the whole entry rather than
serving a method whose parameter is silently absent. The 1.1 spelling —
handler first, parameters after — is exactly inverted, and it is the one
transcription error that turns a working declaration into a broken one,
so every producer in this library declares parameters first. A producer
that binds no verb at all is likewise rejected at `compose()`.

Fixed rules across every producer:

1. **Authentication** is `->POST($h, ['auth' => true])` on the binding.
   The verifier is **server-wide**: `buildServerConfig` puts
   `verifier('full')` in the server's `onAuth`, and the one entry point
   that needs the other scope —
   `public/auth/mfa/verify.php` — asks for it by name,
   `$http->buildServerConfig($deployment, 'mfa_pending')`. A server has
   exactly one verifier in 2.0, and that is sufficient here because
   **scope is a property of the path, not of the method**: `mfa_pending`
   is accepted at `/auth/mfa/verify` and nowhere else, and that path
   binds one method. No handler and no operation performs a scope check
   of its own, and none may be added — a second scope reaching a second
   method of the same path would need a second server, which means a
   second path, which the design doc's endpoint table does not have.

   `['auth' => true]` must be the boolean `true`. api-server 2.0 rejects
   `['auth' => 1]`, `'true'`, and `null` at the binding with a
   `\RuntimeException`, rather than reading them as public — a
   definition-time failure, and the reason no producer here writes a
   truthy stand-in.

   The auth gate emits exactly the design doc's 401: status 401, body
   `{"success":false,"result":"Authorization token required"}`, identical
   for a missing, malformed, unverifiable, expired, or wrong-scope token
   (lifecycle step 6). 2.0 widens that identity by one case: a verifier
   that **returns a non-array** — `null` included — is the same 401 as
   one that threw, byte for byte, so `verifier()` cannot produce a
   distinguishable outcome by returning rather than throwing. Nothing
   else is needed to satisfy the 401 half of the Authorization
   contract.
2. **Permission** is never checked at the endpoint. The operation checks
   it as its own first step and throws `PERMISSION_DENIED`, which maps to
   403 with the operation-failure shape. This is the doc's ruling under
   Endpoint Layer → Authorization, step 2, and Release Gate 8.
3. **The actor** is `$request->claims()` — the verified claim array, from
   the token and never from the request. Under 2.0 `claims()` and
   `token()` return `null` on any method that did not declare
   `['auth' => true]`, whatever the request carried, so an actor read is
   only ever reachable from a method that opted in. **No endpoint here
   reads a token or a claim on a public method**: `/auth/logout` and
   `/auth/refresh` authenticate off the refresh **cookie**, whose
   accessor is unaffected, and `logout` and `refresh` take
   `{refresh_token}` rather than an actor. Nothing had to be rebound to
   `headers('authorization')`. A `user_id` in a body is never
   read on an authenticated endpoint. The core reads
   `actor['permissions']`, `actor['scoped_permissions']`,
   `actor['group_ids']`, and `actor['sub']` from that structure and
   never parses or verifies a token itself; a trusted process — a
   migration, a console command — may construct an actor array directly
   with the three lists it needs, which is the design doc's intended
   escape hatch and the reason these operations take a claim set rather
   than a token string.
4. **ip and user-agent**: `CTGUserbaseHTTP::clientIp()`
   (`$_SERVER['REMOTE_ADDR']`) and `$request->headers('user-agent')`,
   read inline at each call site as the `login` script above shows.
   There is **no `device()` convenience helper**: an earlier draft
   declared one and no script used it, and a two-key array assembled
   from two accessors is not worth a method that has to be kept in step
   with both. The `{ ip, user_agent }` shape the core takes is the
   design doc's, and it is written out where it is passed.
   `CTGRequest` exposes headers but has no ip accessor, so the ip is read
   from request-global state **at the endpoint layer only**; the core
   still receives it as an opaque value.
5. **Every parameter** is declared with `requiredBodyParam` /
   `bodyParam` / `requiredQueryParam` / `queryParam`, **before** the
   verb, which produces exactly the doc's parameter-failure envelope: 400
   with `{ "<name>": "Required" }`, all violations reported together
   (lifecycle step 7 — validate). Two names may repeat across the methods
   of one path — `/admin/group?id=` declares `id` on GET, PATCH, and
   DELETE — and under composition each declaration belongs to its own
   producer, so there is nothing to deduplicate and no collision.
6. **Validators** come from `CTGUserbaseValidators`, and **none of their
   check predicates throws.** api-server 2.0 contains a throwing
   predicate: any `\Throwable` other than a `CTGValidationError` becomes
   a `CHECK_FAILED` carrying the fixed message `'Validation failed'`,
   with the original on the error's `context`, which never reaches the
   wire. That message would land in the 400 field-error map in place of
   the validator's own, so every bespoke validator here returns `false`
   for a value it rejects rather than raising — including on a value of
   the wrong PHP type, which is how a query parameter arrives as
   `?roles[]=x`. `roleNameList()`, `permissionStringList()`, and
   `strictBool()` are the three that a strict-typed closure would have
   made throw, and all three are written to test the shape first and
   return `false`. The design doc's parameter-failure expectations are
   therefore unchanged by the containment rule. `password`,
   `new_password`, `current_password`, `token`, `secret`, `code`, and
   `recovery_code` use `opaque()` — a string validator that permits the
   empty string — so that an empty submission produces the core's typed
   error (`PASSWORD_TOO_SHORT`, `RESET_TOKEN_UNKNOWN`,
   `TOTP_CODE_INVALID`) rather than a parameter failure. The design doc
   types those parameters as plain "string" and pins their errors to the
   core ([JC-6](#language-specific-decisions)).
7. **CORS** config is supplied by the deployment. The design doc fixes no
   origin values and no CORS mechanism (Not Part of the API), and
   `CTGAPIServer` requires a policy, so it is deployment configuration
   passed straight through `buildServerConfig`'s `$deployment` argument.
   The class is `CTGCORSPolicy` in 2.0, and its `validate()` now rejects
   a method outside the HTTP set — a definition-time tightening that
   changes no response.
8. **The cookie's `Max-Age`** is
   `refresh_expires_at - $http->now()` — the refresh token's *remaining*
   lifetime, per The Refresh Cookie. `$http->now()` reads the injected
   `Clock`, never `time()`: a raw call would put a platform clock outside
   `Util` and `Storage`, which Release Gate 1 forbids, and would make the
   cookie's `Max-Age` unassertable under the fixed-clock double while
   every other timestamp in the same response stayed fixed.
9. **`expose_error_details` has one owner: `CTGUserbaseHTTP`**, and
   under 2.0 exactly **one consumer**: the server. It is the design doc's
   config key; `buildServerConfig` hands it to `CTGAPIServer`, and the
   lifecycle gates `details` there — on the errors api-server raises
   before a handler runs (405, 413, the content-type rejection) and on
   the `CTGServerError` this library throws, through one code path.
   `toHTTPError` keeps its `?bool $expose` parameter because the design
   doc names it and the conformance cases assert both settings against
   it, but `failure()` calls it with `true` and lets the server decide
   what escapes. There is exactly one configured value and now exactly
   one place that reads it at emission time.

### Group, scope, and permission-rename parameter declarations

The seven new rows and the three amended ones, as parameter
declarations. Everything else about the scripts is the shape above.

| Path | Method | Declarations |
|------|--------|--------------|
| `/admin/roles` | POST | `requiredBodyParam('name', roleName())`, `requiredBodyParam('permissions', permissionStringList())`, `requiredBodyParam('scoped', strictBool())` |
| `/admin/role?name=` | PUT | `requiredQueryParam('name', roleName())`, `requiredBodyParam('permissions', permissionStringList())`, `requiredBodyParam('scoped', strictBool())` |
| `/admin/groups` | GET | none |
| `/admin/groups` | POST | `requiredBodyParam('name', groupName())`, `bodyParam('roles', roleNameList())` |
| `/admin/group?id=` | GET | `requiredQueryParam('id', groupId())` |
| `/admin/group?id=` | PATCH | `requiredQueryParam('id', groupId())`, `bodyParam('name', groupName())`, `bodyParam('roles', roleNameList())` |
| `/admin/group?id=` | DELETE | `requiredQueryParam('id', groupId())` |
| `/admin/group/member?id=&user_id=` | POST | `requiredQueryParam('id', groupId())`, `requiredQueryParam('user_id', CTGValidator::string())` |
| `/admin/group/member?id=&user_id=` | DELETE | the same two |
| `/admin/permission?name=` | PUT | `requiredQueryParam('name', permissionString())`, `requiredBodyParam('new_name', permissionString())` |

Five things about that table are normative and are the places an
implementation goes wrong quietly:

1. **`scoped` is `requiredBodyParam`, and its validator is
   `strictBool()`.** An absent `scoped` is a **parameter failure** —
   400, `{"success": false, "result": {"scoped": "Required"}}`, and the
   operation never runs. The same absence reaching
   `CTGAdminOps::createRole` directly is `INVALID_ARGUMENT` and
   therefore 422. Both are correct: at the boundary a required
   parameter's absence is a parameter failure, and the core owns the
   rule for callers who bypass the boundary. The core's check must
   therefore exist too, and must not be assumed to have been done
   upstream.
2. **`strictBool()` and not `CTGValidator::bool()`.** api-server's
   `bool()` preps the strings `"true"` and `"false"` into booleans. The
   design doc requires `scoped: "true"` to be a 400 keyed `scoped`, and
   requires `null`, `0`, `1`, and `"false"` to fail the same way. A
   lenient validator turns every one of those into a silently accepted
   role definition, which is the widening the required-field rule exists
   to prevent.
3. **`bodyParam('roles', …)` on `createGroup` is optional and defaults
   in the core, not at the endpoint.** The design doc gives the default
   as `[]` in `createGroup` step 2; declaring a default at the endpoint
   would mean the core's default was never exercised and a direct caller
   would get a different answer.
4. **`user_id` uses `CTGValidator::string()`, not `opaque()`.** An
   empty `user_id` is a malformed request, not a lookup that should
   reach the core and come back `USER_NOT_FOUND` — unlike the token and
   password parameters, whose emptiness the design doc pins to a core
   error type. `id` uses `groupId()`, which accepts the decimal-string
   form every query parameter arrives in and hands the core an `int`.
5. **`PUT /admin/permission?name=` validates `name` as well as
   `new_name`, at both layers.** The query parameter carries
   `permissionString()`, so a malformed `name` is a 400 parameter
   failure keyed `name`; and `updatePermission`'s **step 1** validates
   both against the permission string rule before the reserved check and
   before `findByName`, so the same input reaching the core directly is
   `INVALID_ARGUMENT` (422) — never `PERMISSION_NOT_FOUND`. The design
   doc's conformance case is
   `updatePermission({ name: "bad name", new_name: "stock:write" })` →
   `INVALID_ARGUMENT` with the registry **never read**, which an
   implementation that looked up first would fail while still returning
   a plausible-looking 404. A malformed name is a bad request, not a
   lookup miss.

Response shapes, per the endpoint table:

- `POST /admin/groups` → **201** with the group entry, carrying the
  storage-assigned `id`.
- `GET`/`PATCH /admin/group?id=` → 200 with the group entry.
- `DELETE /admin/group?id=` → **204, no body at all** — not an empty
  envelope — like every other item DELETE.
- `POST /admin/group/member` → **200**,
  `{"success": true, "result": {"status": "member_added"}}` — the status
  shape in the envelope, like every other administrative POST that
  returns one.
- `DELETE /admin/group/member` → **204, no body at all**, like every
  other item DELETE. The asymmetry between the two membership methods is
  the table's existing method convention, not a difference in what the
  two operations do; `removeGroupMember` still returns
  `['status' => 'member_removed']` from the core and the endpoint
  discards it, exactly as `revokeSession` already does.

None of these endpoints checks a permission. Scoping is invisible at the
boundary: the operation runs both stages itself and throws
`PERMISSION_DENIED`, which maps to one 403 envelope whatever produced
it — lacking the permission entirely, holding it only scopewise against
a foreign target, or holding it only scopewise against a target that
does not exist. The endpoint layer states the permission's **name** in
the table and never its form.

### JSON-only bodies

The doc requires any non-empty body whose content type is not JSON to be
rejected 400 "before any parameter is read and before any flow runs"
(Request and Response Shapes). `CTGAPIServer`'s default accepted set is
`['application/json', 'application/x-www-form-urlencoded']` — one media
type wider than the doc allows.

`CTGUserbaseHTTP::buildServerConfig()` closes that by forcing
`'acceptedContentTypes' => ['application/json']` into the config it hands
`CTGAPIServer::init()`, over whatever the deployment passed. That key is
api-server's own — an endpoint key in 1.1, a **server** key in 2.0, which
is why the forcing moved with it: lifecycle step 4 normalizes the incoming
`Content-Type` down to its bare media type, tests membership of the
configured set, and rejects a non-member with **status 400** and the
`INVALID_CONTENT_TYPE` envelope

```json
{ "success": false, "result": { "type": "INVALID_CONTENT_TYPE", "message": "Unsupported content type" } }
```

which is the doc's operation-failure shape, produced before any parameter
is read and before the handler runs — exactly the specified behavior. An
empty body is untouched, because the gate only runs when the raw body is
non-empty. No new error type is involved and none is needed: the doc
pins the status and the failure *shape* for this rejection, not a type
name.

Forcing rather than defaulting is deliberate, and it is the one place the
JSON-only posture is written: no entry-point file repeats it and none can
widen it by accident. Under 1.1 the same forcing lived in a
`CTGUserbaseEndpoint extends CTGEndpoint` subclass, because the key was
an endpoint key and `CTGEndpoint::init()` took a config array. **That
subclass is gone.** `CTGEndpoint::init()` takes no arguments in 2.0, so
there is no config for a subclass to intercept, and the one thing the
subclass existed to do is now done at the server. See
[JC-13](#language-specific-decisions) and
[JC-26](#language-specific-decisions).
`acceptedContentTypes` **restricts** api-server's
parser table and never widens it, so this narrows a set rather than
adding to one — a media type must appear in both the endpoint's list and
the library's parser table to be parsed at all.

This is the whole CSRF defense; no synchronizer token and no server-side
per-request state exists anywhere in this library.

### Cookie handling

- **Writing**: `['Set-Cookie' => CTGUserbaseCookie::refreshCookie($t, $maxAge)]`
  in the `CTGResponse` custom-headers map, on `initJSON` and
  `initNoContent` alike — and, new in 2.0, in a thrown
  `CTGServerError`'s header map, which is validated by the same routine
  and emitted through the same one. Under 2.1 the one failure that sets a
  cookie takes the second route, through
  `CTGServerError::unauthenticated($message, $headers)`. `Set-Cookie` is **contract**: never
  stripped, never reordered, never merged into a comma-joined line, and
  emitted after the automatic headers. A `STRING` value emits one header
  line; an `ARRAY<STRING>` emits one line per element in list order. One
  cookie per response is all any endpoint here needs, so every call site
  passes the string form; the list form is available unchanged if that
  ever stops being true. Header values are validated when the
  `CTGResponse` is **constructed** — anything that is neither a `STRING`
  nor a list of `STRING` throws `\RuntimeException` naming the offending
  header — so a malformed header map fails before a byte is emitted
  rather than part-way through a response.
- **Reading**: `$request->cookies(CTGUserbaseCookie::NAME)`. This library
  parses no cookie header of its own; `CTGUserbaseCookie` has no reader.
  The accessor parses `headers('cookie')` once per request
  and memoizes the map, and its rules are the design doc's
  `readRefreshCookie` rules verbatim: split on `;`, trim each pair, split
  each pair at its **first** `=`, drop a pair carrying no `=`, first
  occurrence wins. Two of those rules are load-bearing here: cookie
  **names are case-sensitive**, so only a cookie named exactly
  `refresh_token` is read; and **values are opaque** — no `urldecode`, no
  unescaping, no quote stripping — so the refresh token round-trips
  byte-exact and `refresh_token=a=b` reads back as `a=b`. A missing
  cookie, a missing `Cookie` header, and an empty one all yield `null`,
  which is what drives the two no-cookie behaviors below.
- **Header value** produced by `refreshCookie`:
  `refresh_token=<token>; Max-Age=<n>; Path=/auth; Secure; HttpOnly; SameSite=Strict`.
  `clearRefreshCookie` emits the identical construction with an empty
  value and `Max-Age=0`.
- **`Path` is `/auth`, and the constant is the only site that says so.**
  The path must cover every endpoint this specification has reading the
  credential — `/auth/refresh` and `/auth/logout` — and `/auth` is the
  narrowest prefix containing both. A narrower `Path=/auth/refresh` is
  not a stricter version of the same rule but a different and broken one:
  a conforming browser would never attach the cookie to `/auth/logout`,
  so `CTGUserbaseAuthLogout::POST`'s revocation branch would be
  unreachable and only its no-cookie branch would ever run — a specified
  behavior silently deleted by an attribute. The CSRF posture is
  unaffected, because it never rested on the path: it rests on
  `SameSite=Strict`, which withholds the cookie on every cross-site
  request whatever its path, and on the JSON-only content-type rule
  below. If a later revision adds a third endpoint that reads the cookie,
  `CTGUserbaseCookie::PATH` must widen to cover it or the endpoint must
  be placed under `/auth`.
- **`SameSite=Strict` is a deployment constraint, not just an attribute.**
  A browser withholds the cookie on any request the user did not reach
  from this service's own site, so a client served from a different
  origin than this service **cannot refresh**: its `POST /auth/refresh`
  arrives with no cookie and takes the 401 branch below. Nothing in this
  binding can work around it at the client, and nothing here is
  configurable — the design doc records a configurable `SameSite` as a
  **rejection**, not a deferral, so this binding ships no configuration
  key for it and none may be added without amending the doc first. Any
  deployment expecting sessions to outlive one access token must serve
  the client and this service same-site.
- Per-endpoint cookie behavior is the doc's table verbatim: login (`mfa_required:false`)
  sets; login (`true`) sets nothing; `/auth/mfa/verify` sets;
  `/auth/refresh` reads then sets, and **clears** on
  `REFRESH_TOKEN_REUSED`; `/auth/logout` reads then clears;
  **`/me/email/confirm` and `/me/email/revert` clear**; everything else
  leaves it alone.
- **The general rule behind that table: an operation that revokes every
  session of the user clears the refresh cookie on its response.** The
  table names where that happens today; the rule is what governs, so an
  endpoint added later whose operation revokes everything clears the
  cookie without needing a row. `/me/email/confirm` joins the list
  because `confirmEmailChange` now revokes every session — it is the
  amendment's consequence, not a new special case. After a
  revoke-everything the stored value names a dead record, so leaving it
  in place buys the client nothing and costs it a guaranteed-failing
  refresh plus a live-looking credential in the browser.
  `CTGUserbaseMeEmailConfirm::POST` therefore emits the clearing
  directive on its success response, in the same header shape
  `CTGUserbaseMeEmailRevert::POST` and `CTGUserbaseAuthLogout::POST`
  already use:

  ```php
  return $http->success(
      $http->auth()->confirmEmailChange(['token' => $request->params('token')]),
      200,
      ['Set-Cookie' => CTGUserbaseCookie::clearRefreshCookie()]
  );
  ```

  **The directive is emitted whether or not the request carried a
  cookie.** These paths are outside `Path=/auth`, so a browser
  will usually send none, and a clearing directive against a cookie that
  was never sent is correct and harmless. All three clearing endpoints
  emit **byte-identical** directives, because `clearRefreshCookie` is one
  total function of no arguments.
- The reuse path is the one failure that carries a header:

  ```php
  } catch (CTGUserbaseError $e) {
      $headers = $e->type === 'REFRESH_TOKEN_REUSED'
          ? ['Set-Cookie' => CTGUserbaseCookie::clearRefreshCookie()]
          : [];
      return $http->failure($e, $headers);
  }
  ```

  The call site is unchanged from the 1.1 and 2.0 bindings; what changed
  is where the header ends up. `REFRESH_TOKEN_REUSED` maps to the
  plain-string 401, which under 2.1 is
  `CTGServerError::unauthenticated($message, $headers)` — so the clearing
  directive rides the thrown error's header map, the same map a
  map-shaped failure would use, and the lifecycle emits it. This is the
  one endpoint in the package that passes headers to `failure()`.

  The endpoint decides only that the stored value is now worthless. The
  chain revocation and the `REFRESH_REUSE_DETECTED` dispatch — carrying
  the `revoked_count` the error brought with it — both already happened
  inside `refresh`, and the response stays a 401 byte-identical to the
  expired and unknown cases.
- `/auth/refresh` with no cookie answers **401** with the plain-string
  authentication envelope — thrown, like every other failure — and never
  calls the operation.
  `/auth/logout` with no cookie answers **200**
  `{"status":"logged_out"}` and never calls the operation.

### Failure emission

Success responses use `CTGResponse::initJSON()` / `initNoContent()`.

**Every failure is a thrown `CTGServerError`.** `toHTTPError` still
produces **two envelope shapes**, and as of api-server **2.1** a thrown
error carries both of them:

- **Map-shaped envelopes — 403, 404, 409, 422, 500 —** are
  `new CTGServerError($type, $message, $status, $details, $headers)`.
  This is what 2.0's open type set bought.
- **The plain-string 401 envelope** is
  `CTGServerError::unauthenticated($message, $headers)`. This is what 2.1
  added, and it is the whole of the rebind: the factory is the **only**
  producer of the string result form, so `toResult()` returns the message
  itself and lifecycle step 8 puts a `STRING` in `result` where it used to
  be able to put only a map.

Either way the library emits the envelope, gates `details` against the
server's `expose_error_details`, encodes through `_safeJsonEncode`, and
sends the error's own headers, all on the same path a success takes:

```php
public function failure(CTGUserbaseError $e, array $headers = []): never
{
    ['status' => $status, 'envelope' => $envelope] = $this->toHTTPError($e, true);

    if (!is_array($envelope)) {
        // The plain-STRING 401 family — the factory owns this envelope,
        // and it is the one shape that carries no type and no details
        throw CTGServerError::unauthenticated($envelope, $headers);
    }

    throw new CTGServerError(
        $envelope['type'], $envelope['message'], $status,
        $envelope['details'] ?? null, $headers
    );
}
```

`toHTTPError` is called with `$expose = true` so it hands over the
details it built; **the server does the gating**, once, for our errors
and the lifecycle's alike. `toHTTPError` itself is unchanged — it is the
design doc's function, it still returns `{status, envelope}` with the
envelope a `STRING` for the thirteen authentication types and a `MAP` for
everything else, the conformance cases assert it directly in both
`expose` settings, and nothing about that moved. The **status** it
carries for the string family is 401 and `unauthenticated()` hard-codes
401, so the two cannot disagree; the shape test is `is_array($envelope)`
and not a status test, because the shape is what the branch is about.

The emitted bytes are unchanged in both directions.

- The map form: `_sendFailure` writes
  `{"success":false,"result":<result>}` and `CTGServerError::toResult()`
  builds `<result>` as `['type' => …, 'message' => …]` plus `details`
  when and only when details are non-null **and** exposed — key names,
  key order, and the present-or-absent rule for `details` all matching
  the design doc's operation-failure shape exactly. Two 2.0 corrections
  apply and both are in our favour: `details` is never emitted as `null`,
  and the type is ours rather than one of `CTGServerError::TYPES`' ten.
- The string form: `toResult()` returns the message, `_sendFailure`
  embeds it unbranched, and the body is
  `{"success":false,"result":"Authorization token required"}` — the same
  bytes the 2.0 binding built by hand through `initRaw`, and the same
  bytes lifecycle step 6 emits for a verifier failure, because as of 2.1
  step 6 *is* `_sendError(CTGServerError::unauthenticated())`. One
  envelope, one definition, three producers.

**The plain-string 401 envelope now has three producers and one
definition.** They are:

1. **Lifecycle step 6**, for every failure that happens in the verifier —
   the ten `TOKEN_*` types — and for a missing or empty bearer token.
   Nothing in this library builds it; the gate calls the factory.
2. **`failure()`**, for the failures that happen in an **operation on a
   public method** — `REFRESH_TOKEN_UNKNOWN`, `REFRESH_TOKEN_EXPIRED`,
   and `REFRESH_TOKEN_REUSED` out of `refresh`.
   `POST /auth/refresh` authenticates off the cookie, so it declares no
   `['auth' => true]`, so step 6 never runs for it and there is no gate
   to emit its 401.
3. **`failure()` again**, for `/auth/refresh` arriving with **no cookie at
   all** — a missing credential, raised as a synthesized
   `REFRESH_TOKEN_UNKNOWN` before the operation is called.

Producers 2 and 3 are one code path; they are listed apart because the
second never reaches an operation.

**The call site is uniform, and unchanged from the 1.1 and 2.0
bindings:**

```php
} catch (CTGUserbaseError $e) {
    return $http->failure($e);
}
```

`failure()` now has **one shape**: it always throws, so its return type
is `never` and the `return` in front of the call is dead syntax the 41
catch blocks keep for symmetry with `success()` and `noContent()`. The
two-shape dispatch that 2.0 forced — the one place in this library where
a method's control flow depended on its argument — is gone, and with it
the last `CTGResponse::initRaw()` in the package. `initRaw` remains
api-server surface this library does not use.

**Both envelope shapes are JSON and both carry
`Content-Type: application/json; charset=utf-8`,** and now they get it
the same way. The design doc's authentication failure is a plain string
*in the `result` field* and not a `text/plain` body: "Every response body
is JSON and uses one envelope" (Request and Response Shapes).
`_sendFailure` emits the type and records `content-type` as an automatic
name, so a `Content-Type` in the error's own header map is **skipped
entirely** — 2.0's unified collision rule. No producer passes one, and
one passed by mistake cannot produce a second, conflicting line. The
`Content-Type` filter `failure()` used to run over `$headers` before
handing them to `initRaw` is **deleted**: it existed only because
`initRaw` defines no content type of its own, so `content-type` never
entered `_automaticHeaders` and the caller's value would have won. On the
thrown path the lifecycle defends the name, so the filter has nothing to
do.

The only headers callers actually pass here are `Set-Cookie` directives —
the clearing directive on a reuse-detected `/auth/refresh`, and on
`/me/email/revert`. The reuse case is a plain-string 401, so it rides the
`unauthenticated` factory's second argument, which is exactly why that
factory takes a header map in the position every other factory gives to
`$details`: a string result has nowhere to put details. `Set-Cookie` is
contract on both shapes.

Throwing keeps every failure on the lifecycle's emission path: the CORS
headers sent in step 1, the error's own headers, and its body all go out
through one mechanism in one order. Nothing in this library writes
output, so there is still **no place in this library that writes output
outside a `CTGResponse` or a `CTGServerError`**, and no `exit` anywhere
in it.

`failure()` keeps its name. It is still the one thing a producer calls
with a `CTGUserbaseError`, and now it does exactly one thing with it.

### Error-to-HTTP mapping

`toHTTPError` implements the design doc's Error-to-HTTP Mapping table
exactly. Two envelope shapes come out of it:

```php
// authentication failure — a plain string
['status' => 401, 'envelope' => 'Authorization token required']
// operation failure — a map
['status' => 403, 'envelope' => ['type' => 'PERMISSION_DENIED',
                                 'message' => 'Insufficient permissions']]
```

| Error types | Status | Wire `type` | `envelope` |
|-------------|--------|-------------|-----------|
| the ten `TOKEN_*` verification failures | 401 | *(none — the envelope is a plain string)* | `"Authorization token required"` (string) |
| `REFRESH_TOKEN_UNKNOWN`, `REFRESH_TOKEN_EXPIRED`, `REFRESH_TOKEN_REUSED` | 401 | *(none — the envelope is a plain string)* | `"Authorization token required"` (string) |
| `PERMISSION_DENIED` | 403 | its own | `"Insufficient permissions"` |
| `INVALID_CREDENTIALS` | 403 | its own | `"Invalid credentials"` |
| `ACCOUNT_LOCKED` | 403 | its own | `"Account locked"` |
| `ACCOUNT_PENDING` | 403 | its own | `"Email address not verified"` |
| `MFA_REQUIRED` | 403 | its own | `"Second factor required"` |
| `MFA_TOKEN_CONSUMED`, `MFA_ATTEMPTS_EXCEEDED` | 403 | its own | `"Re-authentication required"` |
| `TOTP_CODE_INVALID`, `TOTP_CODE_REPLAYED`, `RECOVERY_CODE_INVALID`, `RECOVERY_CODE_ALREADY_USED` | 403 | its own | `"Invalid code"` |
| `TOO_MANY_ATTEMPTS` | 403 | its own | `"Too many attempts"` (+ `details.retry_after`) |
| `TOTP_NOT_ENABLED`, `TOTP_ALREADY_ENABLED`, `TOTP_SETUP_NOT_STARTED`, `EMAIL_CHANGE_NOT_PENDING` | 409 | its own | the type name as the message |
| `EMAIL_ALREADY_IN_USE` | 409 | its own | `"Email address unavailable"` |
| `ROLE_ALREADY_EXISTS` | 409 | its own | `"Role already exists"` |
| `GROUP_ALREADY_EXISTS` | 409 | its own | `"Group already exists"` |
| `ROLE_RESERVED` | 409 | its own | `"Role is reserved"` |
| `PERMISSION_ALREADY_EXISTS` | 409 | its own | `"Permission already exists"` |
| `PERMISSION_RESERVED` | 409 | its own | `"Permission is reserved"` |
| `ADMIN_EXISTS` | 409 | its own | `"Already initialized"` |
| `RESET_TOKEN_*`, `VERIFICATION_TOKEN_*` | 422 | its own | `"Invalid or expired token"` |
| `EMAIL_INVALID`, `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG`, `PASSWORD_POLICY_VIOLATION`, `INVALID_ARGUMENT` | 422 | its own | the error's own `msg` (+ `details.failed`) |
| `USER_NOT_FOUND`, `SESSION_NOT_FOUND`, `ROLE_NOT_FOUND`, `PERMISSION_NOT_FOUND`, `GROUP_NOT_FOUND` | 404 | its own | `"Resource not found"` |
| `SESSION_NOT_OWNED` | 404 | **`SESSION_NOT_FOUND`** | `"Resource not found"` |
| `SIGNING_KEY_INVALID` | 500 | its own | `"Internal error"` |

**The wire type is `WIRE_TYPES[$e->type] ?? $e->type`, and the map holds
exactly one entry.** The rule it satisfies is the design doc's: *the type
field must not discriminate what the status was chosen to hide.* Wherever
the doc picks a status so that two outcomes are indistinguishable, the
two must also carry the same reported type and the same client message —
a distinction removed from the status and reinstated in the type has not
been removed, only moved to a field a client reads just as easily.

The rule reaches two places, and only one of them needs a map entry:

- `SESSION_NOT_OWNED` is reported as `SESSION_NOT_FOUND`, at the same
  status, with the same message and the same absent `details`. The two
  responses are **byte-identical**, which is what the 404 was chosen for:
  a caller cannot probe for session ids belonging to other accounts.
- A scoped-only actor's two refusals — naming a target outside its span
  and naming a target that does not exist — are already **one** error
  (`PERMISSION_DENIED`, thrown by `_requireOver` on both branches) at one
  status with one message, so they already carry one wire type and need
  no entry. This column is where the Missing-Target Rule is satisfied
  rather than merely intended.

**The collapse happens here and nowhere earlier.** `revokeSession` still
throws `SESSION_NOT_OWNED`; application code catching a
`CTGUserbaseError` still sees `SESSION_NOT_OWNED`; anything logged
server-side still records it. `WIRE_TYPES` is read at exactly one point
— building the map-shaped envelope inside `toHTTPError` — and the thrown
error object is never rewritten. Diagnostic precision is confined to the
side of the trust boundary entitled to it, the same division `details`
and the internal message already follow.

**`GROUP_NOT_FOUND` and `USER_NOT_FOUND` are not a hiding pair, and must
not be collapsed into one.** They share a status, a message, and an
absent `details`, so they are identical in everything the status was
chosen to make identical — but they keep their own wire types. Nothing is
being hidden between them: a caller knows which kind of resource it
addressed, and neither type says anything about a record the caller may
not see. The identity to assert for that pair is **status, message, and
`details`**, not byte equality of the envelope. The collapse applies only
where the status was picked to hide something, which is `SESSION_NOT_OWNED`
alone.

`details` is included in the map-shaped envelope **only** when `expose`
resolves true; `expose` defaults to the constructor's
`expose_error_details`, which is the design doc's config key. The core
always populates `$data`; the endpoint layer decides what escapes.

`failure()` calls `toHTTPError($e, true)` and lets the server's own
`expose_error_details` — the same configured value — do the gating at
emission, so a `details` key is present on the wire under exactly the
same condition either way. `toHTTPError`'s `$expose` parameter is
therefore still meaningful and still asserted directly by the conformance
cases; it is `failure()` that stopped being the gate.

`GROUP_NOT_FOUND`'s 404 response is identical to `USER_NOT_FOUND`'s in
**status, message, and `details`** — neither carries `details`, in either
`expose_error_details` setting — and differs only in the wire `type`,
which names the kind of resource the caller itself addressed. That
identity is load-bearing: it is half of what makes a scoped actor's 403
and a global actor's 404 the only two observable outcomes, with nothing
in either distinguishing which record was missing. It is deliberately
**not** the byte-identity `SESSION_NOT_OWNED` and `SESSION_NOT_FOUND`
have, for the reason the wire-type rule gives.

`toHTTPError` must return a status for **every** one of the 53 types
(conformance: "no error type maps to nothing"). Any type not listed above
is a programming error and maps to 500 `"Internal error"`; a conformance
case walks `CTGUserbaseError::TYPES` and asserts a status comes back for
each.

---

## Language-Specific Decisions

Every decision below is a PHP choice the design doc left open. The last
column is the design-doc section that authorizes it. JC-1 through JC-15
were ruled and confirmed; JC-16 through JC-18 arise from the two-class
split and the mail-event constants and remain flagged for ruling; JC-19
through JC-23 arise from the groups and scoped-roles amendment and have
been ruled; JC-24 through JC-27 arise from the rebind to
`ctg-php-api-server` 2.0.0 and are recorded in full in
`DECISIONS-08-22-26.md`, and **JC-24 was rewritten by the rebind to
2.1.0** (recorded there under `## Rebind to api-server 2.1 (2026-08-23)`); JC-29 through JC-31 arise from the design doc's
Amendments (2026-08-23) and are recorded there under
`## Spec amendment (2026-08-23)`. Rows are in numeric order; a number is never
reused, so JC-7's withdrawal and JC-12's and JC-13's removal stay visible
as strikethroughs rather than being reclaimed. **JC-12 is partly
reinstated as JC-24** — the 2.0 surface answered most of what it recorded
and left one case standing.

| # | Decision | Rationale | Design-doc authority |
|---|----------|-----------|----------------------|
| **JC-1** | `"php": ">=8.2"`, not 8.4 | The staging image is PHP 8.3 and nothing here needs an 8.4-only feature. Deviates from the CTG default of targeting 8.4; readonly properties, `never`, and `match` are all available at 8.2. | — (packaging) |
| **JC-2** | Structures are associative arrays, not classes | Data Shapes says "structures are defined by shape"; storage is a substitutable contract whose records cross the boundary in both directions, and record classes would make every double and every storage adapter depend on a PHP-specific type. | Data Shapes; Ports → binding requirement |
| **JC-3** | Two operation classes — `CTGAuthOps` and `CTGAdminOps` | Mirrors the design doc's two contract tables. Ruled by the user, superseding the single-class reading this spec originally took from the doc's one flow constructor. | Required — Auth Flows (Core); Required — Administration Flows (Core) |
| **JC-4** | The TOTP window scan is ours; otphp's `leeway` is unused | `verify` must return the matched step and must apply the replay rule against it; otphp's `verify()` returns a bool. Each candidate step is derived with `at($step * $period)` — an explicit timestamp from the injected clock, never the engine's internal clock. | Totp → verify steps 3–6; Adaptation Notes → TOTP engine |
| **JC-5** | `provisioningURI` is built by string construction, not `getProvisioningUri()` | otphp omits parameters equal to its defaults; the doc pins the exact URI including `algorithm`, `digits`, and `period`. URI formatting is not protocol derivation, so building it here does not violate the delegation rule. | Totp → provisioningURI; TOTP — Enrollment case |
| **JC-6** | `opaque()` (empty-permitting) validators on password/token/code parameters | The doc types them "string" and pins their failures to core error types. `CTGValidator::string()` rejects `''` and would turn those into 400 parameter failures. | Endpoint Layer → Parameters; Password Policy |
| **JC-7** | ~~Ids ride as query parameters on singular item paths~~ — **withdrawn; no longer a spec decision** | The user ruled this form normative for every implementation and the design doc's endpoint table now states it outright, so it is conformance rather than latitude. See [Item endpoints](#item-endpoints). | Endpoint Layer → Endpoint Table (amended) |
| **JC-8** | `$data` is the PHP property; `details` is the envelope key | CTG error convention names the payload `data`; the doc names the wire field `details`. `toHTTPError` renames at the boundary. | Error Structure; CTG code style |
| **JC-9** | `status` is `VARCHAR`, not `ENUM`; no foreign keys | An unrecognized stored status must be readable and must not be rewritten; a mid-cascade `adminDeleteUser` failure must leave a stripped-but-present account. Both states are unrepresentable under `ENUM` / `ON DELETE` constraints. | Status Values; Administration — Users (cascade-before-delete case) |
| **JC-10** | Timestamps are `int` everywhere — never `DateTimeImmutable` | "A `timestamp` is an integer count of seconds since the Unix epoch." | Data Shapes |
| **JC-11** | `JWT::$leeway` is set to `PHP_INT_MAX >> 1` **and `JWT::$timestamp` is pinned to the injected clock**, both restored in a `finally`, and the time checks are re-done here | php-jwt validates `exp`/`iat` inside `decode`, ahead of the issuer and audience checks the doc orders before them; the engine offers no switch. The leeway must exceed any representable distance between the clock and a claim, not merely a generous interval — at ten years the engine still fired on tokens more than ten years out of range and returned `TOKEN_MALFORMED` where the doc requires `TOKEN_EXPIRED` / `TOKEN_NOT_YET_VALID`. Pinning the timestamp additionally keeps the engine off the wall clock, which is a rule this library states absolutely. Both statics survive 7.x unchanged. | Adaptation Notes → JWT engine; Randomness and Time |
| **JC-12** | ~~The failure envelope is emitted directly rather than through `CTGResponse`~~ — **removed; superseded by JC-24** | `ctg-php-api-server` 1.1.0 removed the direct emission; 2.0.0 moved the map-shaped envelope onto a thrown `CTGServerError` and left one shape behind. What survives is recorded as JC-24, not here. | Endpoint Layer → Request and Response Shapes |
| **JC-13** | ~~`CTGUserbaseEndpoint::_getContentType()` override enforces JSON-only~~ — **removed; the subclass itself is gone under 2.0** | 1.1.0's `acceptedContentTypes` key removed the override; 2.0.0 moved that key to the server and left `CTGEndpoint::init()` argumentless, so there is no endpoint config for a subclass to intercept and no `CTGUserbaseEndpoint` at all. The forcing moved to `CTGUserbaseHTTP::buildServerConfig()`. See [JSON-only bodies](#json-only-bodies) and JC-26. | Request and Response Shapes |
| **JC-14** | Storage-generated `CHAR(32)` random-hex ids | The `insert` contracts return the id, so generation is storage-private. Unguessable ids also matter for `/me/session?id=`. Release Gate 1's grep-for-randomness rule is satisfied because storage classes are substitutable contracts. | UserStorage / RefreshTokenStorage `insert`; Release Gates 1 |
| **JC-15** | Contracts keep their design-doc names (`Clock`, `UserStorage`, …) without the `CTG` class prefix | They live in the dedicated `CTG\Userbase\Interfaces` namespace, and a 1:1 name match with the doc's port table is what makes the surface auditable. Every non-interface class does carry the prefix. | Required — Ports table; CTG code style |
| **JC-16** *(flagged)* | `CTGAdminOps` binds `CTGAuthOps` and delegates the attempt-delay policy and the shared email/password validation to it | `bootstrapAdmin` must apply `checkAttempt` and must validate email and password, but the doc defines `checkAttempt` exactly once, under Auth Flows. The alternatives are duplicating the rule in two classes or lifting it into a third — both worse. This is a binding the doc does not name, so it is flagged rather than assumed. | bootstrapAdmin steps 2 and 5 (attempt policy under the fixed identifier `"bootstrap"`; "validate `password` against the password policy"); adminCreateUser step 1; Attempt Delay Policy |
| **JC-17** *(flagged)* | One shared configuration map, consumed by both operation constructors, each validating the keys it uses | A value like `password_min_length` must mean one thing across `register` and `adminCreateUser`; two maps would let them drift. Recommended and specified as such, but it is a spec-level structuring choice the doc does not make. | Configuration; Auth Flows → Construction |
| **JC-18** *(flagged)* | The thirteen mail event names are constants **on the `Mailer` interface**, not on a separate holder class | The names are the contract between the library and whatever the caller binds, so an implementer writing a mailer has them in the one file they are already opening, and `Mailer::EVENTS` is available for an exhaustiveness assertion. The alternative — a `CTGMailEvents` holder in the root namespace — was rejected as a class that exists only to hold thirteen strings the interface could carry. Flagged because the doc names no constant surface either way. | Mail Events (the closed event set) |
| **JC-19** | `group_ids` entries and `$groupRecord['id']` are PHP `int` above the storage boundary, cast once in the storage class | The doc types them `int`. `hasPermissionOver` intersects two lists, and PDO returns integer columns as strings under some drivers, so a `"7"` would silently fail to overlap `7`. One guard at the boundary instead of one in every predicate. | Data Shapes → Group record; `hasPermissionOver` |
| **JC-20** | Every claim-list membership test is `in_array(…, true)`; every claim read is guarded with `is_array()` | `strict_types` governs parameters, not `in_array`'s internal comparison, so a loose test makes `"0"` and `0` interchangeable inside a permission list. The doc says "absence never grants" and "the result is false if the claim is not a list"; this is its mechanical form. | `hasPermission`; `hasPermissionInAnyForm` |
| **JC-21** | Memberships are a junction table (`user_group_members`), not a JSON column on the user row; the group entity table is `user_groups` | A membership is an edge between two id-keyed entities, so the schema can declare the invariant instead of the application maintaining it: two `ON DELETE CASCADE` foreign keys, a composite primary key that makes membership idempotent by construction, an indexed `EXISTS` for the membership filter, and `DELETE … WHERE group_id = ?` for the cascade — whose affected-row count is already the answer. The engine floor stays MySQL 8.0+ / MariaDB 10.5+ because no `JSON_TABLE` is needed. The `user_groups` name also sidesteps `GROUPS` being reserved in MySQL 8.0, so no statement needs backticks. Full rationale under [Why membership is a junction table](#why-membership-is-a-junction-table). | `UserStorage.removeGroupFromAll` / `listByGroups`; SQL schema is the implementation's concern |
| **JC-22** | `strictBool()` is a bespoke validator, not `CTGValidator::bool()` | api-server's `bool()` preps `"true"`/`"false"` into booleans. The doc requires `scoped: "true"` to be a 400 keyed `scoped` with no coercion, and lists `null`, `0`, `1`, and `"false"` as failures too. | Validation Rules → Role Scope Flag; Endpoint conformance cases |
| **JC-24** *(rewritten under 2.1)* | **Every** failure is a thrown `CTGServerError`; `failure()` returns `never` and the package contains no `CTGResponse::initRaw()` call | Under 2.0 `CTGServerError::toResult()` returned an `array`, so a thrown error could only put a **map** in `result` and the design doc's plain-string authorization envelope had to be a returned `initRaw`. api-server 2.1 added `CTGServerError::unauthenticated($message, $headers)` and the string result form it alone produces, so that envelope is throwable too. `failure()` therefore has one shape: it maps, it throws, it never returns. The two-shape dispatch — the one place in this library where a method's control flow depended on its argument — is gone, and the emitted bytes did not change. | Request and Response Shapes; Error-to-HTTP Mapping |
| **JC-25** | Producers are static methods on per-URL classes, not named functions | api-server 2.0's recommended layout writes producers as named functions loaded through composer's `files` entry. Forty-one of those would be global-namespace surface for a library meant to be embedded, and namespacing them would still need a `files` entry because PSR-4 cannot autoload a function. Static methods on 28 classes in the existing `CTG\Userbase\Endpoints` namespace autoload for free, group by path the way the entry-point files do, and match the two all-static classes (`CTGUserbaseCookie`, `CTGUserbaseValidators`) that namespace already holds. `compose()` takes values and never paths, so the layout is entirely ours to choose. | — (packaging); api-server README → Recommended Layout |
| **JC-26** | Shared server configuration is built once by `CTGUserbaseHTTP::buildServerConfig()`; `CTGUserbaseEndpoint` is deleted | 2.0 moved `cors`, `max_body_size`, `expose_error_details`, `acceptedContentTypes` and `onAuth` onto the server and left `CTGEndpoint::init()` argumentless, so the 1.1 subclass has nothing to intercept. One factory keeps the three values this library owns out of all 28 entry-point files, which is what the subclass was for. Verb-first and acronym-uppercase per the CTG naming rule. | Request and Response Shapes; CTG code style |
| **JC-28** | `firebase/php-jwt` is pinned `^7.0`, and 7.x decides three things 6.x did not | CVE-2025-45769 covers all of `<7.0.0`, so the original `^6.10` pin was a published-advisory range and composer 2.10 refuses it. 7.x then enforces a 32-octet HMAC key floor (the doc's own construction rule, so unreachable here), rejects a non-numeric `nbf` supplied through `extra_claims` at `encode` (mapped to `INVALID_ARGUMENT`), and rejects a non-numeric `iat`/`nbf`/`exp` inside `decode` **before** the signature check — the one literal departure from the doc's presence-only step 5, unreachable because `issue` cannot produce such a token and reaching the payload requires a keyring secret. | Jwt → constructor step 3, verify step 5; Adaptation Notes → JWT engine |
| **JC-27** | The auth scope is a property of the **path**, expressed as the entry point's choice of verifier | A 2.0 server has exactly one `onAuth`, and this library needs two token scopes. It gets them for free: `mfa_pending` is accepted at `/auth/mfa/verify` and nowhere else, that path binds one method, and each path is its own server — so `buildServerConfig($deployment, 'mfa_pending')` in that one entry point is the whole mechanism. No handler or operation performs a scope check, which keeps every wrong-scope token indistinguishable from a missing one at the gate, as the doc requires. | Endpoint Layer → Authorization; Token scopes |
| **JC-23** | `group_ids`'s ascending-by-id order is **not** a spec decision — the design doc mandates it. The only latitude taken is *how*: `ORDER BY group_id ASC` on the assembly query rather than a `position` column on the junction | The doc's set rule states membership is a set rendered "ascending by id, duplicates removed", and pins the case `resolveGrants(["reader"], [5, 1])` → `[1, 5]`. So enrolment order is not a thing this binding gives up; it is a thing the doc does not have. What is genuinely open is where the ordering comes from, and a `position` column is refused: it would store an order nothing reads, need maintaining on every membership write, and make two rows disagree with the canonical form `resolveGrants` produces anyway. `ORDER BY group_id ASC` produces the canonical order at the source, so no layer above storage ever sees another one. `CTGMemoryUserStorage` sorts identically, so the two bindings cannot disagree. | `resolveGrants` → The set rule; `effectiveRoles` (group order determines role order) |
| **JC-29** | The 255-character `name` rule is enforced in the four operations only; no endpoint-layer `name` validator is added and the four `name` parameters keep `CTGValidator::string()` | The design doc permits an endpoint validator as an *additional* check and forbids it as a substitute. Adding one here would convert the specified 422 `INVALID_ARGUMENT` into a 400 parameter failure keyed `name` for exactly the input the conformance cases pin at the operation level — a change to the observable status rather than a second line of defence. The core check is the rule; nothing upstream may be assumed to have done it. | Validation Rules → User Display Name |
| **JC-30** | The wire-type collapse is a constant map, `CTGUserbaseHTTP::WIRE_TYPES`, read at one point inside `toHTTPError` | The doc states the collapse as a column of a table and a rule; a map keyed by internal type is the table, and putting it beside `MAPPING` and `AUTH_TYPES` keeps every fact about the error boundary in one class as data rather than as a branch. One entry today (`SESSION_NOT_OWNED`); a second one is an entry, not a code change. It is read at emission and never earlier, which is what keeps the thrown error's precise type intact for internal consumers. | Error-to-HTTP Mapping → wire type; the Missing-Target Rule |
| **JC-31** | The doubles' arrangement surface for the conditional writes is `forceUnchanged(bool $on = true): static` on `CTGMemoryOneTimeTokenStorage` and `CTGMemoryUsedJTIStorage` | The doc requires the doubles to be able to report `0` from the write while the read still shows the record unspent, and names no method for it. One boolean per double is enough because each has exactly one conditional write, and `static` return keeps it chainable like `throwOn` and `set`/`advance`. | Test Doubles (amended); One-Time Tokens and Single-Use JTI conformance cases |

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
`CTGUserbaseHTTP::clientIp()` reads `$_SERVER['REMOTE_ADDR']` at the
endpoint layer only. The core still receives the ip as an opaque value
and never reads request-global state, so Core Concept 1 holds.
api-server 1.1.0 added `CTGRequest::cookies()` but no `CTGRequest::ip()`,
so this one stands as ruled.

**RQ-6 — api-server has no `success:false` response factory.**
**Superseded three times, and now closed.** 1.1.0's `CTGResponse::raw()`
removed the direct emission and the `exit`. 2.0.0's **open
`CTGServerError` type set** went further: every map-shaped failure became
a thrown typed error carrying this library's own type name, with
api-server writing the `success:false` envelope itself — but the
plain-string 401 had no factory and stayed a returned `initRaw`. 2.1.0's
`CTGServerError::unauthenticated()` is that missing factory. **Both**
failure shapes are now thrown and api-server writes both envelopes; this
library builds no failure body at all. See
[JC-24](#language-specific-decisions).

**RQ-7 — the design doc contradicted itself on `REFRESH_TOKEN_REUSED`.**
**Resolved in the design doc:** the stale 403 `"Session expired"` line is
gone. The whole refresh-failure family is 401
`"Authorization token required"`, as this spec's mapping already had it.

**RQ-8 — `disableMFA` and `requestEmailChange` as `RECOVERY_CODE_USED`
dispatchers.** **Resolved in the design doc:** the step lists now carry
the dispatch explicitly, matching the Mail Events table. All **four**
flows that can consume a recovery code dispatch
`RECOVERY_CODE_USED` with `{ used_at, remaining }` on the recovery-code
branch and **only** on that branch — a TOTP code satisfies the same step
and dispatches nothing:

| Flow | Dispatches on the recovery-code branch |
|------|----------------------------------------|
| `verifyMFA` | yes |
| `resetPassword` | yes |
| `disableMFA` | yes |
| `requestEmailChange` | yes |

**RQ-9 — `confirmMFA` has no attempt delay and no failure cap.**
**Confirmed:** implemented exactly as written. The caller is already
authenticated, already holds `mfa:manage`, and already holds the staged
secret, so there is nothing a rate limit there would protect.

---

## Testing Posture

*Informative.* The design doc's Conformance Test Cases section is the
test source of truth; this spec adds no cases and softens none.

**Conformance suite** — `ctg-php-test` pipelines over the doubles in
`CTG\Userbase\Testing`: fixed clock, scripted random, in-memory storage
(nine of them now, `CTGMemoryGroupStorage` included), recording mailer,
identity cipher, counting hasher (with the deliberate space in
`"hash: dummy"` preserved), parameter-parity hasher, and `CTGFixedGrants`
for the scoped-authority actors. No
database, no HTTP server. The endpoint cases are request-shape-in /
response-shape-out: they call `toHTTPError`, the two cookie builders, and
the producers' handler closures directly. A producer is a pure function
of a `CTGUserbaseHTTP`, so a case obtains its endpoint by calling the
static method and reads the declaration back through
`CTGEndpoint::exportDeclaration()` — no server, no request, no emission.
api-server documents that accessor as *used by `CTGAPIServer::compose()`
only*; reading it from a test is a deliberate exception, taken because it
is the only way to reach a handler closure without standing up a server,
and it is read and never written. Cases that need the lifecycle instead —
auth, validation, content-type rejection — build a real server, as below.

A failure case asserts **one** thing, because under 2.1 there is one
shape: a **thrown `CTGServerError`**, asserted on its `type`,
`httpStatus`, `headers()`, `isStringResult()`, and `toResult(true)` /
`toResult(false)` — the last pair being what pins the `details` gating
and the absent-not-null rule for the map form, and what pins the message
being the whole result for the string form. The returned-`CTGResponse`
branch that the 2.0 binding needed for the plain-string 401 is **gone**;
so is the `initRaw` that produced it. `isStringResult()` is what a case
asserts to pin which envelope an error carries, rather than type-testing
`toResult()`'s return.

There is still no output to buffer, no `exit` to work around, and no
emitter double to write, because nothing in this library writes output.
Where a case needs the *emitted* header lines rather than the object —
the clearing `Set-Cookie` on a reuse-detected `/auth/refresh`, sitting
alongside the automatic and CORS headers — it drives a **`CTGAPIServer`**
subclass overriding the protected `_sendStatus` / `_sendHeader` /
`_appendHeader` / `_sendBody` seams and asserts against the captured
ordered line list. The eleven ambient-PHP seams moved from `CTGEndpoint`
to `CTGAPIServer` in 2.0, unchanged in signature and semantics, so the
technique is the same one and only the class being subclassed changed.
It is what api-server's own lifecycle tests use, and the only one that
can represent a repeated header name.

Two composition-time failures are conformance cases in their own right,
because both are silent until the request arrives: a producer that
declares a parameter **after** its verb orphans it, and a producer that
binds no verb at all is rejected — `compose()` throws for each, and a
case per producer asserts the composed method map instead of trusting the
declaration order by eye.

**Staging suite** — `ctg-php-staging` MySQL 8.0 container as the fixture,
with the real `CTGMySQL*Storage` classes against `schema/mysql.sql`. The
clock and random source stay fake even in staging so TOTP, expiry, and
exact-token cases remain assertable; the mailer stays a recording double.
Because this package has composer runtime dependencies, the staging image
needs the local Dockerfile override that installs the `zip` extension.

**Release gates** — the **eleven** audits in the design doc's Release
Gates section are part of shipping. Two are new or materially changed by
this amendment and are the ones a PHP implementation can fail quietly:

- **Gate 9 — no scoped permission satisfies a targetless check.** Grep
  for `scoped_permissions` across `src/`. Every hit must be inside
  `CTGPermissionService::hasPermissionInAnyForm`,
  `hasPermissionOver`, `mayGrant`'s scoped branch, or one of the two
  filtered listings in `CTGAdminOps`. A hit anywhere else is the
  gate failing. In particular **no method of `CTGAuthOps` reads
  `scoped_permissions` at all** — every self-service check is targetless
  and the file should contain zero occurrences of the string. That is
  the sharpest form of the audit available here, because it is a
  whole-file assertion rather than a per-call-site one.
- **Gate 10 — every write that moves authority is downstream of a
  check.** Grep for writes to `users.roles`, `users.group_ids`,
  `roles.permissions`, `roles.scoped`, `user_groups.roles`, and
  `user_group_members`. Each
  must sit below a `mayGrant`, `mayDelegateRole`, or `mayDelegateGroup`
  call. The only exemptions are `register` and `bootstrapAdmin`, both of
  which assign the reserved role fixed in code and **no group**; the
  four cascades are downstream of their own operation's check.

Two more are changed by the 2026-08-23 amendments and are the ones this
binding could fail silently:

- **Gate 1 — no wall-clock read outside a substitutable port.** The grep
  for `time()` must now return hits inside `CTG\Userbase\Util` **only**.
  `CTG\Userbase\Storage` is no longer an allowed site for it: all nine
  storages take the clock, so a class that stamps `created_at` or
  `updated_at` has one to read and no excuse for reaching past it — and
  a `?? CTGSystemClock::init()` fallback is a wall-clock read a
  conformance run can neither see nor replace, so it fails the gate as
  surely as a bare `time()` does.
- **Gate 4 — the indistinguishable branches are indistinguishable in
  cost.** It now covers `register` as well as `login`, audited the same
  way: count invocations of the bound hasher, never wall-clock timings.
  `$hasher->calls('hash') === 1` on the fresh, pending-resend,
  active-collision, and locked-collision branches alike.

The rest are unchanged, in particular: grep for `random_bytes`,
`random_int`, and `mt_rand` and expect hits only inside
`CTG\Userbase\Util` and `CTG\Userbase\Storage`; grep for `===` on secret
material and expect `hash_equals` instead; confirm
`new Key(…, 'HS256')` at every decode call site; confirm every decode call
site saves **and restores in a `finally`** both `JWT::$leeway` and
`JWT::$timestamp`, and that `JWT::$timestamp` is assigned from the
injected clock and never left set; and confirm no service constructs a
`Util` class rather than receiving one.

---

## Deliberately Out of Scope

Restating the design doc's exclusions, because a PHP spec is where they
would otherwise creep back in:

- No middleware pipeline, router, route table, or dispatch mechanism —
  filesystem routing and per-endpoint declarations only.
- No CORS mechanism or origin values — deployment configuration handed to
  `CTGAPIServer` through `buildServerConfig`.
- No transport rate limiting, CSRF component, or CAPTCHA.
- No JWT, HOTP/TOTP, or password-hash implementation of our own.
- No logging port and no audit trail of any kind.
- No SMTP transport, templating, or delivery.
- No scheduled cleanup job for expired rows — an operational task against
  the tables above.
- No role or **group** seeding, no migration framework, no configuration
  loading, and no upgrade or migration path of any kind: `schema/mysql.sql`
  is the v1 schema, not a diff against something earlier. The library defines two roles in code and **no groups at
  all**; there is no reserved group, no everyone-group, and no group
  zero.
- No **nested or hierarchical groups**. A group holds role names and
  nothing else; a user's effective role set is a union one level deep,
  which is what keeps resolution terminating and order-independent.
- No **group-scoped roles, registries, or permission catalogs**. A group
  names roles that exist installation-wide; it does not own a role and
  cannot define one. Full multi-tenancy is a Future Extension in the
  design doc and must not be anticipated here.
- No **restricting permission form**. The design doc records this as a
  rejection rather than a deferral; a permission whose meaning is that
  it limits its holder must not appear.
- No `PASSWORD_BREACHED`, no `REFRESH_TOKEN_REVOKED`, no
  `GROUP_NAME_INVALID`, no `ALREADY_A_MEMBER`, no `NOT_A_MEMBER`, no
  RS256.
- No behavior of any kind that is not in the design doc.

---

## Implementation Order

Follows the design doc's Implementation Checklist; no forward
dependencies.

1. `CTGUserbaseError` — the 53-type map, bidirectional construction,
   `lookup`, `data`. `GROUP_NOT_FOUND` 6008 and `GROUP_ALREADY_EXISTS`
   6009 appended; 6000–6007 unchanged.
2. `CTG\Userbase\Interfaces` — the fourteen contracts, then every double
   in `CTG\Userbase\Testing` plus `CTGFixedGrants`. Build the doubles
   now; every case below is written against them. Every storage binding
   takes the clock, uniformly, the ones that never stamp a time included.
   The two conditional writes — `OneTimeTokenStorage::markUsed` and
   `UsedJTIStorage::markConsumed` — return a changed-row count in the
   doubles as they do in a real binding, and `forceUnchanged()` makes a
   double report `0` while its read still shows the record unspent.
3. Validation rules — email normalization and rule, the password policy
   (length first, then all enabled composition requirements collected
   into one `PASSWORD_POLICY_VIOLATION`), TOTP code format, opaque token
   format, scope allowlist, role name rule, the group name rule (the
   same rule), the required strict-boolean role scope flag, permission
   string rule, the two-sided status rule, and the **display-name length
   rule** (`name`, when present, at most 255 code points, checked in
   `register`, `updateProfile`, `adminCreateUser`, and `adminUpdateUser`).
4. Hashing and encoding helpers — SHA-256 hex, `hash_equals`,
   `bin2hex`, recovery-code `normalize`; and `Util\CTGBase32Codec`,
   built here rather than at step 12 because step 6 is bound against it.
   Validate it against the RFC 4648 §10 vectors before going further.
5. `CTGJWTService` — eager key and algorithm validation (the 32-octet
   keyring-secret floor included, which 7.x also enforces at signing
   time), `issue`, `verify` with the ten ordered checks, `activeKeyId`;
   php-jwt 7.x wired with a single-element allowlist, `JWT::$leeway` and
   `JWT::$timestamp` set and restored around every decode.
6. `CTGTOTPService` — `generateSecret`, `provisioningURI`, `verify`;
   validate against the RFC 6238 Appendix B vectors before going further.
7. `CTGRecoveryCodeService`.
8. `CTGPermissionService` — reserved roles (both unscoped) and the
   twenty-two reserved permissions with `groups:*` appended last,
   `isRegistered`, `resolvePermissions`, `effectiveRoles` with the
   fail-closed unknown-group rule, `resolveGrants` with the
   global-subsumes-scoped subtraction, `hasPermission` over
   `permissions` alone, `hasPermissionInAnyForm`, `hasPermissionOver`,
   `mayGrant` with its form parameter, `mayDelegateRole`, and
   `mayDelegateGroup`.
9. `CTGTokenLifecycle`. `consumeOneTimeToken` and `claimJTI` take the
   **changed-row count** as the arbiter, not the preceding read; the read
   only decides which error to report.
10. `CTGAuthOps` — attempt delay policy, then `startSession` /
    `renewSession` — both of which bind the issued access token's `jti`
    to the refresh record through `bindAccessJTI` — then
    `sessionOfActor`, which reads that binding back and which every
    later "all sessions except mine" operation depends on, then the core
    flows in dependency order. `register`'s collision and resend
    branches hash and discard, so `hash` runs exactly once on every
    branch.
11. `CTGAdminOps` — `_requireAnyForm` and `_requireOver` first,
    because every target-ful operation below is written against them.
    Then registry CRUD with its cascades; then role CRUD with the
    required `scoped` flag, the per-form union check, and the
    **two-sided** `removeRoleFromAll` cascade; then group CRUD with the
    union check over `mayDelegateRole`, the `removeGroupFromAll`
    cascade, and the two membership operations with the group as the
    authorization target and the `user_id` carve-out; then
    `adminCreateUser` / `adminUpdateUser` with the Subset Rule and the
    `group_ids` rejection; then `adminDeleteUser`, the two filtered
    listings `adminListUsers` / `listGroups`, `adminGetUser` /
    `getGroup`, and `bootstrapAdmin`.
12. `CTG\Userbase\Util` — `CTGSystemClock`, `CTGSystemRandom`,
    `CTGPasswordHasher`, `CTGSodiumSecretCipher`. `CTGBase32Codec` was
    already built at step 4.
13. `schema/mysql.sql` and the nine `CTGMySQL*Storage` classes. All nine
    require `clock` alongside `db` and `random`, and no statement in the
    namespace reads wall time. `refresh_tokens.access_jti` and
    `idx_refresh_access_jti` carry `bindAccessJTI` / `findByAccessJTI`;
    `one_time_tokens` and `used_jtis` carry the two conditional UPDATEs
    whose affected-row count is the return value.
    `CTGMySQLGroupStorage` and the three new `UserStorage` /
    `GroupStorage` methods carry the whole of this amendment's SQL risk:
    `listByGroups`'s `EXISTS` predicate, the junction reconciliation
    behind `users.update(['group_ids' => …])`, the `group_ids` assembly
    query and its ascending order, and the group-side
    `removeRoleFromAll`'s LIKE-escape argument.
14. Endpoint layer, in four steps, because each is written against the
    one before it:
    1. `CTGUserbaseValidators` and `CTGUserbaseCookie` — no api-server
       state, buildable and assertable on their own.
    2. `CTGUserbaseHTTP` — `toHTTPError` first (pure, and what every
       failure case asserts, and where `WIRE_TYPES` is applied), then
       `verifier`, then
       `buildServerConfig`, then `success` / `noContent` / `failure`.
       `failure` is a single shape — map the error, throw it, never
       return — and it is still the piece to get right before any
       producer exists, because all 41 of them call it.
    3. The 28 producer classes in table order, parameters declared
       before the verb in every one.
    4. The 28 entry-point files under `public/`, plus the
       `bootstrap.php` wiring template. These are the thinnest files in
       the package — one `buildServerConfig`, one `compose`, one
       `run` — and they come last because a producer must exist before
       an entry point can name it.
15. Conformance suite — every case in the design doc, against the
    doubles; then the staging suite against the container.

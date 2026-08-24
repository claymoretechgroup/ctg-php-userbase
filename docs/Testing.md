# Testing

`CTG\Userbase\Testing`

Sixteen doubles, **shipped in `src/`** rather than confined to
`require-dev`. They are the library's own conformance tooling and they are
equally a consumer's: an application that builds its user flows on
[CTGAuthOps](CTGAuthOps.md) can drive the real operations against these
bindings and assert on what the library actually did, with no database, no
clock and no mail server. See
[the testing guide](guides/testing-your-app.md) for a worked example.

## The shared observability API

Every double carries the same four members, so a case never has to ask
which double happens to count:

| Member | Signature | Description |
|--------|-----------|-------------|
| CONSTRUCTOR | `ARRAY -> $this` | The config argument is optional on all sixteen |
| init | `ARRAY -> static` | Static factory, same optional argument |
| calls | `STRING -> INT` | How many times the named method has been invoked since construction; an unrecorded name is 0 |
| throwOn | `STRING -> $this` | Arms the named method to throw `\RuntimeException` on its next and every subsequent invocation. Chainable |

An armed call is still **counted** — the invocation happened, then it
threw — which is what makes "the flow tried, and the storage refused"
expressible as an assertion.

```php
$users = CTGMemoryUserStorage::init(['records' => [$record]]);
$users->throwOn('update');

$users->calls('findById');   // 0 so far
```

The nine storage doubles take `['records' => [ARRAY]]` and merge each
seeded record over the port's `FIELD_DEFAULTS`, so a fixture states only
the fields it cares about.

---

## Storage doubles

### CTGMemoryUserStorage

The `UserStorage` port as a map of records with no persistence between
cases. It holds memberships itself and has no referential integrity, so
it does by hand what the MySQL binding's foreign keys do: `delete()`
drops the user's memberships with the record, and every `group_ids` it
returns is sorted ascending by id, matching the MySQL assembly order. It
is also the only binding in which a membership can name a group that does
not exist — which is where the unknown-group rule is asserted.

**Extra:** `modifiedIds :: VOID -> [STRING]` — every id passed to
`update`, in call order, including ids that matched no record. It is how
"non-holders are never written by a cascade" is asserted.

```php
$users = CTGMemoryUserStorage::init(['records' => [
    ['id' => 'u1', 'email' => 'ada@example.com', 'roles' => ['user'], 'status' => 'active'],
]]);
```

### CTGMemoryRoleStorage

The `RoleStorage` port as a map keyed by name, empty unless a case
populates it. The reserved `admin` and `user` roles are never rows in it,
exactly as in the MySQL binding.

```php
$roles = CTGMemoryRoleStorage::init(['records' => [
    ['name' => 'regional-editor', 'permissions' => ['users:read'], 'scoped' => true],
]]);
```

### CTGMemoryGroupStorage

The `GroupStorage` port, keyed by a storage-assigned integer id. The ids
come from a counter reset at construction — not a hash and not a random —
so they are **stable within a case**, which matters because conformance
asserts a token's `group_ids` claim by value. A caller-supplied id is
honoured; absent, `NULL` and `''` mint a new one and `0` does not, because
zero is an ordinary identifier and not a sentinel. A duplicate name
throws, standing in for the unique index.

**Extra:** `modifiedIds :: VOID -> [INT]`.

```php
$groups = CTGMemoryGroupStorage::init(['records' => [
    ['id' => 7, 'name' => 'northeast', 'roles' => ['regional-editor']],
]]);
```

### CTGMemoryPermissionStorage

The `PermissionStorage` port — the application-defined registry. The
twenty-two reserved permissions resolve through
[CTGPermissionService](CTGPermissionService.md) without ever being rows in
it.

**Extra config:** `roles` — a `RoleStorage` to cascade renames and
removals into. One database in the MySQL binding is one binding here.

```php
$permissions = CTGMemoryPermissionStorage::init([
    'roles'   => $roles,
    'records' => [['id' => 'p1', 'name' => 'reports:export']],
]);
```

### CTGMemoryRefreshTokenStorage

The `RefreshTokenStorage` port, with the transitive chain walk the reuse
cases assert on — `revokeChain` follows `parent_id` and `replaced_by_id`
in both directions and counts only what this call revoked. `bindAccessJTI`
and `findByAccessJTI` behave as the port states, liveness predicate and
all.

```php
$refreshTokens = CTGMemoryRefreshTokenStorage::init();
$refreshTokens->listActiveByUser('u1', 1000);
```

### CTGMemoryOneTimeTokenStorage

The `OneTimeTokenStorage` port, with lookup scoped by purpose and a
conditional `markUsed` that returns 1 or 0.

**Extra:** `forceUnchanged :: ?BOOL -> $this` — makes `markUsed` report
zero rows changed while leaving the record alone, so the lost-a-race
branch of `consumeOneTimeToken` is reachable without concurrency.

```php
$oneTimeTokens->forceUnchanged();
// the next consumeOneTimeToken reports the already-used error
```

### CTGMemoryRecoveryCodeStorage

The `RecoveryCodeStorage` port, whose `findByHash` returns **spent**
records too, so `redeem` can tell "never issued" from "already used" in
one lookup.

```php
$recoveryCodes = CTGMemoryRecoveryCodeStorage::init();
$recoveryCodes->countUnused('u1');
```

### CTGMemoryLoginAttemptStorage

The `LoginAttemptStorage` port as an append-only list.

**Extra:** `attempts :: VOID -> [{identifier:STRING, ip:?STRING, success:BOOL, created_at:INT}]`
— every recorded attempt in call order.

```php
$loginAttempts->attempts();
```

### CTGMemoryUsedJTIStorage

The `UsedJTIStorage` port as a map keyed by the JTI itself, with a
conditional `markConsumed` that returns 1 or 0.

**Extra:** `forceUnchanged :: ?BOOL -> $this` — the same arrangement as
the one-time token double, making `claimJTI`'s lost-a-race branch
reachable.

```php
$usedJTIs->forceUnchanged(true);
```

---

## Contract doubles

### CTGFixedClock

The `Clock` port. `now()` returns a value the case sets and does not
advance unless the case advances it.

| Member | Signature | Description |
|--------|-----------|-------------|
| CONSTRUCTOR | `{now?:INT} -> $this` | |
| set | `INT -> $this` | Sets the time outright. Chainable |
| advance | `INT -> $this` | Moves it forward by seconds. Chainable |

```php
$clock = CTGFixedClock::init(['now' => 1000]);
$clock->advance(901);   // the access token has now expired
```

### CTGScriptedRandom

The `RandomSource` port. `bytes($n)` returns the next `n` octets of a
prearranged sequence, so every token value, `jti` and recovery code is
exact and assertable. Exhausting the script throws `\RuntimeException`,
so a case that under-scripts fails loudly rather than drawing a surprise
value.

| Member | Signature | Description |
|--------|-----------|-------------|
| CONSTRUCTOR | `{octets?:STRING} -> $this` | |
| script | `STRING -> $this` | Replaces the sequence and rewinds. Chainable |
| consumed | `VOID -> INT` | How many octets have been drawn |

```php
$random = CTGScriptedRandom::init(['octets' => str_repeat('ctg', 4096)]);
$random->consumed();   // 0
```

### CTGCountingHasher

The `PasswordHasher` port with a readable, deterministic hash and a dummy
no password can produce. `hash($p)` is `'hash:' . $p`, so a fixture can
state a password hash by hand and a case can read one back.

| Member | Value / Signature | Description |
|--------|-------------------|-------------|
| PREFIX | `'hash:'` | The hash's fixed prefix |
| DUMMY | `'hash: dummy'` | The dummy — note the space, which no `hash()` output can contain |
| verifyCalls | `VOID -> INT` | Sugar for `calls('verify')`, which is how the unconditional-verify rule is audited |

```php
$hasher = CTGCountingHasher::init();
$hasher->hash('correcthorsebatterystaple');   // 'hash:correcthorsebatterystaple'
$hasher->verifyCalls();                       // 0
```

### CTGParityHasher

A second `PasswordHasher` double whose `hash()` and `dummyHash()` both
emit a parseable algorithm-and-cost prefix — `argon2id`, `v=19`,
`m=65536,t=4,p=1`, with the same salt and digest lengths. It exists for
one purpose: asserting that the dummy is structurally indistinguishable
from a real hash.

```php
$hasher = CTGParityHasher::init();
substr($hasher->dummyHash(), 0, 9);   // '$argon2id'
```

### CTGIdentityCipher

The `SecretCipher` port where `encrypt` and `decrypt` are the identity
function, so a stored `totp_secret_enc` **is** the base32 secret and a
case can derive real codes for it.

```php
$cipher = CTGIdentityCipher::init();
$cipher->decrypt($user['totp_secret_enc']) === $user['totp_secret_enc'];   // true
```

### CTGRecordingMailer

The `Mailer` port. `send()` appends `{event, recipient, data}` to a list
the case inspects, and never throws unless the case makes it.

| Member | Signature | Description |
|--------|-----------|-------------|
| sent | `VOID -> [{event:STRING, recipient:STRING, data:ARRAY}]` | Every dispatch since construction, in call order |
| throwOnSend | `BOOL -> $this` | Arms or disarms `send()`. A throwing send records nothing — the dispatch did not happen — but the call is still counted |

```php
$mailer = CTGRecordingMailer::init();
$auth->forgotPassword(['email' => 'ada@example.com']);
$mailer->sent()[0]['event'];              // 'PASSWORD_RESET_LINK'
$mailer->sent()[0]['data']['token'];      // the plaintext reset token
```

---

## CTGFixedGrants

Not a contract implementation and holding no storage — a fixture builder
for the claim and grant arrays an actor is expressed as, so a case naming
an actor never hand-assembles three keys and omits one. It is
instantiable and carries `init` like every other `Testing` citizen.

### Constants

| Constant | Value |
|----------|-------|
| DEFAULT_ISSUER | `'ctg-userbase'` |
| DEFAULT_AUDIENCE | `'ctg-userbase-api'` |
| DEFAULT_SCOPE | `'full'` |
| DEFAULT_SUBJECT | `'u1'` |
| DEFAULT_IAT / DEFAULT_EXP | `0` |
| DEFAULT_JTI | thirty-two zeros |

### CONSTRUCTOR :: {issuer?:STRING, audience?:STRING, scope?:STRING} -> ctgFixedGrants

```php
$grants = CTGFixedGrants::init(['scope' => 'mfa_pending']);
```

### ctgFixedGrants.claims :: {permissions?:[STRING], scoped_permissions?:[STRING], group_ids?:[INT], sub?:STRING, scope?:STRING, iat?:INT, exp?:INT, jti?:STRING} -> ARRAY

A full claim array — all ten claim keys — under the fixed envelope. Every
absent list defaults to `[]`, never to an absent key, so a case that
means "absent" must unset the key deliberately. `iat`, `exp` and `jti`
are envelope filler; a case asserting on them supplies them.

```php
$actor = CTGFixedGrants::init()->claims([
    'sub'         => 'u1',
    'permissions' => ['users:read', 'users:update'],
    'group_ids'   => [7],
]);
```

### ctgFixedGrants.grants :: {permissions?:[STRING], scoped_permissions?:[STRING], group_ids?:[INT]} -> GRANTS

The three-key grants array, for handing straight to
[`CTGJWTService::issue`](CTGJWTService.md).

```php
$jwt->issue('u1', CTGFixedGrants::init()->grants(['permissions' => ['profile:read']]), 'full', 900);
```

### ctgFixedGrants.issuer :: VOID -> STRING

### ctgFixedGrants.audience :: VOID -> STRING

The fixed envelope values, so a case can assert a token's `iss` and `aud`
without repeating the literals.

```php
$claims['iss'] === $grants->issuer();
```

## A caution about hand-built actors

A claim array from `CTGFixedGrants` carries a filler `jti` that names no
refresh record, so
[Session Identity](CTGAuthOps.md#ctgauthopssessionofactor--array---arraynull)
is **unreachable** from it: `sessionOfActor` returns `NULL` and every
operation that would spare the caller's own session spares nothing. A
case about "mine versus the rest" has to start a real session with
`startSession` and verify its access token to get the actor.

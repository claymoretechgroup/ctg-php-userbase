# Storage

The nine persistence ports, their CTGDB bindings, and the five non-storage
contracts that complete the fourteen. Every port lives in
`CTG\Userbase\Interfaces`; every MySQL binding lives in
`CTG\Userbase\Storage` and is named `CTGMySQL` + the port name.

Records are plain arrays in the spec's Data Shapes key order. A storage
failure surfaces as `CTGDBError` from `ctg-php-db`, **untranslated** —
this layer never converts a database fault into a
[CTGUserbaseError](CTGUserbaseError.md).

## Construction

All nine bindings share one construction shape:

```php
CTGMySQLUserStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]);
```

`db` is a `CTG\DB\CTGDB`, `random` a `RandomSource`, `clock` a `Clock`.
All three are **required on all nine**, uniformly, including the storages
that mint no identifier and stamp no time — a construction shape that
varied port by port would ask a reader to remember which storages stamp
times, and that knowledge decays. There is deliberately **no wall-clock
fallback**: a fallback is a time read a conformance run can neither see
nor replace. An absent or wrongly typed binding is `INVALID_ARGUMENT` at
construction, naming the class and the key.

## Conditional writes

Two methods on two ports are **conditional writes**, and their return
value is a row count that decides the outcome of the flow above them:

| Port | Method | Contract |
|------|--------|----------|
| OneTimeTokenStorage | `markUsed` | Marks the record used **only if** it is not already marked. Returns 1 when this call spent the token, 0 when it was already spent or does not exist |
| UsedJTIStorage | `markConsumed` | Marks the identifier consumed **only if** it is not already consumed. Returns 1 when this call claimed it, 0 when it was already claimed or no record exists |

In both, the test and the write are **one indivisible operation**. A
binding that reads, decides, then writes does not satisfy the port, and
[`CTGTokenLifecycle`](CTGTokenLifecycle.md)'s single-use guarantees do not
hold over it: `consumeOneTimeToken` and `claimJTI` treat the row count,
not the read that preceded it, as the arbiter of who spent the token.

---

## UserStorage

`CTGMySQLUserStorage` — the `users` row and its `user_group_members`
edges, read back as one record. `group_ids` is **not** a column: it is
assembled from the junction by a second query, ascending by group id, and
is `[]` rather than absent.

| Method | Signature | Description |
|--------|-----------|-------------|
| findById | `STRING -> ARRAY\|NULL` | |
| findByEmail | `STRING -> ARRAY\|NULL` | `$email` arrives already normalized and is matched exactly |
| insert | `ARRAY -> STRING` | Returns the id it stored |
| update | `STRING, ARRAY<STRING,MIXED> -> VOID` | Partial field map |
| list | `INT, INT -> [ARRAY]` | Ordered by `created_at` then `id` ascending, so paging is stable |
| listByGroups | `[INT], INT, INT -> [ARRAY]` | Same records and order, restricted to those intersecting `$groupIds`. An empty list matches **nothing** and returns `[]` — never everything |
| delete | `STRING -> VOID` | |
| existsWithRole | `STRING -> BOOL` | Exists for `bootstrapAdmin` alone; never an authorization check |
| removeRoleFromAll | `STRING -> INT` | Strips a role name from every holder atomically; returns records changed. One storage operation, not a loop |
| removeGroupFromAll | `INT -> INT` | Strips a group id from every member's `group_ids` atomically, preserving the order of the ids that remain |

## RoleStorage

`CTGMySQLRoleStorage` — the `roles` table, keyed by name. The reserved
`admin` and `user` roles are **never** rows in it. `scoped` is
`TINYINT(1)` in the column and a PHP `bool` in the record.

| Method | Signature | Description |
|--------|-----------|-------------|
| findByName | `STRING -> ARRAY\|NULL` | |
| list | `VOID -> [ARRAY]` | Ordered by name ascending |
| insert | `ARRAY -> VOID` | |
| update | `STRING, [STRING], BOOL -> VOID` | Replaces **both** the permission list and the scope flag — a role's authority is the pair |
| delete | `STRING -> VOID` | |

## GroupStorage

`CTGMySQLGroupStorage` — the `user_groups` table and the roles it
confers. Ids are `AUTO_INCREMENT` and assigned here, never chosen by a
caller.

| Method | Signature | Description |
|--------|-----------|-------------|
| findById | `INT -> ARRAY\|NULL` | |
| findByName | `STRING -> ARRAY\|NULL` | Exists to enforce name uniqueness; exact string equality |
| list | `VOID -> [ARRAY]` | Ordered by name ascending |
| listByIds | `[INT] -> [ARRAY]` | The subset whose ids are in `$ids`, name-ascending; `[]` for an empty input |
| insert | `ARRAY -> INT` | Assigns the identifier and returns it |
| update | `INT, ARRAY<STRING,MIXED> -> VOID` | Partial field map: name and/or roles |
| delete | `INT -> VOID` | |
| removeRoleFromAll | `STRING -> INT` | Strips a role name from every group conferring it, atomically; returns groups changed |

## PermissionStorage

`CTGMySQLPermissionStorage` — the `permissions` registry and the two
cascades that rewrite `roles`. The twenty-two reserved permissions are
never rows in it. The cascades select with `JSON_CONTAINS` — exact
equality — and rewrite each list in PHP under `FOR UPDATE` row locks.

| Method | Signature | Description |
|--------|-----------|-------------|
| findByName | `STRING -> ARRAY\|NULL` | |
| findById | `STRING -> ARRAY\|NULL` | |
| list | `VOID -> [ARRAY]` | Ordered by name ascending |
| insert | `ARRAY -> VOID` | |
| rename | `STRING, STRING -> VOID` | Changes the name while keeping the id, which is what makes a rename an edit |
| delete | `STRING -> VOID` | |
| renameInRoles | `STRING, STRING -> INT` | Replaces the string in place in every stored role holding it; returns roles touched |
| removeFromRoles | `STRING -> INT` | Removes the string from every stored role holding it; returns roles touched |

## RefreshTokenStorage

`CTGMySQLRefreshTokenStorage` — rotating refresh tokens and their
reuse-detection chains. The unique index on `parent_id` is what makes two
concurrent rotations resolve to one successor: the loser's insert is
refused. `user_agent` and `ip` are bounded to their column widths (512
and 45 octets) because both arrive from client-controlled headers and an
over-long value would otherwise be a 500.

| Method | Signature | Description |
|--------|-----------|-------------|
| insert | `ARRAY -> STRING` | Returns the id it stored |
| findByHash | `STRING -> ARRAY\|NULL` | |
| findById | `STRING -> ARRAY\|NULL` | |
| findByAccessJTI | `STRING -> ARRAY\|NULL` | The **read** side of the session identity binding. Exact equality over the whole table, with no ownership or liveness predicate — a revoked or expired record still coming back is correct, because the caller is asking which record its token named, not whether that record is live |
| bindAccessJTI | `STRING, STRING -> VOID` | The **write** side. Written by `startSession` and `renewSession` and nowhere else; a re-bind is a no-op, never a failure |
| markUsed | `STRING, INT -> VOID` | |
| revoke | `STRING, INT, ?STRING -> VOID` | Optionally records the successor's id |
| listActiveByUser | `STRING, INT -> [ARRAY]` | `revoked_at` null and `expires_at` greater than `$now`, ordered by `created_at` ascending |
| revokeChain | `STRING, INT -> INT` | The transitive closure over `parent_id` / `replaced_by_id` in **both** directions. Returns how many records this call revoked; already-revoked members are chain members but are not recounted |
| revokeAllForUser | `STRING, INT, ?STRING -> INT` | Optionally spares one record by id |

## OneTimeTokenStorage

`CTGMySQLOneTimeTokenStorage` — the single-use email and password tokens.
Lookup is keyed by the **pair** (purpose, token_hash), so a hash minted
for `password_reset` is invisible to a lookup for `email_verify`.

| Method | Signature | Description |
|--------|-----------|-------------|
| insert | `ARRAY -> STRING` | Returns the id it stored |
| findByHash | `STRING, STRING -> ARRAY\|NULL` | Scoped by purpose |
| markUsed | `STRING, INT -> INT` | **Conditional write** — see above |
| invalidateAllForUser | `STRING, STRING, INT -> INT` | Marks every outstanding token of one purpose used |

## RecoveryCodeStorage

`CTGMySQLRecoveryCodeStorage` — a user's MFA recovery codes.

| Method | Signature | Description |
|--------|-----------|-------------|
| replaceAllForUser | `STRING, [STRING] -> VOID` | Deletes every existing code and inserts the supplied hashes in one transaction, so a failed issuance leaves the old set standing |
| findByHash | `STRING, STRING -> ARRAY\|NULL` | Returns the record **whether or not it has been used** — the distinction between "never issued" and "already spent" depends on it, and an unused-only lookup would collapse both into one null |
| markUsed | `STRING, INT -> VOID` | |
| countUnused | `STRING -> INT` | What the `RECOVERY_CODE_USED` notification reports as remaining |
| deleteAllForUser | `STRING -> INT` | |

## LoginAttemptStorage

`CTGMySQLLoginAttemptStorage` — the attempt-delay policy's append-only
ledger. The identical attempt recorded twice is two rows.

| Method | Signature | Description |
|--------|-----------|-------------|
| record | `STRING, ?STRING, BOOL, INT -> VOID` | |
| countFailuresSince | `STRING, INT -> INT` | Failures at or after `$since`, counting only attempts more recent than the identifier's most recent success — so a success resets the count |
| lastAttemptAt | `STRING -> INT\|NULL` | |

## UsedJTIStorage

`CTGMySQLUsedJTIStorage` — the single-use JTI ledger behind the MFA
challenge token. The `jti` **is** the primary key, so single use is a
property of the schema rather than of a check.

| Method | Signature | Description |
|--------|-----------|-------------|
| find | `STRING -> ARRAY\|NULL` | |
| insert | `ARRAY -> VOID` | |
| markConsumed | `STRING, INT -> INT` | **Conditional write** — see above |
| incrementFailure | `STRING -> INT` | Returns the new failure count |

---

## The five non-storage contracts

### Clock

`VOID -> INT` — `now()`, the current time in whole seconds since the
epoch. The single substitutable time source every comparison in the
library derives from. Production binding:
[CTGSystemClock](CTGSystemClock.md).

### RandomSource

`INT -> STRING` — `bytes($count)`, exactly that many cryptographically
secure octets as a raw octet string. The single substitutable source of
every octet of token material, recovery code, JTI and TOTP secret.
Production binding: [CTGSystemRandom](CTGSystemRandom.md).

### PasswordHasher

`hash`, `verify`, and `dummyHash` — memory-hard hashing, timing-safe
comparison, and a fixed well-formed hash of a value no user can hold. The
dummy is stable for the hasher's lifetime and carries the same algorithm
and cost parameters as `hash()`, which is what makes the anti-enumeration
login path indistinguishable from a real verification. Production
binding: [CTGPasswordHasher](CTGPasswordHasher.md).

### SecretCipher

`encrypt` and `decrypt` — authenticated symmetric encryption for TOTP
secrets at rest. `decrypt` throws on an authentication failure and never
returns `false`. Production binding:
[CTGSodiumSecretCipher](CTGSodiumSecretCipher.md).

### Mailer

`send($event, $recipient, $data) -> VOID` — one account notification.
`$event` is one of thirteen constants on the interface and the set is
closed; the symbolic name **is** the wire value, so every dispatch site
names the constant and never a literal. `$data` keys are the design doc's
Mail Events column verbatim, in snake_case. Errors thrown here are caught
by the calling flow and never fail it or roll back a completed state
change.

| Event | Dispatched by |
|-------|---------------|
| `EMAIL_VERIFICATION` | `register`, and the pending-resend branch. Carries `token`, `expires_at` |
| `EMAIL_ALREADY_REGISTERED_NOTICE` | `register` against an existing active or locked account |
| `PASSWORD_RESET_LINK` | `forgotPassword`. Carries `token`, `expires_at`, `mfa_required` |
| `PASSWORD_RESET_COMPLETED` | `resetPassword` |
| `PASSWORD_CHANGED` | `changePassword` |
| `MFA_ENABLED` | `confirmMFA` |
| `MFA_DISABLED` | `disableMFA` |
| `RECOVERY_CODE_USED` | any flow redeeming a recovery code. Carries `used_at`, `remaining` |
| `NEW_DEVICE_LOGIN` | `startSession` on an unrecognized device. Carries `ip`, `user_agent`, `at` |
| `REFRESH_REUSE_DETECTED` | `refresh` on a reused token. Carries `at`, `revoked_count` |
| `EMAIL_CHANGE_VERIFY` | `requestEmailChange`, to the **new** address. Carries `token`, `expires_at` |
| `EMAIL_CHANGE_NOTICE` | `confirmEmailChange`, to the **previous** address. Carries `new_email`, `revert_token`, `expires_at` |
| `EMAIL_CHANGE_REVERTED` | `revertEmailChange` |

There is no production `Mailer` binding — delivery is the application's,
and this library renders no message bodies. `bootstrap.php` ships a
placeholder that logs a redacted line; see
[the setup guide](guides/setup.md). For tests, use
[`CTGRecordingMailer`](Testing.md#ctgrecordingmailer).

## Schema

`schema/mysql.sql` holds the ten-table DDL, verbatim from the spec:
`users`, `roles`, `user_groups`, `user_group_members`, `permissions`,
`refresh_tokens`, `one_time_tokens`, `recovery_codes`, `login_attempts`,
`used_jtis`. Ten tables for nine storages, because `UserStorage` owns both
`users` and the `user_group_members` junction.

## Substituting the bindings

Nothing above is required in production. The nine ports have in-memory
implementations in [`CTG\Userbase\Testing`](Testing.md) that satisfy the
same contracts — including the conditional writes — and a consumer
writing a binding over another database only has to satisfy the tables
above.

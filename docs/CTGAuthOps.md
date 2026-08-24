# CTGAuthOps

`CTG\Userbase\Services\CTGAuthOps`

Every operation an account holder performs: registration and email
verification, login with or without a second factor, refresh rotation and
logout, password reset and change, email change with its revert, MFA
enrollment and removal, session listing and revocation, and the profile.
Operations take one input map and return plain arrays; expected failures
throw [CTGUserbaseError](CTGUserbaseError.md). See
[the authentication workflows guide](guides/auth-workflows.md) for these
operations sequenced as HTTP requests.

### Shared shapes

Named in the signatures below, all of them documented array shapes rather
than classes:

| Shape | Keys |
|-------|------|
| `profile` | `{id:STRING, email:STRING, name:?STRING, roles:[STRING], group_ids:[INT], totp_enabled:BOOL, email_verified:BOOL}` |
| `sessionState` | `{access_token:STRING, access_expires_at:INT, refresh_token:STRING, refresh_expires_at:INT}` |
| `authenticated` | `{user:profile, state:sessionState}` |
| `loginResult` | either `{mfa_required:false, user:profile, state:sessionState}` or `{mfa_required:true, mfa_token:STRING, mfa_expires_at:INT}` |
| `sessionSummary` | `{id:STRING, ip:?STRING, user_agent:?STRING, created_at:INT, last_used_at:?INT, current:BOOL}` |

`actor` in an input map is the **claim array** a verified access token
carries — what `CTGJWTService::verify` returned — not a user record.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| STATUSES | `['pending', 'active', 'locked']` | The whole account status set |
| PASSWORD_MAX_CEILING | `256` | `password_max_length` is clamped to this |
| NAME_MAX_LENGTH | `255` | Display name ceiling |
| COMPOSITION_RULES | `['uppercase','lowercase','digit','special']` | The four optional password composition requirements |
| PROFILE_FORBIDDEN | fourteen keys | Fields `updateProfile` refuses outright: `email`, `roles`, `group_ids`, `status`, `id`, `password`, `password_hash`, `current_password`, `new_password`, `totp_enabled`, `totp_secret_enc`, `totp_last_step`, `pending_email`, `email_verified_at` |
| CONTRACT_BINDINGS | fourteen entries | Binding key to interface, for the fourteen substitutable contracts |
| SERVICE_BINDINGS | five entries | Binding key to class, for the five collaborating services |

### Properties

The fourteen contracts and five services named by `CONTRACT_BINDINGS` and
`SERVICE_BINDINGS`, plus `_policy` — the resolved scalar policy
`validateSharedConfig` returns.

| Property | Type | Description |
|----------|------|-------------|
| _policy | ARRAY | `access_ttl`, `mfa_pending_ttl`, `attempt_*`, `password_*`, `leeway_seconds`, `bootstrap_secret_hash` |
| _clock / _random / _hasher / _cipher / _mailer | contracts | Time, randomness, password hashing, TOTP secret encryption, mail |
| _users / _roles / _groups / _permissionStorage | storages | Identity and authority |
| _refreshTokens / _oneTimeTokens / _recoveryCodes / _loginAttempts / _usedJTIs | storages | Credentials and ledgers |
| _jwt / _totp / _permissions / _recovery / _tokens | services | The five collaborators |

## Methods

### CONSTRUCTOR :: ARRAY -> ctgAuthOps

Consumes the shared configuration map: every contract, every service,
`issuer`, `audience`, and the optional policy scalars. Validation is
eager and total — a missing or wrongly typed binding is
`INVALID_ARGUMENT` naming the key, thrown at construction rather than on
the first request that needed it. See
[the setup guide](guides/setup.md) for the map key by key.

```php
$auth = new CTGAuthOps($config);
```

### ctgAuthOps.checkAttempt :: STRING -> VOID

The attempt-delay policy, keyed by an arbitrary identifier — an email
address for the credential flows, the literal `bootstrap` for the console
setup. The first `attempt_free_failures` failures inside
`attempt_window_seconds` cost nothing; past that, an attempt must be at
least `attempt_retry_delay` seconds after the last one or
`TOO_MANY_ATTEMPTS` is thrown with `{retry_after}` in its details. A
success resets the count. Positional, not an operation input map.

```php
$auth->checkAttempt('ada@example.com');
```

### ctgAuthOps.startSession :: ARRAY, {ip:?STRING, user_agent:?STRING} -> sessionState

Begins a rotation chain for a user record: mints the refresh token, the
access token over the user's resolved grants, and binds the access
token's `jti` to the refresh record. Device novelty is evaluated
**first**, before the token that would otherwise match it exists, and a
novel device dispatches `NEW_DEVICE_LOGIN`. Positional.

```php
$state = $auth->startSession($user, ['ip' => '203.0.113.9', 'user_agent' => 'curl/8.5.0']);
```

### ctgAuthOps.renewSession :: ARRAY, {plaintext:STRING, record:ARRAY} -> sessionState

Continues an existing chain with the successor a rotation already minted.
It mints no refresh token, takes no device and never notifies; it issues
the new access token and moves the `jti` binding forward onto the
successor, so the newest access token always names the newest live
record. Positional.

```php
$state = $auth->renewSession($user, ['plaintext' => $token, 'record' => $record]);
```

### ctgAuthOps.sessionOfActor :: ARRAY -> ARRAY|NULL

Session Identity: the caller's own refresh record, resolved from the
presented access token's `jti` claim, or `NULL` when it cannot be
identified. A record belonging to another account is treated as no match
rather than as an error. Every consumer treats a `NULL` the same way —
nothing is spared — which is the safe direction for operations whose
purpose is to end sessions. Positional; not endpoint-reachable.

```php
$mine = $auth->sessionOfActor($claims);
```

### ctgAuthOps.register :: {email:STRING, password:STRING, name?:?STRING, ip:?STRING} -> {status:STRING}

Creates a pending account with the reserved `user` role and dispatches
`EMAIL_VERIFICATION`. All four branches — fresh, pending resend, active
collision, locked collision — return the identical
`['status' => 'verification_sent']`, and none of the collision branches
overwrites an existing credential. `hash()` runs exactly once on every
branch, the collision branches discarding the result, because a branch
that skipped the KDF would be measurably faster and that difference is an
account-existence oracle. A present `group_ids` key is
`INVALID_ARGUMENT`.

```php
$auth->register([
    'email'    => 'ada@example.com',
    'password' => 'correcthorsebatterystaple',
    'name'     => 'Ada',
]);
// ['status' => 'verification_sent']
```

### ctgAuthOps.verifyEmail :: {token:STRING} -> profile

Consumes an `email_verify` token, marks the account `active` and stamps
`email_verified_at`. An unknown, spent or expired token is
`VERIFICATION_TOKEN_INVALID` / `VERIFICATION_TOKEN_EXPIRED`; a token
whose user is neither pending nor active is `ACCOUNT_LOCKED`.

```php
$auth->verifyEmail(['token' => $emailedToken]);
```

### ctgAuthOps.login :: {email:STRING, password:STRING, ip:?STRING, user_agent?:?STRING} -> loginResult

Authenticates and returns one of the two branches. The password is
verified **unconditionally**, against the hasher's dummy hash when no
account was found, so a wrong address and a wrong password are
indistinguishable in both answer and timing — both are
`INVALID_CREDENTIALS`. A pending account is `ACCOUNT_PENDING`, a locked
one or one resolving to no roles is `ACCOUNT_LOCKED`. When
`totp_enabled` is true the result is the challenge branch: a
`mfa_pending`-scoped token with all three grant lists empty, its `jti`
inserted into the ledger.

```php
$result = $auth->login([
    'email'      => 'ada@example.com',
    'password'   => 'correcthorsebatterystaple',
    'ip'         => '203.0.113.9',
    'user_agent' => 'curl/8.5.0',
]);
$result['mfa_required'];   // false -> ['user' => profile, 'state' => sessionState]
```

### ctgAuthOps.verifyMFA :: {mfa_token:STRING, code?:STRING, recovery_code?:STRING, ip:?STRING, user_agent?:?STRING} -> authenticated

Completes a challenge. Exactly one of `code` and `recovery_code` is
required. The challenge token must verify at `mfa_pending` scope and its
`jti` must be unconsumed, or `MFA_TOKEN_CONSUMED`. A wrong factor records
an attempt and increments the ledger, burning the challenge at
`mfa_max_failures` with `MFA_ATTEMPTS_EXCEEDED`. The `jti` is claimed
**before** the session is started, so two calls presenting the same valid
challenge and the same correct factor produce exactly one session.

```php
$auth->verifyMFA([
    'mfa_token' => $result['mfa_token'],
    'code'      => '123456',
    'ip'        => '203.0.113.9',
]);
```

### ctgAuthOps.refresh :: {refresh_token:STRING, ip:?STRING, user_agent?:?STRING} -> authenticated

Rotates the presented refresh token and issues a new access token over
freshly resolved grants — so a role change takes effect at the next
refresh without a re-login. A reused token revokes the whole chain,
dispatches `REFRESH_REUSE_DETECTED` to the owner, and rethrows
`REFRESH_TOKEN_REUSED`. If the account is no longer fit, the successor
just minted is revoked and `ACCOUNT_LOCKED` is thrown.

```php
$auth->refresh(['refresh_token' => $presented, 'ip' => '203.0.113.9']);
```

### ctgAuthOps.logout :: {refresh_token:STRING} -> {status:STRING}

Revokes the presented token's record if it exists and is live. Returns
the same value whether or not a session was found — logout never reports
what it found.

```php
$auth->logout(['refresh_token' => $presented]);
// ['status' => 'logged_out']
```

### ctgAuthOps.forgotPassword :: {email:STRING, ip:?STRING} -> {status:STRING}

Invalidates the account's outstanding reset tokens, mints a new one, and
dispatches `PASSWORD_RESET_LINK` carrying whether a second factor will be
required. Every branch returns the identical
`['status' => 'reset_sent']`, malformed addresses and unknown accounts
included — the branch decides only whether mail is dispatched.

```php
$auth->forgotPassword(['email' => 'ada@example.com', 'ip' => '203.0.113.9']);
// ['status' => 'reset_sent']
```

### ctgAuthOps.resetPassword :: {token:STRING, new_password:STRING, code?:STRING, recovery_code?:STRING, ip:?STRING} -> {status:STRING}

Spends a `password_reset` token, sets the new credential, revokes every
session for the account and dispatches `PASSWORD_RESET_COMPLETED`. An
MFA-enabled account must supply exactly one second factor —
`MFA_REQUIRED` when neither is present. An **unevaluated** submission is
free and an **evaluated** one is final: the token is consumed before the
factor is checked, so a wrong code spends the token. A pending account is
activated and an unverified address is stamped verified by a completed
reset.

```php
$auth->resetPassword([
    'token'        => $emailedToken,
    'new_password' => 'anotherlongenoughsecret',
    'code'         => '123456',
]);
// ['status' => 'password_reset']
```

### ctgAuthOps.requestEmailChange :: {actor:ARRAY, new_email:STRING, password:STRING, code?:STRING, recovery_code?:STRING} -> {status:STRING}

Stages a new address on `pending_email` and dispatches
`EMAIL_CHANGE_VERIFY` to it. Requires the `email:change` permission, the
current password, and — for an MFA-enabled account — exactly one second
factor. The address-in-use check is the one place this library reports
address existence, and it sits behind a session, a password and a second
factor.

```php
$auth->requestEmailChange([
    'actor'     => $claims,
    'new_email' => 'ada@newdomain.example',
    'password'  => 'correcthorsebatterystaple',
]);
// ['status' => 'verification_sent']
```

### ctgAuthOps.confirmEmailChange :: {token:STRING} -> profile

Consumes an `email_change` token, moves `pending_email` onto `email`,
stamps it verified, mints an `email_change_revert` token and dispatches
`EMAIL_CHANGE_NOTICE` carrying it to the **previous** address, then
revokes **every** session with none spared. It is unauthenticated —
reached by presenting the emailed token — so there is no actor from which
a caller's own session could be identified, and revoking everything is
the right answer anyway: proving control of the new mailbox says nothing
about which live sessions are the owner's.

```php
$auth->confirmEmailChange(['token' => $emailedToken]);
```

### ctgAuthOps.revertEmailChange :: {token:STRING} -> {status:STRING}

Consumes an `email_change_revert` token and puts the previous address
back, unless another account has taken it in the meantime
(`EMAIL_ALREADY_IN_USE`). Revokes every session and dispatches
`EMAIL_CHANGE_REVERTED`.

```php
$auth->revertEmailChange(['token' => $revertToken]);
// ['status' => 'reverted']
```

### ctgAuthOps.setupMFA :: {actor:ARRAY} -> {provisioning_uri:STRING, secret:STRING}

Stages a fresh TOTP secret encrypted at rest, leaving `totp_enabled`
false. Requires `mfa:manage`; an account that already has MFA is
`TOTP_ALREADY_ENABLED`. The secret is returned in the clear exactly once,
alongside the URI an authenticator app scans.

```php
$auth->setupMFA(['actor' => $claims]);
// ['provisioning_uri' => 'otpauth://totp/Acme:ada%40example.com?...', 'secret' => '...']
```

### ctgAuthOps.confirmMFA :: {actor:ARRAY, code:STRING} -> {recovery_codes:[STRING]}

Verifies one code against the staged secret, enables MFA, stores the
matched time step, replaces the account's recovery codes and dispatches
`MFA_ENABLED`. No staged secret is `TOTP_SETUP_NOT_STARTED`. Uncapped and
undelayed by design — the caller already holds the session, the
permission and the staged secret. The plaintext codes are returned once.

```php
$auth->confirmMFA(['actor' => $claims, 'code' => '123456']);
// ['recovery_codes' => ['3f9c1a2b-7d4e5f60', ...]]
```

### ctgAuthOps.disableMFA :: {actor:ARRAY, password:STRING, code?:STRING, recovery_code?:STRING} -> profile

Requires `mfa:manage`, the current password, and exactly one second
factor. Clears the secret, the enabled flag and the step, deletes every
recovery code and dispatches `MFA_DISABLED`.

```php
$auth->disableMFA([
    'actor'    => $claims,
    'password' => 'correcthorsebatterystaple',
    'code'     => '123456',
]);
```

### ctgAuthOps.changePassword :: {actor:ARRAY, current_password:STRING, new_password:STRING} -> {status:STRING}

Requires `password:change` and the current password. Revokes every
session **except** the one Session Identity names for this actor — a
`NULL` spares nothing — and dispatches `PASSWORD_CHANGED`. The caller
keeps working and is told nothing extra: no reissued token, no cookie,
because the credentials it already holds are still the live ones.

```php
$auth->changePassword([
    'actor'            => $claims,
    'current_password' => 'correcthorsebatterystaple',
    'new_password'     => 'anotherlongenoughsecret',
]);
// ['status' => 'password_changed']
```

### ctgAuthOps.listSessions :: {actor:ARRAY} -> [sessionSummary]

Every live refresh record for the actor, oldest first. `current` is true
for the record Session Identity names and false for every other; when it
names none, no summary is current. Requires `sessions:manage`.

```php
$auth->listSessions(['actor' => $claims]);
// [['id' => 'r1', 'ip' => '203.0.113.9', 'user_agent' => 'curl/8.5.0',
//   'created_at' => 1000, 'last_used_at' => null, 'current' => true]]
```

### ctgAuthOps.revokeSession :: {actor:ARRAY, session_id:STRING} -> {status:STRING}

Revokes one record by id. An unknown id is `SESSION_NOT_FOUND`; a record
belonging to someone else is `SESSION_NOT_OWNED`, which the HTTP layer
collapses to the same 404 envelope so the two are indistinguishable on
the wire.

```php
$auth->revokeSession(['actor' => $claims, 'session_id' => 'r2']);
// ['status' => 'revoked']
```

### ctgAuthOps.revokeOtherSessions :: {actor:ARRAY} -> {status:STRING, count:INT}

Revokes every session except the one Session Identity names, and reports
how many it ended. A `NULL` spares nothing — an operation whose purpose
is to end sessions fails closed.

```php
$auth->revokeOtherSessions(['actor' => $claims]);
// ['status' => 'revoked', 'count' => 2]
```

### ctgAuthOps.getProfile :: {actor:ARRAY} -> profile

The actor's own record as a profile. Requires `profile:read`.

```php
$auth->getProfile(['actor' => $claims]);
```

### ctgAuthOps.updateProfile :: {actor:ARRAY, name?:?STRING} -> profile

Updates the display name and nothing else. Requires `profile:update`.
Supplying any key in `PROFILE_FORBIDDEN` is `INVALID_ARGUMENT` and
nothing is written; an absent `name` key is a no-op read.

```php
$auth->updateProfile(['actor' => $claims, 'name' => 'Ada Lovelace']);
```

### CTGAuthOps.requireName :: MIXED -> ?STRING

Validates a display name. `NULL` stays `NULL`; anything else is cast to
string and must be at most `NAME_MAX_LENGTH` **Unicode code points** or
`INVALID_ARGUMENT` is thrown. Length is the only constraint — no
character class, no pattern, no normalization, because a display name is
a person's name — and it is validated rather than truncated. Static
because the four operations that write the field share it:
`register`, `updateProfile`, and
[CTGAdminOps](CTGAdminOps.md)'s `adminCreateUser` and `adminUpdateUser`.

```php
CTGAuthOps::requireName('Ada');   // 'Ada'
CTGAuthOps::requireName(null);    // null
```

### CTGAuthOps.compositionPattern :: STRING -> STRING

The PCRE pattern behind one `COMPOSITION_RULES` entry — Unicode-aware
uppercase, lowercase, digit, and "special" as anything that is not a
letter, number or whitespace.

```php
CTGAuthOps::compositionPattern('digit');   // '/\p{Nd}/u'
```

### CTGAuthOps.validateSharedConfig :: ARRAY -> ARRAY

Eager validation of the whole shared configuration map, returning the
resolved policy scalars. Both operation classes call it, which is what
makes them impossible to wire inconsistently. Defaults: `access_ttl` 900,
`mfa_pending_ttl` 300, `attempt_window_seconds` 3600,
`attempt_retry_delay` 900, `attempt_free_failures` 3, `leeway_seconds`
30, `password_min_length` 12, `password_max_length` 256, every
`password_require_*` false, `bootstrap_secret_hash` `NULL`.
`password_max_length` is clamped to `PASSWORD_MAX_CEILING` and
`bootstrap_secret_hash`, when present, must be 64 lowercase hex.

```php
$policy = CTGAuthOps::validateSharedConfig($config);
$policy['access_ttl'];   // 900
```

### CTGAuthOps.init :: ARRAY -> ctgAuthOps

Static factory over the same configuration map as the constructor.

```php
$auth = CTGAuthOps::init($config);
```

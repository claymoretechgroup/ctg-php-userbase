# CTGTokenLifecycle

`CTG\Userbase\Services\CTGTokenLifecycle`

Owns every opaque credential in the library: the rotating refresh tokens
and their reuse-detection chains, the four single-use email and password
tokens, and the JTI ledger behind the MFA challenge. Plaintext is minted
here and returned once; storage only ever sees a SHA-256 digest. Two
methods — `consumeOneTimeToken` and `claimJTI` — are decided by a
**conditional write's row count** rather than by the read that precedes
it, which is what makes single use hold under concurrency.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| ONE_TIME_PURPOSES | `['email_verify','password_reset','email_change','email_change_revert']` | The whole set; anything else is a caller error |
| DEFAULT_ONE_TIME_TTL | `email_verify` 86400, `password_reset` 1800, `email_change` 86400, `email_change_revert` 604800 | Per-purpose defaults, in seconds |
| TOKEN_BYTES_FLOOR | `16` | The octet floor on opaque token material |

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _refreshTTL | INT | Refresh token lifetime in seconds, default 1209600 (14 days) |
| _oneTimeTTL | {STRING: INT} | Per-purpose lifetimes, every purpose present |
| _tokenBytes | INT | Octets drawn per opaque token, default 32 (rendered as 64 hex characters) |
| _maxFailures | INT | Failures that burn an MFA challenge, default 5 |
| _refreshTokens | refreshTokenStorage | The rotation chains |
| _oneTimeTokens | oneTimeTokenStorage | The single-use tokens |
| _usedJTIs | usedJTIStorage | The challenge ledger |
| _clock | clock | Every stamp and every expiry comparison |
| _random | randomSource | Every octet of token material |

## Methods

### CONSTRUCTOR :: {refresh_ttl:INT, one_time_ttl:ARRAY&lt;STRING,INT&gt;, opaque_token_bytes:INT, mfa_max_failures:INT, refresh_tokens:refreshTokenStorage, one_time_tokens:oneTimeTokenStorage, used_jtis:usedJTIStorage, clock:clock, random:randomSource} -> ctgTokenLifecycle

Validates eagerly; every violation is `INVALID_ARGUMENT` at
construction, including an unrecognized purpose in `one_time_ttl`. The
scalars are all optional and fall back to the defaults above; a supplied
`one_time_ttl` is merged over `DEFAULT_ONE_TIME_TTL` per purpose.

```php
$tokens = new CTGTokenLifecycle([
    'refresh_ttl'     => 1209600,
    'one_time_ttl'    => ['password_reset' => 900],
    'refresh_tokens'  => $refreshTokens,
    'one_time_tokens' => $oneTimeTokens,
    'used_jtis'       => $usedJTIs,
    'clock'           => $clock,
    'random'          => $random,
]);
```

### ctgTokenLifecycle.issueRefreshToken :: STRING, {ip:?STRING, user_agent:?STRING} -> {token:STRING, record:ARRAY}

Begins a rotation chain: mints a token with no parent, stores its digest
and the device values, and returns both the plaintext and the stored
record. The device values are opaque — never parsed, resolved or
geolocated.

```php
$issued = $tokens->issueRefreshToken('u1', ['ip' => '203.0.113.9', 'user_agent' => 'curl/8.5.0']);
$issued['record']['expires_at'];   // now + refresh_ttl
```

### ctgTokenLifecycle.rotateRefreshToken :: STRING, {ip:?STRING, user_agent:?STRING} -> {token:STRING, record:ARRAY, previous:ARRAY}

Spends the presented token and mints its successor, linking the two by
`parent_id` / `replaced_by_id`. An unknown digest is
`REFRESH_TOKEN_UNKNOWN` and an expired record is
`REFRESH_TOKEN_EXPIRED`. Presenting an **already-revoked** token is a
reuse event: the entire chain is revoked and `REFRESH_TOKEN_REUSED` is
thrown carrying `{revoked_count, user_id}` in its details.

```php
$rotation = $tokens->rotateRefreshToken($presented, $device);
$rotation['previous']['replaced_by_id'] === $rotation['record']['id'];   // true
```

### ctgTokenLifecycle.revokeRefreshToken :: STRING -> VOID

Revokes one record by id, stamping it with the bound clock.

```php
$tokens->revokeRefreshToken($record['id']);
```

### ctgTokenLifecycle.revokeChain :: STRING -> INT

Revokes every record in the rotation chain containing the id — the
transitive closure over `parent_id` / `replaced_by_id` in both
directions. Returns how many records *this call* revoked; already-revoked
chain members are not recounted.

```php
$tokens->revokeChain($record['id']);   // 3
```

### ctgTokenLifecycle.revokeAllForUser :: STRING, ?STRING -> INT

Revokes every live record for the user, optionally sparing one by id.
The spare is how `changePassword` and `revokeOtherSessions` keep the
caller signed in.

```php
$tokens->revokeAllForUser('u1', $mine['id']);   // count of the rest
```

### ctgTokenLifecycle.issueOneTimeToken :: STRING, STRING, ?ARRAY -> {token:STRING, record:ARRAY}

Mints a single-use token for one of the four purposes, with the
purpose's configured TTL and an optional payload — `email_change` carries
`{new_email}`, `email_change_revert` carries `{previous_email}`. A
purpose outside `ONE_TIME_PURPOSES` is `INVALID_ARGUMENT`; `mfa_pending`
is a JTI purpose, not a one-time token purpose, and is rejected like any
other unrecognized value.

```php
$issued = $tokens->issueOneTimeToken('u1', 'email_change', ['new_email' => 'new@example.com']);
$issued['token'];   // the plaintext, returned exactly once
```

### ctgTokenLifecycle.resolveOneTimeToken :: STRING, STRING -> ARRAY

Validates a token **without** consuming it: unknown, already used, and
expired each throw, and the type depends on the purpose —
`password_reset` reports `RESET_TOKEN_UNKNOWN` / `RESET_TOKEN_USED` /
`RESET_TOKEN_EXPIRED`, every other purpose reports
`VERIFICATION_TOKEN_INVALID` / `VERIFICATION_TOKEN_EXPIRED`. Lookup is
scoped by purpose, so a hash minted for one purpose is invisible to a
lookup for another.

```php
$record = $tokens->resolveOneTimeToken($token, 'password_reset');
$record['user_id'];
```

### ctgTokenLifecycle.consumeOneTimeToken :: STRING, STRING -> ARRAY

Resolves the token, then spends it with the storage's conditional
`markUsed`. **The write is the arbiter, not the read**: the resolve
decides *which* error to report, and the row count decides whether this
caller is the one that spent the token. A caller whose resolve saw the
token live but whose write changed nothing lost a race and reports the
already-used error on the strength of the write alone — there is no third
error type, because what the client can observe is the same either way.
Consumption is unconditional once the token validates; a flow that fails
afterwards does not resurrect it.

```php
$record = $tokens->consumeOneTimeToken($token, 'email_verify');
```

### ctgTokenLifecycle.claimJTI :: STRING, STRING, STRING, INT -> VOID

Claims an MFA challenge's `jti` exactly once. The read exists to
distinguish an already-claimed identifier early; the conditional
`markConsumed`'s row count is what decides the outcome, so the
insert-then-consume sequence is atomic against concurrent claims by
construction. A second claim is `MFA_TOKEN_CONSUMED`.

```php
$tokens->claimJTI($claims['jti'], 'mfa_pending', $claims['sub'], (int) $claims['exp']);
```

### ctgTokenLifecycle.recordJTIFailure :: STRING, STRING, STRING, INT -> INT

Increments the challenge's failure counter and returns the new count.
Reaching `mfa_max_failures` marks the JTI consumed and throws
`MFA_ATTEMPTS_EXCEEDED` with `{failures}` in its details, so no later
attempt against that challenge can succeed.

```php
$tokens->recordJTIFailure($claims['jti'], 'mfa_pending', $claims['sub'], (int) $claims['exp']);
```

### CTGTokenLifecycle.init :: ARRAY -> ctgTokenLifecycle

Static factory over the same configuration map as the constructor.

```php
$tokens = CTGTokenLifecycle::init($config);
```

## Notes

The stored form of every opaque token is `hash('sha256', $token)`, 64
lowercase hex. Nothing in this class writes plaintext to storage, and
nothing reads a plaintext back out — a lost token is unrecoverable by
design. The conditional-write contracts the two arbiter methods depend on
are stated on
[`OneTimeTokenStorage::markUsed` and `UsedJTIStorage::markConsumed`](Storage.md).

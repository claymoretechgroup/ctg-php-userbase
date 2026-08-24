# CTGJWTService

`CTG\Userbase\Services\CTGJWTService`

Issues and verifies the HS256 access and challenge tokens. The signing
and signature-checking is delegated to `firebase/php-jwt`; the claim
policy — which claims exist, in what order they are checked, and which
error each failure reports — belongs to this class. The engine's own
clock and leeway are neutralized on every decode and restored afterwards,
so time comparisons happen here, against the bound `Clock`, and nowhere
else.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| RESERVED_CLAIMS | `['iss','aud','sub','permissions','scoped_permissions','group_ids','scope','iat','exp','jti']` | The ten claims every token carries; `verify` requires all ten and `issue` refuses them in `extra_claims` |
| GRANT_KEYS | `['permissions','scoped_permissions','group_ids']` | The three list claims `issue` requires in its grants argument |
| SCOPES | `['full', 'mfa_pending']` | The only two scope values |
| ENGINE_LEEWAY | `PHP_INT_MAX >> 1` | The leeway forced on the engine so its own `exp`/`nbf`/`iat` comparisons can never fire |
| ALGORITHM | `'HS256'` | The one accepted algorithm |
| KEY_FLOOR | `32` | The minimum keyring secret length, in octets |

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _algorithm | STRING | Always `HS256` |
| _keyring | {STRING: STRING} | Key id to secret; every key in it verifies, one of them signs |
| _activeKeyId | STRING | The keyring entry used for signing |
| _issuer | STRING | The `iss` claim minted and pinned |
| _audience | STRING | The `aud` claim minted and pinned |
| _leeway | INT | Clock-skew tolerance in seconds, default 30 |
| _clock | clock | The only time source |
| _random | randomSource | Draws the sixteen octets behind every `jti` |

## Methods

### CONSTRUCTOR :: {algorithm:STRING, keyring:ARRAY&lt;STRING,STRING&gt;, active_key_id:STRING, issuer:STRING, audience:STRING, leeway_seconds:INT, clock:clock, random:randomSource} -> ctgJWTService

Validates eagerly. The algorithm, the keyring shape, every secret's
length, and the active key id are `SIGNING_KEY_INVALID`; the issuer,
audience, leeway and the two bindings are `INVALID_ARGUMENT`.
`algorithm` defaults to `HS256` and `leeway_seconds` to 30.

```php
$jwt = new CTGJWTService([
    'algorithm'      => 'HS256',
    'keyring'        => ['v1' => $secret],
    'active_key_id'  => 'v1',
    'issuer'         => 'ctg-userbase',
    'audience'       => 'ctg-userbase-api',
    'leeway_seconds' => 30,
    'clock'          => $clock,
    'random'         => $random,
]);
```

### ctgJWTService.issue :: STRING, GRANTS, STRING, INT, ?ARRAY -> {token:STRING, claims:ARRAY}

Signs a token for one subject. All three `GRANT_KEYS` must be present in
`$grants` or `INVALID_ARGUMENT` is thrown before anything is signed; an
empty subject and a non-positive TTL are also `INVALID_ARGUMENT`, and a
scope outside `SCOPES` is `TOKEN_SCOPE_INVALID`. `$extraClaims` may not
carry a reserved claim. The service does not resolve roles, does not read
groups, and does not enforce the two permission lists' disjointness —
that is [CTGPermissionService](CTGPermissionService.md)'s work. Returns
the encoded token alongside the exact claim map that was signed.

```php
$issued = $jwt->issue('u1', [
    'permissions'        => ['profile:read'],
    'scoped_permissions' => [],
    'group_ids'          => [],
], 'full', 900);

$issued['claims']['exp'];   // iat + 900
```

### ctgJWTService.verify :: STRING, ?STRING -> ARRAY

Verifies a token in the design doc's ordered steps: header shape, then
algorithm, then key selection, then signature, then the presence of all
ten reserved claims, then issuer, then audience, then expiry and
not-yet-valid against the bound clock, then scope. Each step throws its
own type — `TOKEN_MALFORMED`, `TOKEN_ALGORITHM_MISMATCH`,
`TOKEN_KEY_UNKNOWN`, `TOKEN_SIGNATURE_INVALID`, `TOKEN_CLAIM_MISSING`,
`TOKEN_ISSUER_INVALID`, `TOKEN_AUDIENCE_INVALID`, `TOKEN_EXPIRED`,
`TOKEN_NOT_YET_VALID`, `TOKEN_SCOPE_INVALID`. A `NULL` required scope
skips the last check only. Returns the claim array.

```php
$claims = $jwt->verify($token, 'full');
$claims['sub'];           // 'u1'
$claims['permissions'];   // ['profile:read']
```

### ctgJWTService.activeKeyId :: VOID -> STRING

The key id used for signing. Rotation adds a key to the keyring and names
it active while the previous one stays present for verification, so
tokens signed under the old key keep verifying until they expire.

```php
$jwt->activeKeyId();   // 'v1'
```

### CTGJWTService.init :: ARRAY -> ctgJWTService

Static factory over the same configuration map as the constructor.

```php
$jwt = CTGJWTService::init($config);
```

## Notes

The `GRANTS` shape in the signatures above is
`{permissions:[STRING], scoped_permissions:[STRING], group_ids:[INT]}` —
what [`CTGPermissionService::resolveGrants`](CTGPermissionService.md)
returns. The three list claims are always present on a token, empty lists
included; `verify` requires them, so an absent one is
`TOKEN_CLAIM_MISSING` rather than a silently ungranted caller.

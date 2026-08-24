# CTGUserbaseError

`CTG\Userbase\CTGUserbaseError`

Typed error for every failure this library reports. Extends
`\Exception`, carrying the design doc's type name, its integer code, and
an optional details map. The codes are the contract and are never
renumbered. An unrecognized name or code passed to the constructor
throws `\InvalidArgumentException` — PHP's native argument error, raised
immediately.

### Properties

| Property | Type | Description |
|----------|------|-------------|
| type | STRING | The error's type name, e.g. `TOKEN_EXPIRED` |
| msg | STRING | The message; defaults to the type name when none is supplied |
| data | ?ARRAY | The details map, or `NULL`. Reaches the wire only when `expose_error_details` is on |

All three are `readonly`. The integer code is passed up to `\Exception`
and read back with `getCode()`.

### Error Codes

The **Wire type** column names what
[`CTGUserbaseHTTP::toHTTPError`](Endpoints.md) puts in the envelope's
`type` field when it differs from the thrown type. It differs for exactly
one entry: `SESSION_NOT_OWNED` is mapped to 404 so a caller cannot tell
someone else's session from one that does not exist, and reporting the
precise type would give that away in the same response. The thrown error
keeps its own type — the collapse happens at the emission boundary and
nowhere earlier.

| Code | Type | Wire type | Description |
|------|------|-----------|-------------|
| 1000 | TOKEN_MALFORMED | | Token is not three base64url segments, or the header will not decode |
| 1001 | TOKEN_SIGNATURE_INVALID | | Signature does not verify under the named key |
| 1002 | TOKEN_ALGORITHM_MISMATCH | | Header `alg` is not `HS256` |
| 1003 | TOKEN_KEY_UNKNOWN | | Header `kid` names no keyring entry |
| 1004 | TOKEN_CLAIM_MISSING | | One of the ten reserved claims is absent |
| 1005 | TOKEN_ISSUER_INVALID | | `iss` does not match the configured issuer |
| 1006 | TOKEN_AUDIENCE_INVALID | | `aud` does not match the configured audience |
| 1007 | TOKEN_EXPIRED | | `exp` plus leeway is in the past |
| 1008 | TOKEN_NOT_YET_VALID | | `iat` minus leeway is in the future |
| 1009 | TOKEN_SCOPE_INVALID | | `scope` is not the required scope, or is not one of `full` / `mfa_pending` |
| 1010 | SIGNING_KEY_INVALID | | Keyring, algorithm or active key id is unusable — a configuration fault |
| 2000 | TOTP_CODE_INVALID | | Wrong digit count, or no match in the accepted window |
| 2001 | TOTP_CODE_REPLAYED | | A code from a step at or below the user's last accepted step |
| 2002 | TOTP_NOT_ENABLED | | The operation requires MFA and the account has none |
| 2003 | TOTP_ALREADY_ENABLED | | Enrollment attempted on an account that already has MFA |
| 2004 | TOTP_SETUP_NOT_STARTED | | `confirmMFA` with no staged secret |
| 2005 | RECOVERY_CODE_INVALID | | The submitted code was never issued to this user |
| 2006 | RECOVERY_CODE_ALREADY_USED | | The code was issued and has already been spent |
| 2007 | MFA_REQUIRED | | A second factor is required and none was supplied |
| 2008 | MFA_TOKEN_CONSUMED | | The challenge token has already been spent |
| 2009 | MFA_ATTEMPTS_EXCEEDED | | `mfa_max_failures` reached; the challenge is burned |
| 3000 | REFRESH_TOKEN_UNKNOWN | | No record carries the presented token's hash |
| 3001 | REFRESH_TOKEN_EXPIRED | | The record's `expires_at` has passed |
| 3002 | REFRESH_TOKEN_REUSED | | An already-revoked token was presented; the whole chain is revoked |
| 3003 | RESET_TOKEN_UNKNOWN | | No `password_reset` record carries the token's hash |
| 3004 | RESET_TOKEN_EXPIRED | | The reset token's window has closed |
| 3005 | RESET_TOKEN_USED | | The reset token has already been spent |
| 3006 | VERIFICATION_TOKEN_INVALID | | An email-purpose token is unknown or already spent |
| 3007 | VERIFICATION_TOKEN_EXPIRED | | An email-purpose token's window has closed |
| 3008 | SESSION_NOT_FOUND | | No refresh record carries the submitted session id |
| 3009 | SESSION_NOT_OWNED | SESSION_NOT_FOUND | The record exists and belongs to another account |
| 4000 | INVALID_CREDENTIALS | | Email or password wrong; also a wrong console setup secret |
| 4001 | ACCOUNT_LOCKED | | Status is `locked`, or the account resolves to no roles at all |
| 4002 | ACCOUNT_PENDING | | Status is `pending` — login's distinct answer for an unverified address |
| 4003 | EMAIL_INVALID | | The address fails the normalization and validation rule |
| 4004 | PASSWORD_TOO_SHORT | | Shorter than `password_min_length` |
| 4005 | PASSWORD_TOO_LONG | | Longer than `password_max_length` |
| 4006 | PASSWORD_POLICY_VIOLATION | | A configured composition rule is unmet |
| 4007 | EMAIL_ALREADY_IN_USE | | The target address is held by another account |
| 4008 | USER_NOT_FOUND | | No user record for the supplied identifier |
| 4009 | INVALID_ARGUMENT | | Malformed input, an unbound binding, or a forbidden field |
| 4010 | EMAIL_CHANGE_NOT_PENDING | | The confirmation does not match a pending address |
| 5000 | TOO_MANY_ATTEMPTS | | The attempt-delay policy refused; `data` carries `retry_after` |
| 6000 | PERMISSION_DENIED | | The actor's grants do not authorize the operation |
| 6001 | ROLE_NOT_FOUND | | No stored role carries the name |
| 6002 | ROLE_ALREADY_EXISTS | | A role of that name is already stored |
| 6003 | ROLE_RESERVED | | `admin` and `user` cannot be created, updated or deleted |
| 6004 | ADMIN_EXISTS | | Some user already holds `admin`; the bootstrap is closed |
| 6005 | PERMISSION_NOT_FOUND | | No registered permission carries the name |
| 6006 | PERMISSION_RESERVED | | One of the twenty-two reserved permissions cannot be edited |
| 6007 | PERMISSION_ALREADY_EXISTS | | The name is registered, or is reserved |
| 6008 | GROUP_NOT_FOUND | | No group carries the id |
| 6009 | GROUP_ALREADY_EXISTS | | A group of that name is already stored |

`PASSWORD_BREACHED`, `REFRESH_TOKEN_REVOKED` and `GROUP_NAME_INVALID` are
deliberately absent from `TYPES` and must not be added.

## Methods

### CONSTRUCTOR :: STRING|INT, ?STRING, ?ARRAY -> ctgUserbaseError

Builds an error from either the type name or the integer code — whichever
is supplied, the other half is recovered by `lookup` — and passes the
integer code up to `\Exception`. `$msg` defaults to the type name.
`$data` is the details map; the envelope key stays `details` and is set
by `toHTTPError`. An unrecognized name or code throws
`\InvalidArgumentException`.

```php
throw new CTGUserbaseError('TOO_MANY_ATTEMPTS', null, ['retry_after' => 840]);
```

### CTGUserbaseError.init :: STRING|INT, ?STRING, ?ARRAY -> ctgUserbaseError

Static factory. Identical to the constructor.

```php
$error = CTGUserbaseError::init(4009, 'actor is required');
```

### CTGUserbaseError.lookup :: STRING|INT -> INT|STRING|NULL

Bidirectional lookup over `TYPES`: a name in returns its code, a code in
returns its name, and an unrecognized key returns `NULL`. Never throws.

```php
CTGUserbaseError::lookup('TOKEN_EXPIRED');   // 1007
CTGUserbaseError::lookup(1007);              // 'TOKEN_EXPIRED'
CTGUserbaseError::lookup('NOT_A_TYPE');      // null
```

## Catching

Every operation in [CTGAuthOps](CTGAuthOps.md) and
[CTGAdminOps](CTGAdminOps.md) throws this type and nothing else for
expected failures; a storage fault surfaces as the storage layer's own
`CTGDBError`, untranslated. Application code discriminates on `type`:

```php
try {
    $auth->login($input);
} catch (CTGUserbaseError $e) {
    if ($e->type === 'MFA_REQUIRED') {
        // prompt for the second factor
    }
}
```

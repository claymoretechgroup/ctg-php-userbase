# CTGTOTPService

`CTG\Userbase\Services\CTGTOTPService`

Generates TOTP secrets, renders provisioning URIs, and verifies submitted
codes. The RFC 6238 derivation is delegated to `spomky-labs/otphp`; the
window policy, the replay rule and the URI's exact parameter set belong
to this class. A fresh engine is built per call and `at()` is always given
an explicit timestamp drawn from the bound `Clock`, so the engine's own
notion of time is never consulted.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| DIGITS | `[6, 7, 8]` | Accepted code lengths |
| ALGORITHMS | `['SHA1', 'SHA256', 'SHA512']` | Accepted HMAC algorithms |
| SECRET_BYTES | `20` | Raw octets behind every generated secret |

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _digits | INT | Code length, default 6 |
| _period | INT | Time step in seconds, default 30 |
| _algorithm | STRING | HMAC algorithm, default `SHA1` |
| _window | INT | Steps accepted either side of the current one, default 1 |
| _issuerLabel | STRING | The issuer shown by the authenticator app |
| _clock | clock | The only time source |
| _random | randomSource | Draws the twenty secret octets |
| _base32 | ctgBase32Codec | Renders the secret per RFC 4648 §6 |

## Methods

### CONSTRUCTOR :: {totp_digits:INT, totp_period:INT, totp_algorithm:STRING, totp_window:INT, totp_issuer_label:STRING, clock:clock, random:randomSource, base32:ctgBase32Codec} -> ctgTOTPService

Validates eagerly; every violation is `INVALID_ARGUMENT` at construction.
Only `totp_issuer_label` and the three bindings are required — the rest
fall back to the defaults above. `base32` is injected like every other
`Util` citizen and is never constructed in here.

```php
$totp = new CTGTOTPService([
    'totp_issuer_label' => 'Acme',
    'clock'             => $clock,
    'random'            => $random,
    'base32'            => $base32,
]);
```

### ctgTOTPService.generateSecret :: VOID -> STRING

Twenty raw octets from the bound random source, rendered as uppercase
unpadded base32 — thirty-two characters.

```php
$secret = $totp->generateSecret();
// 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
```

### ctgTOTPService.provisioningURI :: STRING, STRING -> STRING

The `otpauth://` URI an authenticator app scans, built here rather than
by the engine — which omits parameters equal to its own defaults, so two
deployments with different periods would produce indistinguishable URIs.
Both label components are `rawurlencode`d and all five parameters are
always present.

```php
$totp->provisioningURI($secret, 'ada@example.com');
// otpauth://totp/Acme:ada%40example.com?secret=...&issuer=Acme&algorithm=SHA1&digits=6&period=30
```

### ctgTOTPService.verify :: STRING, STRING, ?INT -> {valid:BOOL, time_step:INT}

Strips whitespace, requires exactly `_digits` decimal digits, then walks
the window from `current - window` to `current + window` comparing with
`hash_equals`. Failure **throws**: a bad format or no match is
`TOTP_CODE_INVALID`, and a match at a step at or below
`$lastAcceptedStep` is `TOTP_CODE_REPLAYED`. On success it returns the
step that matched, which the caller stores as the user's
`totp_last_step` — that stored value is what makes the replay check work
on the next submission.

```php
$result = $totp->verify($secret, '123456', $user['totp_last_step']);
$result['time_step'];   // store this back onto the user
```

### CTGTOTPService.init :: ARRAY -> ctgTOTPService

Static factory over the same configuration map as the constructor.

```php
$totp = CTGTOTPService::init($config);
```

## Notes

The secret is held encrypted at rest — `totp_secret_enc` on the user
record is what a [SecretCipher](CTGSodiumSecretCipher.md) produced, and
the flows decrypt it immediately before calling `verify`. This class
never touches storage and never sees a user record; it is handed a
plaintext secret and a code. Enrollment, confirmation and the recovery
codes that come with it are [CTGAuthOps](CTGAuthOps.md)'s work.

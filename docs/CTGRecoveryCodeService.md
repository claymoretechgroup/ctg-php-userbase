# CTGRecoveryCodeService

`CTG\Userbase\Services\CTGRecoveryCodeService`

Generates the single-use recovery codes handed out at MFA enrollment and
redeems them when a second factor is presented as a recovery code rather
than a TOTP code. Codes are stored only as digests of their normalized
form, so a stored set can never be read back out.

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _count | INT | Codes generated per set, default 10 |
| _bytes | INT | Random octets per code, default 8 — floor 4 |
| _recoveryCodes | recoveryCodeStorage | Where the digests live |
| _clock | clock | Stamps redemption |
| _random | randomSource | Draws each code's octets |

## Methods

### CONSTRUCTOR :: {recovery_code_count:INT, recovery_code_bytes:INT, recovery_codes:recoveryCodeStorage, clock:clock, random:randomSource} -> ctgRecoveryCodeService

Validates eagerly; every violation is `INVALID_ARGUMENT` at construction.
The two scalars are optional.

```php
$recovery = new CTGRecoveryCodeService([
    'recovery_codes' => $recoveryCodes,
    'clock'          => $clock,
    'random'         => $random,
]);
```

### ctgRecoveryCodeService.generate :: VOID -> {codes:[STRING], hashes:[STRING]}

Produces `_count` codes: each is `_bytes` random octets rendered as hex
and split in half by a single hyphen. Returns the plaintext codes in
generation order alongside their stored hashes in the same order — the
caller shows the first list to the user once and hands the second to
`RecoveryCodeStorage::replaceAllForUser`.

```php
$generated = $recovery->generate();
$generated['codes'][0];     // '3f9c1a2b-7d4e5f60'
$recoveryCodes->replaceAllForUser('u1', $generated['hashes']);
```

### ctgRecoveryCodeService.normalize :: STRING -> STRING

Removes every character that is not an ASCII letter or digit, then
lowercases the result. This is what makes a code the user retyped with
different spacing or capitalization still match.

```php
$recovery->normalize('3F9C 1A2B-7D4E5F60');   // '3f9c1a2b7d4e5f60'
```

### ctgRecoveryCodeService.redeem :: STRING, STRING -> ARRAY

Looks the normalized code's digest up for that user and spends it. One
lookup answers both questions, because the storage returns spent records
too: never issued is `RECOVERY_CODE_INVALID`, already spent is
`RECOVERY_CODE_ALREADY_USED`. On success the record is marked used with
the bound clock and returned.

```php
$recovery->redeem('u1', '3f9c1a2b-7d4e5f60');
```

### CTGRecoveryCodeService.init :: ARRAY -> ctgRecoveryCodeService

Static factory over the same configuration map as the constructor.

```php
$recovery = CTGRecoveryCodeService::init($config);
```

## Notes

The stored form is `hash('sha256', normalize($code))`, 64 lowercase hex.
Redemption is only ever reached through
[`CTGAuthOps`](CTGAuthOps.md)'s second-factor path, which also dispatches
the `RECOVERY_CODE_USED` notification carrying how many codes remain —
this class dispatches nothing itself.

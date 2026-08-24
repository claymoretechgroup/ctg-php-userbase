# CTGSystemRandom

`CTG\Userbase\Util\CTGSystemRandom`

The production binding of the [`RandomSource`](Storage.md#randomsource)
contract. Every octet of token material, every recovery code, every `jti`
and every TOTP secret in the library is drawn through this one method,
so a conformance run can make all of them exact by substituting the port.

## Methods

### CONSTRUCTOR :: ARRAY -> ctgSystemRandom

Consumes nothing. The optional config argument exists so the class is
constructed like every other `Util` citizen.

```php
$random = new CTGSystemRandom();
```

### ctgSystemRandom.bytes :: INT -> STRING

Exactly `$count` cryptographically secure random octets as a raw octet
string — `random_bytes()`. A non-positive count is a caller error:
`random_bytes()` raises `\ValueError`, which is left to surface.

```php
bin2hex($random->bytes(16));   // 32 hex characters
```

### CTGSystemRandom.init :: ARRAY -> ctgSystemRandom

Static factory. Takes the same optional config argument.

```php
$random = CTGSystemRandom::init();
```

## Notes

Substitute [`CTGScriptedRandom`](Testing.md#ctgscriptedrandom) in tests:
it returns the next `$count` octets of a prearranged sequence and throws
`\RuntimeException` when that sequence is exhausted, so a case that
under-scripts fails loudly rather than drawing a surprise value.

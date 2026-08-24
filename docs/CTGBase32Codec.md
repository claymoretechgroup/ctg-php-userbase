# CTGBase32Codec

`CTG\Userbase\Util\CTGBase32Codec`

RFC 4648 §6 base32, uppercase and unpadded. It exists because TOTP
secrets are exchanged in that encoding and the library declines to take a
dependency for it — `paragonie/constant_time_encoding` arrives
transitively through `spomky-labs/otphp` and is deliberately not used.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| ALPHABET | `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567` | The RFC 4648 §6 alphabet, uppercase, no padding |

## Methods

### CONSTRUCTOR :: ARRAY -> ctgBase32Codec

Consumes nothing. The optional config argument exists so the class is
constructed like every other `Util` citizen.

```php
$base32 = new CTGBase32Codec();
```

### ctgBase32Codec.encode :: STRING -> STRING

Raw octets to uppercase unpadded base32. The empty string encodes to the
empty string.

```php
$base32->encode('12345678901234567890');
// 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
```

### ctgBase32Codec.decode :: STRING -> STRING

Uppercase unpadded base32 back to raw octets. A character outside
`ALPHABET` throws `INVALID_ARGUMENT`; a trailing partial group is
discarded, as an unpadded encoding requires.

```php
$base32->decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
// '12345678901234567890'
```

### CTGBase32Codec.init :: ARRAY -> ctgBase32Codec

Static factory. Takes the same optional config argument.

```php
$base32 = CTGBase32Codec::init();
```

## Notes

This is the codec [`CTGTOTPService`](CTGTOTPService.md) is bound to; it
is injected there like every other `Util` citizen and never constructed
inside the service.

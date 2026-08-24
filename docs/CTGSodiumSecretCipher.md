# CTGSodiumSecretCipher

`CTG\Userbase\Util\CTGSodiumSecretCipher`

The production binding of the [`SecretCipher`](Storage.md#secretcipher)
contract, over libsodium's authenticated secretbox. It is what keeps TOTP
secrets encrypted at rest: `totp_secret_enc` on a user record is this
class's output, and the flows decrypt it immediately before verifying a
code.

### Properties

| Property | Type | Description |
|----------|------|-------------|
| _key | STRING | 32 raw octets — `SODIUM_CRYPTO_SECRETBOX_KEYBYTES` |
| _random | randomSource | Draws a fresh nonce for every encryption |

## Methods

### CONSTRUCTOR :: {key:STRING, random:randomSource} -> ctgSodiumSecretCipher

The key is the cipher's **own** configuration, not an entry in the shared
library map. It must be exactly 32 raw octets — a deployment holds it
base64-encoded in the environment and decodes it here — and anything else
is `INVALID_ARGUMENT` at construction, as is an unbound `random`.

```php
$cipher = new CTGSodiumSecretCipher([
    'key'    => base64_decode(getenv('USERBASE_SECRETBOX_KEY'), true),
    'random' => $random,
]);
```

### ctgSodiumSecretCipher.encrypt :: STRING -> STRING

Returns the nonce followed by the secretbox, as one raw octet string. A
fresh nonce is drawn per call, so encrypting the same secret twice
produces different ciphertexts.

```php
$stored = $cipher->encrypt($secret);
```

### ctgSodiumSecretCipher.decrypt :: STRING -> STRING

Splits the nonce off and opens the box. A ciphertext too short to carry a
nonce, and an authentication failure, both throw `INVALID_ARGUMENT` —
this method never returns `false`. The flow layer treats a failure here
as an internal error, never as an invalid code.

```php
$secret = $cipher->decrypt($user['totp_secret_enc']);
```

### CTGSodiumSecretCipher.init :: ARRAY -> ctgSodiumSecretCipher

Static factory over the same configuration map as the constructor.

```php
$cipher = CTGSodiumSecretCipher::init(['key' => $key, 'random' => $random]);
```

## Notes

Generate a key with `base64_encode(random_bytes(32))` and hold it outside
the database. Rotating it makes every stored `totp_secret_enc`
undecryptable, which means every enrolled account has to re-enroll — the
[setup guide](guides/setup.md) says what that costs.

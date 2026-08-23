<?php
declare(strict_types=1);

namespace CTG\Userbase\Util;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// Production binding of the SecretCipher port — libsodium secretbox, nonce prefixed to the ciphertext
// NOTE: The key is the cipher's OWN config, not an entry in the library configuration map
class CTGSodiumSecretCipher implements Interfaces\SecretCipher {

    /* Instance Properties */
    private string $_key;
    private Interfaces\RandomSource $_random;

    // CONSTRUCTOR :: {key:STRING, random:randomSource} -> $this
    // NOTE: `key` is 32 raw octets; anything else throws INVALID_ARGUMENT at construction
    public function __construct(array $config) {
        $key = $config['key'] ?? null;
        if (!is_string($key) || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new CTGUserbaseError(
                'INVALID_ARGUMENT',
                'CTGSodiumSecretCipher: key must be ' . SODIUM_CRYPTO_SECRETBOX_KEYBYTES . ' raw octets'
            );
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGSodiumSecretCipher: random is not bound');
        }
        $this->_key    = $key;
        $this->_random = $random;
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING -> STRING
    // Returns the nonce followed by the secretbox
    public function encrypt(string $plaintext): string {
        $nonce = $this->_random->bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return $nonce . sodium_crypto_secretbox($plaintext, $nonce, $this->_key);
    }

    // :: STRING -> STRING
    // NOTE: Throws on an authentication failure — never returns false
    public function decrypt(string $ciphertext): string {
        if (strlen($ciphertext) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGSodiumSecretCipher: ciphertext is too short to carry a nonce');
        }
        $nonce = substr($ciphertext, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $body  = substr($ciphertext, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plain = sodium_crypto_secretbox_open($body, $nonce, $this->_key);
        if ($plain === false) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGSodiumSecretCipher: authentication failed');
        }
        return $plain;
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgSodiumSecretCipher
    public static function init(array $config): static {
        return new static($config);
    }

}

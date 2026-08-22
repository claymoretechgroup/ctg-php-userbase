<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\SecretCipher;

// Conformance double for the SecretCipher port — encrypt and decrypt are the identity function, so TOTP secrets are readable in assertions
class CTGIdentityCipher implements SecretCipher {

    /* Instance Properties */
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: ARRAY -> $this
    // Takes no configuration; the argument exists so every Testing citizen constructs alike
    public function __construct(array $config = []) {
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING -> STRING
    // Returns the plaintext unchanged
    public function encrypt(string $plaintext): string {
        $this->_record('encrypt');
        return $plaintext;
    }

    // :: STRING -> STRING
    // Returns the ciphertext unchanged
    public function decrypt(string $ciphertext): string {
        $this->_record('decrypt');
        return $ciphertext;
    }

    // :: STRING -> INT
    // Returns how many times the named method has been invoked since construction; an unrecorded name is 0
    public function calls(string $method): int {
        return $this->_calls[$method] ?? 0;
    }

    // :: STRING -> $this
    // Arms the named method to throw on its next and every subsequent invocation
    // NOTE: This is how a case reaches the "decrypt failure is an internal error" path
    public function throwOn(string $method): static {
        $this->_throwOn[$method] = true;
        return $this;
    }

    /**
     *
     * Private Methods
     *
     */

    // :: STRING -> VOID
    // Counts the invocation, then throws when the method is armed
    private function _record(string $method): void {
        $this->_calls[$method] = ($this->_calls[$method] ?? 0) + 1;
        if (isset($this->_throwOn[$method])) {
            throw new \RuntimeException(static::class . ": forced failure on {$method}()");
        }
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgIdentityCipher
    public static function init(array $config = []): static {
        return new static($config);
    }

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\PasswordHasher;

// Conformance double for the PasswordHasher port — a readable, deterministic hash and a dummy no password can produce, counting its verify calls
class CTGCountingHasher implements PasswordHasher {

    /* Constants */

    // The prefix every real hash carries; hash(p) is PREFIX . p with no space
    public const PREFIX = 'hash:';

    // NOTE: The space is DELIBERATE and must not be "fixed" — hash() never emits one, so no password p can hash to this string.
    //       Removing it would make the dummy equal hash('dummy'), and the password "dummy" would then verify against a
    //       non-existent account, turning the anti-enumeration mechanism into an authentication bypass inside the suite.
    public const DUMMY = 'hash: dummy';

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
    // Returns "hash:" . $plaintext
    public function hash(string $plaintext): string {
        $this->_record('hash');
        return self::PREFIX . $plaintext;
    }

    // :: STRING, STRING -> BOOL
    // True when $hash is exactly "hash:" . $plaintext
    public function verify(string $plaintext, string $hash): bool {
        $this->_record('verify');
        return hash_equals(self::PREFIX . $plaintext, $hash);
    }

    // :: VOID -> STRING
    // Returns the fixed dummy hash, identical on every call
    public function dummyHash(): string {
        $this->_record('dummyHash');
        return self::DUMMY;
    }

    // :: VOID -> INT
    // Returns how many times verify() has been called since construction
    public function verifyCalls(): int {
        return $this->calls('verify');
    }

    // :: STRING -> INT
    // Returns how many times the named method has been invoked since construction; an unrecorded name is 0
    public function calls(string $method): int {
        return $this->_calls[$method] ?? 0;
    }

    // :: STRING -> $this
    // Arms the named method to throw on its next and every subsequent invocation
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

    // Static Factory Method :: ARRAY -> ctgCountingHasher
    public static function init(array $config = []): static {
        return new static($config);
    }

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\PasswordHasher;

// Conformance double whose hash() and dummyHash() both emit a parseable algorithm-and-cost prefix, used only by the dummyHash parity case
class CTGParityHasher implements PasswordHasher {

    /* Constants */

    // The algorithm identifier and every cost parameter, shared verbatim by hash() and dummyHash() — parity is a property of construction, not of measurement
    public const ALGORITHM = 'argon2id';
    public const VERSION   = 'v=19';
    public const COST      = 'm=65536,t=4,p=1';
    public const SALT_LENGTH   = 22;
    public const DIGEST_LENGTH = 43;

    // The value dummyHash() hashes — a NUL-prefixed literal, so the dummy is not the hash of any password a case would submit
    private const DUMMY_SOURCE = "\x00ctg-parity-hasher-dummy";

    /* Instance Properties */
    private string $_dummy;
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: ARRAY -> $this
    // Memoizes the dummy hash at construction, so it is stable for the hasher's lifetime and carries the same prefix as any real hash
    public function __construct(array $config = []) {
        $this->_dummy = $this->_encode(self::DUMMY_SOURCE);
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING -> STRING
    // Returns a self-describing hash string in the pinned algorithm-and-cost format
    public function hash(string $plaintext): string {
        $this->_record('hash');
        return $this->_encode($plaintext);
    }

    // :: STRING, STRING -> BOOL
    // True when the encoding of $plaintext is exactly $hash
    public function verify(string $plaintext, string $hash): bool {
        $this->_record('verify');
        return hash_equals($this->_encode($plaintext), $hash);
    }

    // :: VOID -> STRING
    // Returns the memoized dummy hash, identical on every call
    public function dummyHash(): string {
        $this->_record('dummyHash');
        return $this->_dummy;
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

    // :: STRING -> STRING
    // Builds $argon2id$v=19$m=65536,t=4,p=1$<salt>$<digest> with fixed-length salt and digest fields
    // NOTE: Deterministic on purpose — verify() re-derives rather than parsing, and the parity case compares the leading fields
    private function _encode(string $plaintext): string {
        $digest = hash('sha256', $plaintext);
        $salt   = substr(strtr(base64_encode(substr($digest, 0, 16)), '+/', './'), 0, self::SALT_LENGTH);
        return sprintf(
            '$%s$%s$%s$%s$%s',
            self::ALGORITHM, self::VERSION, self::COST,
            str_pad($salt, self::SALT_LENGTH, '.'),
            substr(str_pad($digest, self::DIGEST_LENGTH, '0'), 0, self::DIGEST_LENGTH)
        );
    }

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

    // Static Factory Method :: ARRAY -> ctgParityHasher
    public static function init(array $config = []): static {
        return new static($config);
    }

}

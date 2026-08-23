<?php
declare(strict_types=1);

namespace CTG\Userbase\Util;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// Production binding of the PasswordHasher port — Argon2id where the platform provides it, bcrypt otherwise
// NOTE: The algorithm, its options and the dummy hash are all resolved ONCE at construction and reused for every call
class CTGPasswordHasher implements Interfaces\PasswordHasher {

    /* Instance Properties */
    private string|int $_algo;
    private array $_options;
    private string $_dummy;

    // CONSTRUCTOR :: {random:randomSource, algo?:STRING|INT, options?:ARRAY} -> $this
    // NOTE: Computes the dummy hash once, from 32 octets of the bound random source
    // NOTE: An absent or wrongly typed `random` throws INVALID_ARGUMENT naming the binding
    public function __construct(array $config) {
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGPasswordHasher: random is not bound');
        }
        $this->_algo    = $config['algo'] ?? (defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT);
        $this->_options = $config['options'] ?? [];
        $this->_dummy   = $this->hash(bin2hex($random->bytes(32)));
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING -> STRING
    // NOTE: The plaintext is never trimmed, normalized or case-folded
    public function hash(string $plaintext): string {
        return password_hash($plaintext, $this->_algo, $this->_options);
    }

    // :: STRING, STRING -> BOOL
    public function verify(string $plaintext, string $hash): bool {
        return password_verify($plaintext, $hash);
    }

    // :: VOID -> STRING
    // The memoized dummy — stable for this hasher's lifetime, carrying the same algorithm and cost fields as any real hash
    public function dummyHash(): string {
        return $this->_dummy;
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgPasswordHasher
    public static function init(array $config): static {
        return new static($config);
    }

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Memory-hard password hashing, verification, and the fixed dummy hash the anti-enumeration login path verifies against
interface PasswordHasher {

    // :: STRING -> STRING
    // Produces a self-describing hash string using a memory-hard password KDF
    public function hash(string $plaintext): string;

    // :: STRING, STRING -> BOOL
    // Compares a plaintext against a hash without leaking content through timing
    public function verify(string $plaintext, string $hash): bool;

    // :: VOID -> STRING
    // Returns a fixed, valid, well-formed hash of a value no user can hold
    // NOTE: Stable for the lifetime of the bound hasher, and carries the same algorithm and cost parameters as hash()
    public function dummyHash(): string;

}

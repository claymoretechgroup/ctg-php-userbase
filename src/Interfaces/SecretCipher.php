<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Authenticated symmetric encryption for TOTP secrets at rest
interface SecretCipher {

    // :: STRING -> STRING
    // Encrypts a plaintext secret, returning a raw octet string
    public function encrypt(string $plaintext): string;

    // :: STRING -> STRING
    // Decrypts a ciphertext
    // NOTE: Throws on an authentication failure; the flow layer treats that as an internal error, never as an invalid code
    public function decrypt(string $ciphertext): string;

}

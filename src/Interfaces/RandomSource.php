<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// The single substitutable source of every octet of token material, recovery code, JTI and TOTP secret
interface RandomSource {

    // :: INT -> STRING
    // Returns exactly $count cryptographically secure random octets as a raw octet string
    public function bytes(int $count): string;

}

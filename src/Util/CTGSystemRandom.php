<?php
declare(strict_types=1);

namespace CTG\Userbase\Util;

use CTG\Userbase\Interfaces;

// Production binding of the RandomSource port — the platform CSPRNG, read through random_bytes()
class CTGSystemRandom implements Interfaces\RandomSource {

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes nothing; the config argument exists so the class is constructed like every other Util citizen
    public function __construct(array $config = []) {
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: INT -> STRING
    // Returns exactly $count cryptographically secure random octets as a raw octet string
    // NOTE: A non-positive count is a caller error — random_bytes() raises \ValueError, which is left to surface
    public function bytes(int $count): string {
        return random_bytes($count);
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgSystemRandom
    public static function init(array $config = []): static {
        return new static($config);
    }

}

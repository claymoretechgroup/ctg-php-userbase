<?php
declare(strict_types=1);

namespace CTG\Userbase\Util;

use CTG\Userbase\Interfaces;

// Production binding of the Clock port — the wall clock, read through time()
// NOTE: Instantiable and passed in by the caller; no service ever constructs one for itself
class CTGSystemClock implements Interfaces\Clock {

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes nothing; the config argument exists so the class is constructed like every other Util citizen
    public function __construct(array $config = []) {
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: VOID -> INT
    // Returns the current time in whole seconds since the epoch
    public function now(): int {
        return time();
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgSystemClock
    public static function init(array $config = []): static {
        return new static($config);
    }

}

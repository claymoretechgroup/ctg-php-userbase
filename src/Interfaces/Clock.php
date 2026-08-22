<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// The single substitutable time source every comparison in the library derives from
interface Clock {

    // :: VOID -> INT
    // Returns the current time in whole seconds since the epoch
    public function now(): int;

}

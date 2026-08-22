<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\Clock;

// Conformance double for the Clock port — now() returns a value the case sets and does not advance unless the case advances it
class CTGFixedClock implements Clock {

    /* Instance Properties */
    private int $_now;
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {now?:INT} -> $this
    // Builds a clock pinned at the configured instant, defaulting to 0
    public function __construct(array $config = []) {
        $this->_now = (int) ($config['now'] ?? 0);
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: VOID -> INT
    // Returns the pinned instant
    public function now(): int {
        $this->_record('now');
        return $this->_now;
    }

    // :: INT -> $this
    // Pins the clock at a new instant
    public function set(int $now): static {
        $this->_now = $now;
        return $this;
    }

    // :: INT -> $this
    // Moves the clock forward (or backward, for a negative argument) by the given number of seconds
    public function advance(int $seconds): static {
        $this->_now += $seconds;
        return $this;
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
    // Counts the invocation, then throws when the method is armed — an armed call still happened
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

    // Static Factory Method :: {now?:INT} -> ctgFixedClock
    public static function init(array $config = []): static {
        return new static($config);
    }

}

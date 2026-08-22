<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\RandomSource;

// Conformance double for the RandomSource port — bytes(n) returns the next n octets of a prearranged sequence, so every token value is exact and assertable
class CTGScriptedRandom implements RandomSource {

    /* Instance Properties */
    private string $_octets;
    private int $_offset = 0;
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {octets?:STRING} -> $this
    // Builds a source over the supplied raw octet string, defaulting to an empty script
    public function __construct(array $config = []) {
        $this->_octets = (string) ($config['octets'] ?? '');
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: INT -> STRING
    // Returns the next $count octets of the script and advances the cursor
    // NOTE: Throws \RuntimeException when the script is exhausted — a case that under-scripts fails loudly rather than drawing a surprise value
    public function bytes(int $count): string {
        $this->_record('bytes');
        if ($count < 0) {
            throw new \RuntimeException(static::class . ': bytes() requires a non-negative count');
        }
        if ($this->_offset + $count > strlen($this->_octets)) {
            throw new \RuntimeException(sprintf(
                '%s: script exhausted — %d octets requested at offset %d of %d',
                static::class, $count, $this->_offset, strlen($this->_octets)
            ));
        }
        $out = substr($this->_octets, $this->_offset, $count);
        $this->_offset += $count;
        return $out;
    }

    // :: STRING -> $this
    // Replaces the scripted sequence and rewinds the cursor to its start
    public function script(string $octets): static {
        $this->_octets = $octets;
        $this->_offset = 0;
        return $this;
    }

    // :: VOID -> INT
    // Returns how many octets of the script have been drawn
    public function consumed(): int {
        return $this->_offset;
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

    // Static Factory Method :: {octets?:STRING} -> ctgScriptedRandom
    public static function init(array $config = []): static {
        return new static($config);
    }

}

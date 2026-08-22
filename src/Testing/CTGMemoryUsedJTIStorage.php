<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\UsedJTIStorage;

// Conformance double for the UsedJTIStorage port — the single-use JTI ledger as a map keyed by the JTI itself
class CTGMemoryUsedJTIStorage implements UsedJTIStorage {

    /* Constants */
    public const FIELD_DEFAULTS = [
        'jti' => '', 'purpose' => '', 'user_id' => '',
        'failure_count' => 0, 'consumed_at' => null, 'expires_at' => 0,
    ];

    /* Instance Properties */
    private array $_records = [];   // jti => record
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {records?:[ARRAY]} -> $this
    public function __construct(array $config = []) {
        foreach ($config['records'] ?? [] as $record) {
            $this->insert($record);
        }
        $this->_calls = [];
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING -> ARRAY|NULL
    public function find(string $jti): ?array {
        $this->_record('find');
        return $this->_records[$jti] ?? null;
    }

    // :: ARRAY -> VOID
    public function insert(array $record): void {
        $this->_record('insert');
        $stored = array_merge(self::FIELD_DEFAULTS, $record);
        $this->_records[(string) $stored['jti']] = $stored;
    }

    // :: STRING, INT -> VOID
    public function markConsumed(string $jti, int $at): void {
        $this->_record('markConsumed');
        if (!isset($this->_records[$jti])) {
            return;
        }
        $this->_records[$jti]['consumed_at'] = $at;
    }

    // :: STRING -> INT
    // Returns the new failure count
    public function incrementFailure(string $jti): int {
        $this->_record('incrementFailure');
        if (!isset($this->_records[$jti])) {
            return 0;
        }
        return ++$this->_records[$jti]['failure_count'];
    }

    // :: STRING -> INT
    public function calls(string $method): int {
        return $this->_calls[$method] ?? 0;
    }

    // :: STRING -> $this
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

    // Static Factory Method :: {records?:[ARRAY]} -> ctgMemoryUsedJTIStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

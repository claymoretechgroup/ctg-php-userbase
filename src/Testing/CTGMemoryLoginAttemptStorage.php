<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\LoginAttemptStorage;

// Conformance double for the LoginAttemptStorage port — the attempt ledger as an append-only list
class CTGMemoryLoginAttemptStorage implements LoginAttemptStorage {

    /* Instance Properties */
    private array $_attempts = [];   // append-only list of {identifier, ip, success, created_at}
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {records?:[ARRAY]} -> $this
    public function __construct(array $config = []) {
        foreach ($config['records'] ?? [] as $attempt) {
            $this->record(
                (string) $attempt['identifier'],
                $attempt['ip'] ?? null,
                (bool) $attempt['success'],
                (int) $attempt['created_at']
            );
        }
        $this->_calls = [];
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING, ?STRING, BOOL, INT -> VOID
    public function record(string $identifier, ?string $ip, bool $success, int $at): void {
        $this->_record('record');
        $this->_attempts[] = [
            'identifier' => $identifier, 'ip' => $ip,
            'success' => $success, 'created_at' => $at,
        ];
    }

    // :: STRING, INT -> INT
    // Failures at or after $since, counting only attempts more recent than the identifier's most recent success
    // NOTE: A successful attempt therefore resets the count
    public function countFailuresSince(string $identifier, int $since): int {
        $this->_record('countFailuresSince');
        $lastSuccess = null;
        foreach ($this->_attempts as $attempt) {
            if ($attempt['identifier'] === $identifier && $attempt['success']) {
                $lastSuccess = $lastSuccess === null
                    ? $attempt['created_at']
                    : max($lastSuccess, $attempt['created_at']);
            }
        }
        $count = 0;
        foreach ($this->_attempts as $attempt) {
            if ($attempt['identifier'] !== $identifier || $attempt['success'] || $attempt['created_at'] < $since) {
                continue;
            }
            if ($lastSuccess !== null && $attempt['created_at'] <= $lastSuccess) {
                continue;
            }
            $count++;
        }
        return $count;
    }

    // :: STRING -> INT|NULL
    public function lastAttemptAt(string $identifier): ?int {
        $this->_record('lastAttemptAt');
        $last = null;
        foreach ($this->_attempts as $attempt) {
            if ($attempt['identifier'] !== $identifier) {
                continue;
            }
            $last = $last === null ? $attempt['created_at'] : max($last, $attempt['created_at']);
        }
        return $last;
    }

    // :: VOID -> [{identifier:STRING, ip:?STRING, success:BOOL, created_at:INT}]
    // Every attempt recorded since construction, in call order
    public function attempts(): array {
        return $this->_attempts;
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

    // Static Factory Method :: {records?:[ARRAY]} -> ctgMemoryLoginAttemptStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

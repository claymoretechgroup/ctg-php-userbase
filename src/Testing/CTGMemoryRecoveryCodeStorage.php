<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\RecoveryCodeStorage;

// Conformance double for the RecoveryCodeStorage port — recovery codes in a map, whose findByHash returns spent records so redeem can tell "never issued" from "already used" in ONE lookup
class CTGMemoryRecoveryCodeStorage implements RecoveryCodeStorage {

    /* Constants */
    public const FIELD_DEFAULTS = [
        'id' => '', 'user_id' => '', 'code_hash' => '', 'used_at' => null, 'created_at' => 0,
    ];

    /* Instance Properties */
    private array $_records = [];   // id => record
    private int $_sequence = 0;
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {records?:[ARRAY]} -> $this
    public function __construct(array $config = []) {
        foreach ($config['records'] ?? [] as $record) {
            $id = 'rc' . (++$this->_sequence);
            $this->_records[$id] = array_merge(self::FIELD_DEFAULTS, $record, ['id' => $id]);
        }
        $this->_calls = [];
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING, [STRING] -> VOID
    // Deletes every existing code for the user and inserts the supplied hashes, in one logical operation
    public function replaceAllForUser(string $userId, array $codeHashes): void {
        $this->_record('replaceAllForUser');
        foreach ($this->_records as $id => $stored) {
            if ($stored['user_id'] === $userId) {
                unset($this->_records[$id]);
            }
        }
        foreach ($codeHashes as $hash) {
            $id = 'rc' . (++$this->_sequence);
            $this->_records[$id] = array_merge(self::FIELD_DEFAULTS, [
                'id' => $id, 'user_id' => $userId, 'code_hash' => (string) $hash,
            ]);
        }
    }

    // :: STRING, STRING -> ARRAY|NULL
    // NOTE: Returns the record whether or not it has been used — the whole distinction between the two rejection types rests on this
    public function findByHash(string $userId, string $codeHash): ?array {
        $this->_record('findByHash');
        foreach ($this->_records as $stored) {
            if ($stored['user_id'] === $userId && hash_equals($stored['code_hash'], $codeHash)) {
                return $stored;
            }
        }
        return null;
    }

    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void {
        $this->_record('markUsed');
        if (!isset($this->_records[$id])) {
            return;
        }
        $this->_records[$id]['used_at'] = $at;
    }

    // :: STRING -> INT
    public function countUnused(string $userId): int {
        $this->_record('countUnused');
        $count = 0;
        foreach ($this->_records as $stored) {
            if ($stored['user_id'] === $userId && $stored['used_at'] === null) {
                $count++;
            }
        }
        return $count;
    }

    // :: STRING -> INT
    public function deleteAllForUser(string $userId): int {
        $this->_record('deleteAllForUser');
        $deleted = 0;
        foreach ($this->_records as $id => $stored) {
            if ($stored['user_id'] === $userId) {
                unset($this->_records[$id]);
                $deleted++;
            }
        }
        return $deleted;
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

    // Static Factory Method :: {records?:[ARRAY]} -> ctgMemoryRecoveryCodeStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

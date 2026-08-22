<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\OneTimeTokenStorage;

// Conformance double for the OneTimeTokenStorage port — single-use tokens in a map, with lookup scoped by purpose
class CTGMemoryOneTimeTokenStorage implements OneTimeTokenStorage {

    /* Constants */
    public const FIELD_DEFAULTS = [
        'id' => '', 'user_id' => '', 'purpose' => '', 'token_hash' => '',
        'payload' => null, 'expires_at' => 0, 'used_at' => null, 'created_at' => 0,
    ];

    /* Instance Properties */
    private array $_records = [];   // id => record
    private int $_sequence = 0;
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

    // :: ARRAY -> STRING
    public function insert(array $record): string {
        $this->_record('insert');
        $id = (string) ($record['id'] ?? '');
        if ($id === '') {
            $id = 'ott' . (++$this->_sequence);
        }
        $this->_records[$id] = array_merge(self::FIELD_DEFAULTS, $record, ['id' => $id]);
        return $id;
    }

    // :: STRING, STRING -> ARRAY|NULL
    // NOTE: Scoped by purpose — a hash minted for password_reset is invisible to a lookup for email_verify
    public function findByHash(string $purpose, string $tokenHash): ?array {
        $this->_record('findByHash');
        foreach ($this->_records as $stored) {
            if ($stored['purpose'] === $purpose && hash_equals($stored['token_hash'], $tokenHash)) {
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

    // :: STRING, STRING, INT -> INT
    // Marks every not-yet-used token of that user and purpose used; returns how many records this call changed
    public function invalidateAllForUser(string $userId, string $purpose, int $at): int {
        $this->_record('invalidateAllForUser');
        $changed = 0;
        foreach ($this->_records as $id => $stored) {
            if ($stored['user_id'] !== $userId || $stored['purpose'] !== $purpose || $stored['used_at'] !== null) {
                continue;
            }
            $this->_records[$id]['used_at'] = $at;
            $changed++;
        }
        return $changed;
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

    // Static Factory Method :: {records?:[ARRAY]} -> ctgMemoryOneTimeTokenStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

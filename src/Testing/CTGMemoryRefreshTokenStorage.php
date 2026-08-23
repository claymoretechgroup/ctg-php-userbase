<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\RefreshTokenStorage;

// Conformance double for the RefreshTokenStorage port — rotation chains held in a map, with the transitive chain walk the reuse cases assert on
class CTGMemoryRefreshTokenStorage implements RefreshTokenStorage {

    /* Constants */
    public const FIELD_DEFAULTS = [
        'id' => '', 'user_id' => '', 'token_hash' => '', 'expires_at' => 0,
        'revoked_at' => null, 'replaced_by_id' => null, 'parent_id' => null,
        'access_jti' => null, 'user_agent' => null, 'ip' => null,
        'created_at' => 0, 'last_used_at' => null,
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
            $id = 'rt' . (++$this->_sequence);
        }
        $this->_records[$id] = array_merge(self::FIELD_DEFAULTS, $record, ['id' => $id]);
        return $id;
    }

    // :: STRING -> ARRAY|NULL
    public function findByHash(string $tokenHash): ?array {
        $this->_record('findByHash');
        foreach ($this->_records as $stored) {
            if (hash_equals($stored['token_hash'], $tokenHash)) {
                return $stored;
            }
        }
        return null;
    }

    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array {
        $this->_record('findById');
        return $this->_records[$id] ?? null;
    }

    // :: STRING -> ARRAY|NULL
    // The read side of the session identity binding — exact equality over the whole table, with no liveness predicate
    public function findByAccessJTI(string $jti): ?array {
        $this->_record('findByAccessJTI');
        if ($jti === '') {
            return null;
        }
        foreach ($this->_records as $stored) {
            if ($stored['access_jti'] !== null && hash_equals((string) $stored['access_jti'], $jti)) {
                return $stored;
            }
        }
        return null;
    }

    // :: STRING, STRING -> VOID
    // The write side. A re-bind moves the binding forward; binding an id nothing minted is a no-op
    public function bindAccessJTI(string $id, string $jti): void {
        $this->_record('bindAccessJTI');
        if (!isset($this->_records[$id])) {
            return;
        }
        $this->_records[$id]['access_jti'] = $jti;
    }

    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void {
        $this->_record('markUsed');
        if (!isset($this->_records[$id])) {
            return;
        }
        $this->_records[$id]['last_used_at'] = $at;
    }

    // :: STRING, INT, ?STRING -> VOID
    public function revoke(string $id, int $at, ?string $replacedById = null): void {
        $this->_record('revoke');
        if (!isset($this->_records[$id])) {
            return;
        }
        $this->_records[$id]['revoked_at'] = $at;
        if ($replacedById !== null) {
            $this->_records[$id]['replaced_by_id'] = $replacedById;
        }
    }

    // :: STRING, INT -> [ARRAY]
    // Records with revoked_at NULL and expires_at greater than $now, ordered by created_at ascending
    public function listActiveByUser(string $userId, int $now): array {
        $this->_record('listActiveByUser');
        $active = [];
        foreach ($this->_records as $stored) {
            if ($stored['user_id'] === $userId && $stored['revoked_at'] === null && $stored['expires_at'] > $now) {
                $active[] = $stored;
            }
        }
        usort($active, static fn(array $a, array $b): int => [$a['created_at'], $a['id']] <=> [$b['created_at'], $b['id']]);
        return $active;
    }

    // :: STRING, INT -> INT
    // Revokes the whole chain containing $id — the transitive closure over parent_id / replaced_by_id in BOTH directions
    // NOTE: Returns how many records THIS call revoked; already-revoked members are chain members but are not recounted
    public function revokeChain(string $id, int $at): int {
        $this->_record('revokeChain');
        $revoked = 0;
        foreach ($this->_chain($id) as $memberId) {
            if ($this->_records[$memberId]['revoked_at'] === null) {
                $this->_records[$memberId]['revoked_at'] = $at;
                $revoked++;
            }
        }
        return $revoked;
    }

    // :: STRING, INT, ?STRING -> INT
    public function revokeAllForUser(string $userId, int $at, ?string $exceptId = null): int {
        $this->_record('revokeAllForUser');
        $revoked = 0;
        foreach ($this->_records as $id => $stored) {
            if ($stored['user_id'] !== $userId || $id === $exceptId || $stored['revoked_at'] !== null) {
                continue;
            }
            $this->_records[$id]['revoked_at'] = $at;
            $revoked++;
        }
        return $revoked;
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

    // :: STRING -> [STRING]
    // The ids of every record reachable from $id by following parent_id and replaced_by_id in both directions
    private function _chain(string $id): array {
        if (!isset($this->_records[$id])) {
            return [];
        }
        $seen = [$id => true];
        $pending = [$id];
        while ($pending !== []) {
            $current = array_pop($pending);
            $record = $this->_records[$current];
            $neighbours = [];
            foreach (['parent_id', 'replaced_by_id'] as $link) {
                if ($record[$link] !== null) {
                    $neighbours[] = (string) $record[$link];
                }
            }
            foreach ($this->_records as $otherId => $other) {
                if ((string) ($other['parent_id'] ?? '') === $current || (string) ($other['replaced_by_id'] ?? '') === $current) {
                    $neighbours[] = (string) $otherId;
                }
            }
            foreach ($neighbours as $neighbour) {
                if (!isset($seen[$neighbour]) && isset($this->_records[$neighbour])) {
                    $seen[$neighbour] = true;
                    $pending[] = $neighbour;
                }
            }
        }
        return array_keys($seen);
    }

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

    // Static Factory Method :: {records?:[ARRAY]} -> ctgMemoryRefreshTokenStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

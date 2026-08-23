<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the OneTimeTokenStorage port — the single-use email and password tokens
// NOTE: Lookup is keyed by the PAIR (purpose, token_hash) — uq_ott_purpose_hash — so a hash minted for one purpose is invisible to a lookup for another
class CTGMySQLOneTimeTokenStorage implements Interfaces\OneTimeTokenStorage {

    /* Constants */

    // The one-time token record shape, in Data Shapes key order
    public const COLUMNS = ['id', 'user_id', 'purpose', 'token_hash', 'payload', 'expires_at', 'used_at', 'created_at'];

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLOneTimeTokenStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLOneTimeTokenStorage: random is not bound');
        }

        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLOneTimeTokenStorage: clock is not bound');
        }
        $this->_db     = $db;
        $this->_random = $random;
        $this->_clock  = $clock;
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: ARRAY -> STRING
    public function insert(array $record): string {
        $id = (string) ($record['id'] ?? '');
        if ($id === '') {
            $id = bin2hex($this->_random->bytes(16));
        }
        $this->_db->execute(
            'INSERT INTO one_time_tokens (id, user_id, purpose, token_hash, payload, expires_at, used_at, created_at)'
            . ' VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $id,
                (string) ($record['user_id'] ?? ''),
                (string) ($record['purpose'] ?? ''),
                (string) ($record['token_hash'] ?? ''),
                ($record['payload'] ?? null) === null ? null : (string) json_encode($record['payload']),
                (int) ($record['expires_at'] ?? 0),
                ($record['used_at'] ?? null) === null ? null : (int) $record['used_at'],
                (int) ($record['created_at'] ?? 0),
            ]
        );
        return $id;
    }

    // :: STRING, STRING -> ARRAY|NULL
    // NOTE: A spent token is STILL returned — the distinction between "never minted" and "already used" depends on it
    public function findByHash(string $purpose, string $tokenHash): ?array {
        $rows = $this->_db->run(
            'SELECT * FROM one_time_tokens WHERE purpose = ? AND token_hash = ? LIMIT 1',
            [$purpose, $tokenHash]
        );
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: STRING, INT -> INT
    public function markUsed(string $id, int $at): int {
        // The `used_at IS NULL` predicate is what makes single-use TRUE rather than merely likely:
        // the test and the write are one statement, so two callers presenting the same token cannot
        // both observe it unspent and both proceed. The row count is the arbiter, not the read.
        return $this->_db->execute(
            'UPDATE one_time_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL',
            [$at, $id]
        );
    }

    // :: STRING, STRING, INT -> INT
    // Spends every not-yet-used token of that user AND purpose; returns how many records this call changed
    public function invalidateAllForUser(string $userId, string $purpose, int $at): int {
        return $this->_db->execute(
            'UPDATE one_time_tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL',
            [$at, $userId, $purpose]
        );
    }

    /**
     *
     * Private Methods
     *
     */

    // :: ARRAY -> ARRAY
    // The stored row in the Data Shapes shape, every key present and correctly typed
    private function _shape(array $row): array {
        return [
            'id'         => (string) $row['id'],
            'user_id'    => (string) $row['user_id'],
            'purpose'    => (string) $row['purpose'],
            'token_hash' => (string) $row['token_hash'],
            'payload'    => $this->_decodeMap($row['payload']),
            'expires_at' => (int) $row['expires_at'],
            'used_at'    => $row['used_at'] === null ? null : (int) $row['used_at'],
            'created_at' => (int) $row['created_at'],
        ];
    }

    // :: MIXED -> ARRAY|NULL
    // The payload column as a PHP map, or null when the column is null
    private function _decodeMap(mixed $value): ?array {
        if ($value === null || $value === '') {
            return null;
        }
        $decoded = json_decode((string) $value, true);
        return is_array($decoded) ? $decoded : null;
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLOneTimeTokenStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

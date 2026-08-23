<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the UsedJTIStorage port — the single-use JTI ledger behind the MFA challenge token
// NOTE: The jti IS the primary key, so single use is a property of the schema rather than of a check
class CTGMySQLUsedJTIStorage implements Interfaces\UsedJTIStorage {

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    // NOTE: The jti is minted by the caller, so nothing here draws from `random`; it is taken for the uniform construction shape every storage shares
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLUsedJTIStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLUsedJTIStorage: random is not bound');
        }

        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLUsedJTIStorage: clock is not bound');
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

    // :: STRING -> ARRAY|NULL
    public function find(string $jti): ?array {
        $rows = $this->_db->run('SELECT * FROM used_jtis WHERE jti = ? LIMIT 1', [$jti]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: ARRAY -> VOID
    public function insert(array $record): void {
        $this->_db->execute(
            'INSERT INTO used_jtis (jti, purpose, user_id, failure_count, consumed_at, expires_at)'
            . ' VALUES (?, ?, ?, ?, ?, ?)',
            [
                (string) ($record['jti'] ?? ''),
                (string) ($record['purpose'] ?? ''),
                (string) ($record['user_id'] ?? ''),
                (int) ($record['failure_count'] ?? 0),
                ($record['consumed_at'] ?? null) === null ? null : (int) $record['consumed_at'],
                (int) ($record['expires_at'] ?? 0),
            ]
        );
    }

    // :: STRING, INT -> INT
    public function markConsumed(string $jti, int $at): int {
        // The `consumed_at IS NULL` predicate is the whole of the guarantee: one MFA challenge
        // yields one session because exactly one caller can be the one that changes this row.
        return $this->_db->execute(
            'UPDATE used_jtis SET consumed_at = ? WHERE jti = ? AND consumed_at IS NULL',
            [$at, $jti]
        );
    }

    // :: STRING -> INT
    // Returns the NEW failure count, or 0 when the jti is not in the ledger — a failure has nothing to count against until it is recorded
    public function incrementFailure(string $jti): int {
        $changed = $this->_db->execute(
            'UPDATE used_jtis SET failure_count = failure_count + 1 WHERE jti = ?',
            [$jti]
        );
        if ($changed === 0) {
            return 0;
        }
        $rows = $this->_db->run('SELECT failure_count FROM used_jtis WHERE jti = ? LIMIT 1', [$jti]);
        return $rows === [] ? 0 : (int) $rows[0]['failure_count'];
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
            'jti'           => (string) $row['jti'],
            'purpose'       => (string) $row['purpose'],
            'user_id'       => (string) $row['user_id'],
            'failure_count' => (int) $row['failure_count'],
            'consumed_at'   => $row['consumed_at'] === null ? null : (int) $row['consumed_at'],
            'expires_at'    => (int) $row['expires_at'],
        ];
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLUsedJTIStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

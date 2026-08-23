<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the RecoveryCodeStorage port — a user's MFA recovery codes
// NOTE: findByHash carries NO used_at predicate: an unused-only lookup collapses "never issued" and "already spent" into one null
class CTGMySQLRecoveryCodeStorage implements Interfaces\RecoveryCodeStorage {

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRecoveryCodeStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRecoveryCodeStorage: random is not bound');
        }
        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRecoveryCodeStorage: clock is not bound');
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

    // :: STRING, [STRING] -> VOID
    // Deletes every existing code for the user and inserts the supplied hashes in ONE transaction, so a failed issuance leaves the old set standing
    // NOTE: uq_recovery_user_hash is real — two identical hashes in one call is a refused insert, not a silently shorter set
    public function replaceAllForUser(string $userId, array $codeHashes): void {
        $hashes = array_values(array_map(static fn(mixed $one): string => (string) $one, $codeHashes));

        $this->_db->execute('START TRANSACTION');
        try {
            $this->_db->execute('DELETE FROM recovery_codes WHERE user_id = ?', [$userId]);
            if ($hashes !== []) {
                $now    = $this->_clock->now();
                $tuples = implode(', ', array_fill(0, count($hashes), '(?, ?, ?, ?, ?)'));
                $values = [];
                foreach ($hashes as $hash) {
                    $values[] = bin2hex($this->_random->bytes(16));
                    $values[] = $userId;
                    $values[] = $hash;
                    $values[] = null;
                    $values[] = $now;
                }
                $this->_db->execute(
                    "INSERT INTO recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES {$tuples}",
                    $values
                );
            }
            $this->_db->execute('COMMIT');
        } catch (\Throwable $error) {
            $this->_db->execute('ROLLBACK');
            throw $error;
        }
    }

    // :: STRING, STRING -> ARRAY|NULL
    // NOTE: Returns the record whether or not it has been used
    public function findByHash(string $userId, string $codeHash): ?array {
        $rows = $this->_db->run(
            'SELECT * FROM recovery_codes WHERE user_id = ? AND code_hash = ? LIMIT 1',
            [$userId, $codeHash]
        );
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void {
        $this->_db->execute('UPDATE recovery_codes SET used_at = ? WHERE id = ?', [$at, $id]);
    }

    // :: STRING -> INT
    public function countUnused(string $userId): int {
        $rows = $this->_db->run(
            'SELECT COUNT(*) AS unused FROM recovery_codes WHERE user_id = ? AND used_at IS NULL',
            [$userId]
        );
        return (int) $rows[0]['unused'];
    }

    // :: STRING -> INT
    // Removes every code of that user, spent ones included, and returns how many rows it deleted
    public function deleteAllForUser(string $userId): int {
        return $this->_db->execute('DELETE FROM recovery_codes WHERE user_id = ?', [$userId]);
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
            'code_hash'  => (string) $row['code_hash'],
            'used_at'    => $row['used_at'] === null ? null : (int) $row['used_at'],
            'created_at' => (int) $row['created_at'],
        ];
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLRecoveryCodeStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

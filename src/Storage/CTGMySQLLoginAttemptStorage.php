<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the LoginAttemptStorage port — the attempt-delay policy's append-only ledger
class CTGMySQLLoginAttemptStorage implements Interfaces\LoginAttemptStorage {

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    // NOTE: `login_attempts` is AUTO_INCREMENT and mints no identifier here; `random` and `clock` are taken for the uniform construction shape every storage shares
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLLoginAttemptStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLLoginAttemptStorage: random is not bound');
        }

        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLLoginAttemptStorage: clock is not bound');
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

    // :: STRING, ?STRING, BOOL, INT -> VOID
    // NOTE: Append-only — the identical attempt recorded twice is two rows
    public function record(string $identifier, ?string $ip, bool $success, int $at): void {
        $this->_db->execute(
            'INSERT INTO login_attempts (identifier, ip, success, created_at) VALUES (?, ?, ?, ?)',
            [$identifier, $ip, (int) $success, $at]
        );
    }

    // :: STRING, INT -> INT
    // Failures at or after $since, counting only attempts STRICTLY more recent than the identifier's last success
    // NOTE: The strict `>` decides the same-second case: a failure recorded in the same whole second as a success is NOT counted
    public function countFailuresSince(string $identifier, int $since): int {
        $rows = $this->_db->run(
            'SELECT COUNT(*) AS failures FROM login_attempts'
            . ' WHERE identifier = ? AND success = 0 AND created_at >= ?'
            . '   AND created_at > COALESCE('
            . '       (SELECT MAX(created_at) FROM login_attempts WHERE identifier = ? AND success = 1), 0)',
            [$identifier, $since, $identifier]
        );
        return (int) $rows[0]['failures'];
    }

    // :: STRING -> INT|NULL
    // The most recent attempt of that identifier, successful or not
    public function lastAttemptAt(string $identifier): ?int {
        $rows = $this->_db->run(
            'SELECT MAX(created_at) AS last FROM login_attempts WHERE identifier = ?',
            [$identifier]
        );
        return $rows[0]['last'] === null ? null : (int) $rows[0]['last'];
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLLoginAttemptStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

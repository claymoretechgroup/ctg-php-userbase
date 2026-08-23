<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the RefreshTokenStorage port — rotating refresh tokens and their reuse-detection chains
// NOTE: uq_refresh_parent is what makes two concurrent rotations resolve to one successor; the loser's insert is refused
class CTGMySQLRefreshTokenStorage implements Interfaces\RefreshTokenStorage {

    /* Constants */

    // The refresh token record shape, in Data Shapes key order
    public const COLUMNS = [
        'id', 'user_id', 'token_hash', 'expires_at', 'revoked_at', 'replaced_by_id',
        'parent_id', 'access_jti', 'user_agent', 'ip', 'created_at', 'last_used_at',
    ];

    // The column widths of the two device values, from schema/mysql.sql
    // NOTE: Both arrive from request headers a client controls with no length bound of their own. Under
    //       STRICT_TRANS_TABLES — the MySQL 8.0 default — an over-long value is error 1406, which surfaces as
    //       a CTGDBError and therefore a 500, so a User-Agent longer than 512 octets would make /auth/login,
    //       /auth/mfa/verify and /auth/refresh unusable for the caller sending it. They are DEVICE TELEMETRY,
    //       "opaque — never parsed, resolved or geolocated", so bounding them to the column is lossless in the
    //       only sense this library cares about: the novelty comparison stays exact for every value that fits
    public const USER_AGENT_MAX = 512;
    public const IP_MAX         = 45;

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRefreshTokenStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRefreshTokenStorage: random is not bound');
        }

        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRefreshTokenStorage: clock is not bound');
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
        $record['id'] = $id;

        $values = [];
        foreach (self::COLUMNS as $column) {
            $values[] = $this->_columnValue($column, $record[$column] ?? null);
        }
        $placeholders = implode(', ', array_fill(0, count(self::COLUMNS), '?'));
        $columns      = implode(', ', self::COLUMNS);
        $this->_db->execute("INSERT INTO refresh_tokens ({$columns}) VALUES ({$placeholders})", $values);

        return $id;
    }

    // :: STRING -> ARRAY|NULL
    public function findByHash(string $tokenHash): ?array {
        $rows = $this->_db->run('SELECT * FROM refresh_tokens WHERE token_hash = ? LIMIT 1', [$tokenHash]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array {
        $rows = $this->_db->run('SELECT * FROM refresh_tokens WHERE id = ? LIMIT 1', [$id]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: STRING -> ARRAY|NULL
    // The read side of the session identity binding, driving from idx_refresh_access_jti
    // NOTE: The WHOLE table, with no user_id, revoked_at or expires_at predicate — ownership is sessionOfActor's check, and a revoked
    //       record still answering is correct: the question is which record the token named, not whether that record is live
    public function findByAccessJTI(string $jti): ?array {
        if ($jti === '') {
            return null;
        }
        $rows = $this->_db->run('SELECT * FROM refresh_tokens WHERE access_jti = ? LIMIT 1', [$jti]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: STRING, STRING -> VOID
    // The write side. Not UNIQUE in the schema, so a re-bind is an ordinary UPDATE rather than a write failure
    public function bindAccessJTI(string $id, string $jti): void {
        $this->_db->execute('UPDATE refresh_tokens SET access_jti = ? WHERE id = ?', [$jti, $id]);
    }

    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void {
        $this->_db->execute('UPDATE refresh_tokens SET last_used_at = ? WHERE id = ?', [$at, $id]);
    }

    // :: STRING, INT, ?STRING -> VOID
    // NOTE: A null $replacedById leaves replaced_by_id alone — a bare revocation is not a rotation
    public function revoke(string $id, int $at, ?string $replacedById = null): void {
        if ($replacedById === null) {
            $this->_db->execute('UPDATE refresh_tokens SET revoked_at = ? WHERE id = ?', [$at, $id]);
            return;
        }
        $this->_db->execute(
            'UPDATE refresh_tokens SET revoked_at = ?, replaced_by_id = ? WHERE id = ?',
            [$at, $replacedById, $id]
        );
    }

    // :: STRING, INT -> [ARRAY]
    // Records with revoked_at NULL and expires_at greater than $now, ordered by created_at ascending
    public function listActiveByUser(string $userId, int $now): array {
        $rows = $this->_db->run(
            'SELECT * FROM refresh_tokens'
            . ' WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?'
            . ' ORDER BY created_at ASC, id ASC',
            [$userId, $now]
        );
        return array_map(fn(array $row): array => $this->_shape($row), $rows);
    }

    // :: STRING, INT -> INT
    // Two statements inside one transaction: the recursive closure over parent_id / replaced_by_id in both directions, then the UPDATE over what it collected
    // NOTE: `revoked_at IS NULL` sits on the UPDATE and NOT on the SELECT — an already-revoked record is a chain member but is not recounted or restamped
    public function revokeChain(string $id, int $at): int {
        $this->_db->execute('START TRANSACTION');
        try {
            $rows = $this->_db->run(
                'WITH RECURSIVE chain (id) AS ('
                . '    SELECT id FROM refresh_tokens WHERE id = ?'
                . '    UNION'
                . '    SELECT r.id'
                . '      FROM chain c'
                . '      JOIN refresh_tokens m ON m.id = c.id'
                . '      JOIN refresh_tokens r'
                . '        ON r.parent_id = c.id'
                . '        OR r.replaced_by_id = c.id'
                . '        OR r.id = m.parent_id'
                . '        OR r.id = m.replaced_by_id'
                . ') SELECT id FROM chain',
                [$id]
            );
            $members = array_map(static fn(array $row): string => (string) $row['id'], $rows);
            if ($members === []) {
                $this->_db->execute('COMMIT');
                return 0;
            }
            $placeholders = implode(', ', array_fill(0, count($members), '?'));
            $revoked = $this->_db->execute(
                "UPDATE refresh_tokens SET revoked_at = ? WHERE id IN ({$placeholders}) AND revoked_at IS NULL",
                array_merge([$at], $members)
            );
            $this->_db->execute('COMMIT');
            return $revoked;
        } catch (\Throwable $error) {
            $this->_db->execute('ROLLBACK');
            throw $error;
        }
    }

    // :: STRING, INT, ?STRING -> INT
    // Returns how many records THIS call revoked; already-revoked ones are not recounted
    public function revokeAllForUser(string $userId, int $at, ?string $exceptId = null): int {
        if ($exceptId === null) {
            return $this->_db->execute(
                'UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL',
                [$at, $userId]
            );
        }
        return $this->_db->execute(
            'UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND id <> ?',
            [$at, $userId, $exceptId]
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
            'id'             => (string) $row['id'],
            'user_id'        => (string) $row['user_id'],
            'token_hash'     => (string) $row['token_hash'],
            'expires_at'     => (int) $row['expires_at'],
            'revoked_at'     => $row['revoked_at'] === null ? null : (int) $row['revoked_at'],
            'replaced_by_id' => $row['replaced_by_id'] === null ? null : (string) $row['replaced_by_id'],
            'parent_id'      => $row['parent_id'] === null ? null : (string) $row['parent_id'],
            'access_jti'     => $row['access_jti'] === null ? null : (string) $row['access_jti'],
            'user_agent'     => $row['user_agent'] === null ? null : (string) $row['user_agent'],
            'ip'             => $row['ip'] === null ? null : (string) $row['ip'],
            'created_at'     => (int) $row['created_at'],
            'last_used_at'   => $row['last_used_at'] === null ? null : (int) $row['last_used_at'],
        ];
    }

    // :: STRING, MIXED -> MIXED
    // The bound value for one column: an INT for the timestamps, the two device values bounded to their column, the value itself otherwise
    private function _columnValue(string $column, mixed $value): mixed {
        return match ($column) {
            'expires_at', 'created_at' => (int) $value,
            'revoked_at', 'last_used_at' => $value === null ? null : (int) $value,
            'user_agent' => $value === null ? null : mb_strcut((string) $value, 0, self::USER_AGENT_MAX),
            'ip'         => $value === null ? null : mb_strcut((string) $value, 0, self::IP_MAX),
            default => $value,
        };
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLRefreshTokenStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

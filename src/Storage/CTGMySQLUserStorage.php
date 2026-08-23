<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the UserStorage port — the `users` row and its `user_group_members` edges, read back as one record
// NOTE: `group_ids` is NOT a column: it is assembled from the junction by a second query, ascending by group_id, and is [] rather than absent
// NOTE: CTGDBError is never translated — a storage failure propagates unchanged, exactly as the spec requires
class CTGMySQLUserStorage implements Interfaces\UserStorage {

    /* Constants */

    // The user record shape, in Data Shapes key order; every key is present on every record this storage returns
    public const FIELDS = [
        'id', 'email', 'password_hash', 'name', 'roles', 'group_ids', 'status',
        'email_verified_at', 'totp_secret_enc', 'totp_enabled', 'totp_last_step',
        'pending_email', 'created_at', 'updated_at',
    ];

    // The columns of `users`, in schema order — `group_ids` is not among them
    public const COLUMNS = [
        'id', 'email', 'password_hash', 'name', 'roles', 'status',
        'email_verified_at', 'totp_secret_enc', 'totp_enabled', 'totp_last_step',
        'pending_email', 'created_at', 'updated_at',
    ];

    // JSON_SEARCH's escape character — a pipe, which no role name can carry and which no layer reads twice
    // NOTE: MySQL refuses a PLACEHOLDER in that argument (error 1210, "Incorrect arguments to ESCAPE"), so it is a literal in the statement text.
    //       A pipe is what makes that safe: unlike a backslash it means nothing to a SQL string literal under any sql_mode, so there is nothing to read twice.
    public const LIKE_ESCAPE = '|';

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLUserStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLUserStorage: random is not bound');
        }
        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLUserStorage: clock is not bound');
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
    public function findById(string $id): ?array {
        $rows = $this->_db->run('SELECT * FROM users WHERE id = ? LIMIT 1', [$id]);
        return $rows === [] ? null : $this->_shape($rows[0], $this->_memberships([$id]));
    }

    // :: STRING -> ARRAY|NULL
    // NOTE: $email arrives already normalized and is matched exactly — the column collation is binary
    public function findByEmail(string $email): ?array {
        $rows = $this->_db->run('SELECT * FROM users WHERE email = ? LIMIT 1', [$email]);
        if ($rows === []) {
            return null;
        }
        return $this->_shape($rows[0], $this->_memberships([(string) $rows[0]['id']]));
    }

    // :: ARRAY -> STRING
    // Assigns the identifier unless the caller supplied one, and writes the membership edges the record carries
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

        $this->_transaction(function () use ($id, $values, $record): void {
            $placeholders = implode(', ', array_fill(0, count(self::COLUMNS), '?'));
            $columns      = implode(', ', self::COLUMNS);
            $this->_db->execute("INSERT INTO users ({$columns}) VALUES ({$placeholders})", $values);
            if (array_key_exists('group_ids', $record)) {
                $this->_reconcile($id, $this->_normalizeGroupIds($record['group_ids']));
            }
        });

        return $id;
    }

    // :: STRING, ARRAY<STRING,MIXED> -> VOID
    // Partial field map; a `group_ids` key reconciles the junction inside the same transaction
    // NOTE: An id matching no row changes nothing and raises nothing, exactly as an UPDATE matching no row would
    public function update(string $id, array $fields): void {
        $memberships = array_key_exists('group_ids', $fields) ? $this->_normalizeGroupIds($fields['group_ids']) : null;
        unset($fields['group_ids'], $fields['id']);

        $assignments = [];
        $values      = [];
        foreach (self::COLUMNS as $column) {
            if ($column === 'id' || !array_key_exists($column, $fields)) {
                continue;
            }
            $assignments[] = "{$column} = ?";
            $values[]      = $this->_columnValue($column, $fields[$column]);
        }

        if ($assignments === [] && $memberships === null) {
            return;
        }

        $this->_transaction(function () use ($id, $assignments, $values, $memberships): void {
            if ($assignments !== []) {
                $set = implode(', ', $assignments);
                $this->_db->execute("UPDATE users SET {$set} WHERE id = ?", array_merge($values, [$id]));
            }
            if ($memberships !== null) {
                $this->_reconcile($id, $memberships);
            }
        });
    }

    // :: INT, INT -> [ARRAY]
    // Ordered by created_at ascending, then id ascending, so paging is stable
    public function list(int $limit, int $offset): array {
        $rows = $this->_db->run(
            'SELECT * FROM users ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?',
            [$limit, $offset]
        );
        return $this->_page($rows);
    }

    // :: [INT], INT, INT -> [ARRAY]
    // NOTE: An empty $groupIds matches NOTHING and returns [] without issuing a query — `IN ()` is a syntax error
    public function listByGroups(array $groupIds, int $limit, int $offset): array {
        $wanted = $this->_normalizeGroupIds($groupIds);
        if ($wanted === []) {
            return [];
        }
        $placeholders = implode(', ', array_fill(0, count($wanted), '?'));
        $rows = $this->_db->run(
            'SELECT u.* FROM users u'
            . ' WHERE EXISTS (SELECT 1 FROM user_group_members m'
            . "                 WHERE m.user_id = u.id AND m.group_id IN ({$placeholders}))"
            . ' ORDER BY u.created_at ASC, u.id ASC LIMIT ? OFFSET ?',
            array_merge($wanted, [$limit, $offset])
        );
        return $this->_page($rows);
    }

    // :: STRING -> VOID
    // NOTE: fk_members_user removes the user's membership rows with the record
    public function delete(string $id): void {
        $this->_db->execute('DELETE FROM users WHERE id = ?', [$id]);
    }

    // :: STRING -> BOOL
    // NOTE: Exists for bootstrapAdmin alone and must never be used as an authorization check
    public function existsWithRole(string $roleName): bool {
        $rows = $this->_db->run(
            'SELECT 1 AS held FROM users WHERE JSON_CONTAINS(roles, JSON_QUOTE(?)) LIMIT 1',
            [$roleName]
        );
        return $rows !== [];
    }

    // :: STRING -> INT
    // One statement, three bound values and one literal escape character; returns the number of user records changed
    // NOTE: The pattern is escaped before it is bound — an unescaped `_` makes `ops_role` match the stored `opsxrole` and strips a role its holder never had
    public function removeRoleFromAll(string $roleName): int {
        return $this->_db->execute(
            'UPDATE users'
            . "    SET roles      = JSON_REMOVE(roles, JSON_UNQUOTE(JSON_SEARCH(roles, 'one', ?, '|'))),"
            . '        updated_at = ?'
            . '  WHERE JSON_CONTAINS(roles, JSON_QUOTE(?))',
            [$this->_likePattern($roleName), $this->_clock->now(), $roleName]
        );
    }

    // :: INT -> INT
    // One DELETE over the junction; the affected-row count IS the number of user records changed
    public function removeGroupFromAll(int $groupId): int {
        return $this->_db->execute('DELETE FROM user_group_members WHERE group_id = ?', [$groupId]);
    }

    /**
     *
     * Private Methods
     *
     */

    // :: [ARRAY] -> [ARRAY]
    // Shapes a whole page, assembling every membership list in ONE second query — and skipping it entirely for an empty page
    private function _page(array $rows): array {
        if ($rows === []) {
            return [];
        }
        $ids = array_map(static fn(array $row): string => (string) $row['id'], $rows);
        $memberships = $this->_memberships($ids);
        return array_map(fn(array $row): array => $this->_shape($row, $memberships), $rows);
    }

    // :: [STRING] -> ARRAY<STRING,[INT]>
    // The junction rows for the supplied ids, grouped by user and ascending by group id
    private function _memberships(array $ids): array {
        if ($ids === []) {
            return [];
        }
        $placeholders = implode(', ', array_fill(0, count($ids), '?'));
        $rows = $this->_db->run(
            "SELECT user_id, group_id FROM user_group_members WHERE user_id IN ({$placeholders})"
            . ' ORDER BY user_id, group_id ASC',
            array_values($ids)
        );
        $grouped = [];
        foreach ($rows as $row) {
            $grouped[(string) $row['user_id']][] = (int) $row['group_id'];
        }
        return $grouped;
    }

    // :: ARRAY, ARRAY<STRING,[INT]> -> ARRAY
    // The stored row in the Data Shapes shape: every key present, every scalar in its documented PHP type
    private function _shape(array $row, array $memberships): array {
        $id = (string) $row['id'];
        return [
            'id'                => $id,
            'email'             => (string) $row['email'],
            'password_hash'     => (string) $row['password_hash'],
            'name'              => $row['name'] === null ? null : (string) $row['name'],
            'roles'             => $this->_decodeList($row['roles']),
            'group_ids'         => $memberships[$id] ?? [],
            'status'            => (string) $row['status'],
            'email_verified_at' => $row['email_verified_at'] === null ? null : (int) $row['email_verified_at'],
            'totp_secret_enc'   => $row['totp_secret_enc'] === null ? null : (string) $row['totp_secret_enc'],
            'totp_enabled'      => (bool) $row['totp_enabled'],
            'totp_last_step'    => $row['totp_last_step'] === null ? null : (int) $row['totp_last_step'],
            'pending_email'     => $row['pending_email'] === null ? null : (string) $row['pending_email'],
            'created_at'        => (int) $row['created_at'],
            'updated_at'        => (int) $row['updated_at'],
        ];
    }

    // :: STRING, MIXED -> MIXED
    // The bound value for one column: JSON for the role list, an INT for the boolean and the timestamps, the value itself otherwise
    private function _columnValue(string $column, mixed $value): mixed {
        return match ($column) {
            'roles'        => json_encode(array_values(array_map(
                static fn(mixed $one): string => (string) $one,
                (array) ($value ?? [])
            ))),
            'totp_enabled' => (int) (bool) $value,
            'email_verified_at', 'totp_last_step', 'created_at', 'updated_at'
                           => $value === null ? null : (int) $value,
            default        => $value,
        };
    }

    // :: STRING, [INT] -> VOID
    // Reconciles the junction for one user: drop the edges no longer named, then INSERT IGNORE the ones that are
    // NOTE: `NOT IN ()` is a syntax error, so an empty list is an unconditional DELETE with no second clause
    private function _reconcile(string $userId, array $groupIds): void {
        if ($groupIds === []) {
            $this->_db->execute('DELETE FROM user_group_members WHERE user_id = ?', [$userId]);
            return;
        }
        $placeholders = implode(', ', array_fill(0, count($groupIds), '?'));
        $this->_db->execute(
            "DELETE FROM user_group_members WHERE user_id = ? AND group_id NOT IN ({$placeholders})",
            array_merge([$userId], $groupIds)
        );
        $tuples = implode(', ', array_fill(0, count($groupIds), '(?, ?)'));
        $values = [];
        foreach ($groupIds as $groupId) {
            $values[] = $userId;
            $values[] = $groupId;
        }
        $this->_db->execute("INSERT IGNORE INTO user_group_members (user_id, group_id) VALUES {$tuples}", $values);
    }

    // :: (VOID -> VOID) -> VOID
    // Runs the write inside one transaction, rolling back whatever it had done when anything raises
    private function _transaction(callable $work): void {
        $this->_db->execute('START TRANSACTION');
        try {
            $work();
            $this->_db->execute('COMMIT');
        } catch (\Throwable $error) {
            $this->_db->execute('ROLLBACK');
            throw $error;
        }
    }

    // :: MIXED -> [STRING]
    // A JSON list column as a PHP list of strings, sequentially keyed, order preserved
    private function _decodeList(mixed $value): array {
        if ($value === null || $value === '') {
            return [];
        }
        $decoded = json_decode((string) $value, true);
        if (!is_array($decoded)) {
            return [];
        }
        return array_values(array_map(static fn(mixed $one): string => (string) $one, $decoded));
    }

    // :: MIXED -> [INT]
    // A membership list as a list of INT, which is what everything above the storage boundary compares
    private function _normalizeGroupIds(mixed $ids): array {
        return array_values(array_map(static fn(mixed $one): int => (int) $one, (array) $ids));
    }

    // :: STRING -> STRING
    // The LIKE pattern for a role name: the escape character first, then the two wildcards
    private function _likePattern(string $roleName): string {
        $escape = self::LIKE_ESCAPE;
        return str_replace(
            [$escape, '%', '_'],
            [$escape . $escape, $escape . '%', $escape . '_'],
            $roleName
        );
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLUserStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

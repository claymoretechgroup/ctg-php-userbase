<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the GroupStorage port — the `user_groups` table and the roles it confers
// NOTE: Group ids are AUTO_INCREMENT and are assigned here, never chosen by a caller; `insert` returns `(int) lastInsertId()`
class CTGMySQLGroupStorage implements Interfaces\GroupStorage {

    /* Constants */

    // JSON_SEARCH's escape character — the same pipe the user statement uses, because both lists hold role names and two rules would differ silently
    // NOTE: A literal rather than a placeholder for the reason CTGMySQLUserStorage records: MySQL refuses a bound ESCAPE argument
    public const LIKE_ESCAPE = '|';

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    // NOTE: `user_groups` mints its identifier from AUTO_INCREMENT; `random` and `clock` are taken for the uniform construction shape every storage shares
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLGroupStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLGroupStorage: random is not bound');
        }
        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLGroupStorage: clock is not bound');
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

    // :: INT -> ARRAY|NULL
    public function findById(int $id): ?array {
        $rows = $this->_db->run('SELECT * FROM user_groups WHERE id = ? LIMIT 1', [$id]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: STRING -> ARRAY|NULL
    // NOTE: Exists to enforce name uniqueness; matches by exact string equality
    public function findByName(string $name): ?array {
        $rows = $this->_db->run('SELECT * FROM user_groups WHERE name = ? LIMIT 1', [$name]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array {
        $rows = $this->_db->run('SELECT * FROM user_groups ORDER BY name ASC');
        return array_map(fn(array $row): array => $this->_shape($row), $rows);
    }

    // :: [INT] -> [ARRAY]
    // NOTE: An empty input returns [] WITHOUT issuing a query — `IN ()` is a syntax error
    public function listByIds(array $ids): array {
        $wanted = array_values(array_map(static fn(mixed $one): int => (int) $one, $ids));
        if ($wanted === []) {
            return [];
        }
        $placeholders = implode(', ', array_fill(0, count($wanted), '?'));
        $rows = $this->_db->run(
            "SELECT * FROM user_groups WHERE id IN ({$placeholders}) ORDER BY name ASC",
            $wanted
        );
        return array_map(fn(array $row): array => $this->_shape($row), $rows);
    }

    // :: ARRAY -> INT
    // Assigns the identifier and returns it — a supplied `id` is ignored, because ids are storage-assigned
    public function insert(array $record): int {
        return (int) $this->_db->create('user_groups', [
            'name'       => (string) ($record['name'] ?? ''),
            'roles'      => $this->_encodeList($record['roles'] ?? []),
            'created_at' => (int) ($record['created_at'] ?? 0),
            'updated_at' => (int) ($record['updated_at'] ?? 0),
        ]);
    }

    // :: INT, ARRAY<STRING,MIXED> -> VOID
    // Partial field map: name and/or roles
    public function update(int $id, array $fields): void {
        $assignments = [];
        $values      = [];
        foreach (['name', 'roles', 'created_at', 'updated_at'] as $column) {
            if (!array_key_exists($column, $fields)) {
                continue;
            }
            $assignments[] = "{$column} = ?";
            $values[]      = match ($column) {
                'roles'      => $this->_encodeList($fields['roles']),
                'name'       => (string) $fields['name'],
                default      => (int) $fields[$column],
            };
        }
        if ($assignments === []) {
            return;
        }
        $set = implode(', ', $assignments);
        $this->_db->execute("UPDATE user_groups SET {$set} WHERE id = ?", array_merge($values, [$id]));
    }

    // :: INT -> VOID
    // NOTE: fk_members_group removes any surviving membership row with the group
    public function delete(int $id): void {
        $this->_db->execute('DELETE FROM user_groups WHERE id = ?', [$id]);
    }

    // :: STRING -> INT
    // The users statement with `user_groups` in its place — same bound values, same pipe escape character
    public function removeRoleFromAll(string $roleName): int {
        return $this->_db->execute(
            'UPDATE user_groups'
            . "    SET roles      = JSON_REMOVE(roles, JSON_UNQUOTE(JSON_SEARCH(roles, 'one', ?, '|'))),"
            . '        updated_at = ?'
            . '  WHERE JSON_CONTAINS(roles, JSON_QUOTE(?))',
            [$this->_likePattern($roleName), $this->_clock->now(), $roleName]
        );
    }

    /**
     *
     * Private Methods
     *
     */

    // :: ARRAY -> ARRAY
    // The stored row in the Data Shapes shape — the id an INT, never the numeric string PDO hands back
    private function _shape(array $row): array {
        return [
            'id'         => (int) $row['id'],
            'name'       => (string) $row['name'],
            'roles'      => $this->_decodeList($row['roles']),
            'created_at' => (int) $row['created_at'],
            'updated_at' => (int) $row['updated_at'],
        ];
    }

    // :: MIXED -> STRING
    private function _encodeList(mixed $values): string {
        return (string) json_encode(array_values(array_map(
            static fn(mixed $one): string => (string) $one,
            (array) $values
        )));
    }

    // :: MIXED -> [STRING]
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

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLGroupStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

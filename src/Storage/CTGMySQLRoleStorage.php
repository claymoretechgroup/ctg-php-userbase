<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the RoleStorage port — the `roles` table, keyed by name
// NOTE: The reserved `admin` and `user` roles are never rows in it
// NOTE: `scoped` is TINYINT(1) in the column and a PHP `bool` in the record — mayGrant takes a bool and a 0/1 there is a TypeError
class CTGMySQLRoleStorage implements Interfaces\RoleStorage {

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    // NOTE: `roles` is keyed by name and mints no identifier; `random` and `clock` are taken for the uniform construction shape every storage shares
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRoleStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRoleStorage: random is not bound');
        }

        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLRoleStorage: clock is not bound');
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
    public function findByName(string $name): ?array {
        $rows = $this->_db->run('SELECT * FROM roles WHERE name = ? LIMIT 1', [$name]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array {
        $rows = $this->_db->run('SELECT * FROM roles ORDER BY name ASC');
        return array_map(fn(array $row): array => $this->_shape($row), $rows);
    }

    // :: ARRAY -> VOID
    public function insert(array $record): void {
        $this->_db->execute(
            'INSERT INTO roles (name, permissions, scoped, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
            [
                (string) ($record['name'] ?? ''),
                $this->_encodeList($record['permissions'] ?? []),
                (int) (bool) ($record['scoped'] ?? false),
                (int) ($record['created_at'] ?? 0),
                (int) ($record['updated_at'] ?? 0),
            ]
        );
    }

    // :: STRING, [STRING], BOOL -> VOID
    // NOTE: Replaces BOTH the permission list and the scope flag — a role's authority is the pair
    public function update(string $name, array $permissions, bool $scoped): void {
        $this->_db->execute(
            'UPDATE roles SET permissions = ?, scoped = ? WHERE name = ?',
            [$this->_encodeList($permissions), (int) $scoped, $name]
        );
    }

    // :: STRING -> VOID
    public function delete(string $name): void {
        $this->_db->execute('DELETE FROM roles WHERE name = ?', [$name]);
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
            'name'        => (string) $row['name'],
            'permissions' => $this->_decodeList($row['permissions']),
            'scoped'      => (bool) $row['scoped'],
            'created_at'  => (int) $row['created_at'],
            'updated_at'  => (int) $row['updated_at'],
        ];
    }

    // :: MIXED -> STRING
    // A permission list as a JSON array, order preserved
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

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLRoleStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

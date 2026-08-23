<?php
declare(strict_types=1);

namespace CTG\Userbase\Storage;

use CTG\DB\CTGDB;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// CTGDB binding of the PermissionStorage port — the `permissions` registry and the two cascades that rewrite `roles`
// NOTE: The twenty-two reserved permissions are never rows in it
// NOTE: renameInRoles and removeFromRoles build no LIKE pattern: they select with JSON_CONTAINS — exact equality — and rewrite each list in PHP under FOR UPDATE row locks
class CTGMySQLPermissionStorage implements Interfaces\PermissionStorage {

    /* Instance Properties */
    private CTGDB $_db;
    private Interfaces\RandomSource $_random;
    private Interfaces\Clock $_clock;

    // CONSTRUCTOR :: {db:ctgdb, random:randomSource, clock:clock} -> $this
    public function __construct(array $config) {
        $db = $config['db'] ?? null;
        if (!$db instanceof CTGDB) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLPermissionStorage: db is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLPermissionStorage: random is not bound');
        }

        // The Clock port. REQUIRED on all nine storages, uniformly, the ones that never
        // stamp a time included — a construction shape that varied port by port would ask a
        // reader to remember which storages stamp times, and that knowledge decays. There is
        // deliberately NO wall-clock fallback: a fallback is a time read a conformance run can
        // neither see nor replace, and it fails Release Gate 1 as surely as the platform primitive does.
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'CTGMySQLPermissionStorage: clock is not bound');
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
        $rows = $this->_db->run('SELECT * FROM permissions WHERE name = ? LIMIT 1', [$name]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array {
        $rows = $this->_db->run('SELECT * FROM permissions WHERE id = ? LIMIT 1', [$id]);
        return $rows === [] ? null : $this->_shape($rows[0]);
    }

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array {
        $rows = $this->_db->run('SELECT * FROM permissions ORDER BY name ASC');
        return array_map(fn(array $row): array => $this->_shape($row), $rows);
    }

    // :: ARRAY -> VOID
    // Assigns the identifier unless the caller supplied one
    public function insert(array $record): void {
        $id = (string) ($record['id'] ?? '');
        if ($id === '') {
            $id = bin2hex($this->_random->bytes(16));
        }
        $this->_db->execute(
            'INSERT INTO permissions (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)',
            [$id, (string) ($record['name'] ?? ''), (int) ($record['created_at'] ?? 0), (int) ($record['updated_at'] ?? 0)]
        );
    }

    // :: STRING, STRING -> VOID
    // Changes a record's name while keeping its id, which is what makes a rename an edit
    public function rename(string $id, string $newName): void {
        $this->_db->execute('UPDATE permissions SET name = ? WHERE id = ?', [$newName, $id]);
    }

    // :: STRING -> VOID
    public function delete(string $id): void {
        $this->_db->execute('DELETE FROM permissions WHERE id = ?', [$id]);
    }

    // :: STRING, STRING -> INT
    // Replaces the string in place in every stored role holding it; returns the number of roles touched
    public function renameInRoles(string $oldName, string $newName): int {
        return $this->_cascade($oldName, $newName);
    }

    // :: STRING -> INT
    // Removes the string from every stored role holding it; returns the number of roles touched
    public function removeFromRoles(string $name): int {
        return $this->_cascade($name, null);
    }

    /**
     *
     * Private Methods
     *
     */

    // :: STRING, ?STRING -> INT
    // One transaction: lock every role holding the string, rewrite each list in PHP preserving order, write it back
    // NOTE: The row locks are what make a partial cascade unreachable, which is why this is a storage operation and not an operation-layer loop
    private function _cascade(string $name, ?string $newName): int {
        $this->_db->execute('START TRANSACTION');
        try {
            $rows = $this->_db->run(
                'SELECT name, permissions FROM roles WHERE JSON_CONTAINS(permissions, JSON_QUOTE(?)) FOR UPDATE',
                [$name]
            );
            $touched = 0;
            foreach ($rows as $row) {
                $rewritten = [];
                foreach ($this->_decodeList($row['permissions']) as $permission) {
                    if ($permission !== $name) {
                        $rewritten[] = $permission;
                    } elseif ($newName !== null) {
                        $rewritten[] = $newName;
                    }
                }
                $this->_db->execute(
                    'UPDATE roles SET permissions = ? WHERE name = ?',
                    [(string) json_encode($rewritten), (string) $row['name']]
                );
                $touched++;
            }
            $this->_db->execute('COMMIT');
            return $touched;
        } catch (\Throwable $error) {
            $this->_db->execute('ROLLBACK');
            throw $error;
        }
    }

    // :: ARRAY -> ARRAY
    // The stored row in the Data Shapes shape, every key present and correctly typed
    private function _shape(array $row): array {
        return [
            'id'         => (string) $row['id'],
            'name'       => (string) $row['name'],
            'created_at' => (int) $row['created_at'],
            'updated_at' => (int) $row['updated_at'],
        ];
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

    // Static Factory Method :: {db:ctgdb, random:randomSource, clock:clock} -> ctgMySQLPermissionStorage
    public static function init(array $config): static {
        return new static($config);
    }

}

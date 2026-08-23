<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\GroupStorage;

// Conformance double for the GroupStorage port — groups keyed by a storage-assigned integer id
// NOTE: The ids are a counter reset at construction, not a hash or a random, so they are STABLE within a case —
//       conformance asserts a token's group_ids claim by value
class CTGMemoryGroupStorage implements GroupStorage {

    /* Constants */
    public const FIELD_DEFAULTS = [
        'id' => 0, 'name' => '', 'roles' => [], 'created_at' => 0, 'updated_at' => 0,
    ];

    /* Instance Properties */
    private array $_records = [];   // id => record
    private int $_sequence = 0;
    private array $_modifiedIds = [];
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {records?:[ARRAY]} -> $this
    public function __construct(array $config = []) {
        foreach ($config['records'] ?? [] as $record) {
            $this->insert($record);
        }
        $this->_calls = [];
        $this->_modifiedIds = [];
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: INT -> ARRAY|NULL
    public function findById(int $id): ?array {
        $this->_record('findById');
        return $this->_records[$id] ?? null;
    }

    // :: STRING -> ARRAY|NULL
    // Exact string equality; this is the lookup name uniqueness is enforced through
    public function findByName(string $name): ?array {
        $this->_record('findByName');
        foreach ($this->_records as $stored) {
            if ($stored['name'] === $name) {
                return $stored;
            }
        }
        return null;
    }

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array {
        $this->_record('list');
        return $this->_byName(array_keys($this->_records));
    }

    // :: [INT] -> [ARRAY]
    // The subset whose ids are in $ids, in name-ascending order; [] for an empty input
    public function listByIds(array $ids): array {
        $this->_record('listByIds');
        $wanted = array_values(array_filter(
            array_map(static fn(mixed $one): int => (int) $one, $ids),
            fn(int $id): bool => isset($this->_records[$id])
        ));
        return $this->_byName($wanted);
    }

    // :: ARRAY -> INT
    // Returns the id it stored: a non-empty caller-supplied one, or the next value of the stable integer counter
    // NOTE: A duplicate name throws, standing in for the unique index the MySQL binding carries
    public function insert(array $record): int {
        $this->_record('insert');
        $name = (string) ($record['name'] ?? '');
        foreach ($this->_records as $stored) {
            if ($stored['name'] === $name) {
                throw new \RuntimeException(static::class . ": duplicate group name '{$name}'");
            }
        }
        // A caller-supplied id is HONOURED, matching CTGMemoryUserStorage and CTGMySQLUserStorage.
        // `GroupStorage` is still storage-assigned as a CONTRACT — insert returns the id it stored and no
        // library caller supplies one — but a case that names an id is stating a fixture, not exercising a
        // route, and the two doubles have to agree or the same fixture means different things on each side.
        // NOTE: Absent, NULL and '' mint; 0 does not. Zero is an ordinary identifier and not a sentinel, which
        //       is exactly what the effectiveRoles([], [0]) case is about, so PHP's own notion of "empty"
        //       cannot be the test here.
        $supplied = $record['id'] ?? null;
        $id = ($supplied === null || $supplied === '') ? ++$this->_sequence : (int) $supplied;
        if ($id > $this->_sequence) {
            $this->_sequence = $id;
        }
        $stored = array_merge(self::FIELD_DEFAULTS, $record, ['id' => $id]);
        $stored['roles'] = array_values($stored['roles']);
        $this->_records[$id] = $stored;
        return $id;
    }

    // :: INT, ARRAY<STRING,MIXED> -> VOID
    // Partial field map: name and/or roles
    public function update(int $id, array $fields): void {
        $this->_record('update');
        $this->_modifiedIds[] = $id;
        if (!isset($this->_records[$id])) {
            return;
        }
        unset($fields['id']);
        if (array_key_exists('roles', $fields)) {
            $fields['roles'] = array_values($fields['roles']);
        }
        $this->_records[$id] = array_merge($this->_records[$id], $fields);
    }

    // :: INT -> VOID
    public function delete(int $id): void {
        $this->_record('delete');
        $this->_modifiedIds[] = $id;
        unset($this->_records[$id]);
    }

    // :: STRING -> INT
    // Strips the role from every group conferring it in one pass, preserving each group's other roles and their order
    public function removeRoleFromAll(string $roleName): int {
        $this->_record('removeRoleFromAll');
        $changed = 0;
        foreach ($this->_records as $id => $stored) {
            if (!in_array($roleName, $stored['roles'], true)) {
                continue;
            }
            $this->_records[$id]['roles'] = array_values(
                array_filter($stored['roles'], static fn(string $name): bool => $name !== $roleName)
            );
            $changed++;
        }
        return $changed;
    }

    // :: STRING -> INT
    public function calls(string $method): int {
        return $this->_calls[$method] ?? 0;
    }

    // :: VOID -> [INT]
    // The ids passed to update() or delete(), in call order, duplicates kept
    public function modifiedIds(): array {
        return $this->_modifiedIds;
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

    // :: [INT] -> [ARRAY]
    // The named records, ordered by name ascending then by id ascending as a tiebreak
    private function _byName(array $ids): array {
        usort($ids, function (int $a, int $b): int {
            return [$this->_records[$a]['name'], $a] <=> [$this->_records[$b]['name'], $b];
        });
        return array_map(fn(int $id): array => $this->_records[$id], $ids);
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

    // Static Factory Method :: {records?:[ARRAY]} -> ctgMemoryGroupStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

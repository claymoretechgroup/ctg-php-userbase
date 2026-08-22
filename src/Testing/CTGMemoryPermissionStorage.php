<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\PermissionStorage;
use CTG\Userbase\Interfaces\RoleStorage;

// Conformance double for the PermissionStorage port — the application-defined registry the registry and role-composition cases read
// NOTE: The twenty-two reserved permissions resolve through the service without ever being rows in it
class CTGMemoryPermissionStorage implements PermissionStorage {

    /* Constants */
    public const FIELD_DEFAULTS = [
        'id' => '', 'name' => '', 'created_at' => 0, 'updated_at' => 0,
    ];

    /* Instance Properties */
    private array $_records = [];      // id => record
    private int $_sequence = 0;
    private ?RoleStorage $_roles;      // The cascade target; one database in the MySQL binding, one binding here
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {records?:[ARRAY], roles?:roleStorage} -> $this
    // NOTE: `roles` is what renameInRoles and removeFromRoles cascade into. Unbound, both are no-ops returning 0 —
    //       the MySQL binding reaches roles through the same database, and an in-memory binding has to be handed it
    public function __construct(array $config = []) {
        $this->_roles = ($config['roles'] ?? null) instanceof RoleStorage ? $config['roles'] : null;
        foreach ($config['records'] ?? [] as $record) {
            $this->insert($record);
        }
        $this->_calls = [];
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING -> ARRAY|NULL
    public function findByName(string $name): ?array {
        $this->_record('findByName');
        foreach ($this->_records as $stored) {
            if ($stored['name'] === $name) {
                return $stored;
            }
        }
        return null;
    }

    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array {
        $this->_record('findById');
        return $this->_records[$id] ?? null;
    }

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array {
        $this->_record('list');
        $records = array_values($this->_records);
        usort($records, static fn(array $a, array $b): int => [$a['name'], $a['id']] <=> [$b['name'], $b['id']]);
        return $records;
    }

    // :: ARRAY -> VOID
    public function insert(array $record): void {
        $this->_record('insert');
        $stored = array_merge(self::FIELD_DEFAULTS, $record);
        if ((string) $stored['id'] === '') {
            $stored['id'] = 'p' . (++$this->_sequence);
        }
        $this->_records[(string) $stored['id']] = $stored;
    }

    // :: STRING, STRING -> VOID
    // Changes the record's name while keeping its id, which is what makes a rename an edit
    public function rename(string $id, string $newName): void {
        $this->_record('rename');
        if (!isset($this->_records[$id])) {
            return;
        }
        $this->_records[$id]['name'] = $newName;
    }

    // :: STRING -> VOID
    public function delete(string $id): void {
        $this->_record('delete');
        unset($this->_records[$id]);
    }

    // :: STRING, STRING -> INT
    // Replaces the string in place in every stored role holding it, leaving that role's other permissions and their order unchanged
    public function renameInRoles(string $oldName, string $newName): int {
        $this->_record('renameInRoles');
        return $this->_cascade($oldName, $newName);
    }

    // :: STRING -> INT
    // Removes the string from every stored role holding it
    public function removeFromRoles(string $name): int {
        $this->_record('removeFromRoles');
        return $this->_cascade($name, null);
    }

    // :: STRING -> INT
    public function calls(string $method): int {
        return $this->_calls[$method] ?? 0;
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

    // :: STRING, ?STRING -> INT
    // Rewrites the bound role storage in place — replacing the name when $newName is given, removing it when NULL
    // NOTE: Returns the number of roles touched; roles not holding the string are not written and are not counted
    private function _cascade(string $name, ?string $newName): int {
        if ($this->_roles === null) {
            return 0;
        }
        $touched = 0;
        foreach ($this->_roles->list() as $role) {
            if (!in_array($name, $role['permissions'], true)) {
                continue;
            }
            $rewritten = [];
            foreach ($role['permissions'] as $permission) {
                if ($permission !== $name) {
                    $rewritten[] = $permission;
                } elseif ($newName !== null) {
                    $rewritten[] = $newName;
                }
            }
            $this->_roles->update((string) $role['name'], $rewritten, (bool) $role['scoped']);
            $touched++;
        }
        return $touched;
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

    // Static Factory Method :: {records?:[ARRAY], roles?:roleStorage} -> ctgMemoryPermissionStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

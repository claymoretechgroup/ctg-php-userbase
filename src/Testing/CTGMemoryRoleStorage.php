<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\RoleStorage;

// Conformance double for the RoleStorage port — a map of application-defined roles, empty unless a case populates it
// NOTE: The reserved `admin` and `user` roles are never rows in it, exactly as in the MySQL binding
class CTGMemoryRoleStorage implements RoleStorage {

    /* Constants */
    public const FIELD_DEFAULTS = [
        'name' => '', 'permissions' => [], 'scoped' => false,
        'created_at' => 0, 'updated_at' => 0,
    ];

    /* Instance Properties */
    private array $_records = [];   // name => record
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {records?:[ARRAY]} -> $this
    public function __construct(array $config = []) {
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
        return $this->_records[$name] ?? null;
    }

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array {
        $this->_record('list');
        $records = $this->_records;
        ksort($records, SORT_STRING);
        return array_values($records);
    }

    // :: ARRAY -> VOID
    public function insert(array $record): void {
        $this->_record('insert');
        $stored = array_merge(self::FIELD_DEFAULTS, $record);
        $stored['permissions'] = array_values($stored['permissions']);
        $this->_records[(string) $stored['name']] = $stored;
    }

    // :: STRING, [STRING], BOOL -> VOID
    // Replaces BOTH the permission list and the scope flag — a role's authority is the pair
    public function update(string $name, array $permissions, bool $scoped): void {
        $this->_record('update');
        if (!isset($this->_records[$name])) {
            return;
        }
        $this->_records[$name]['permissions'] = array_values($permissions);
        $this->_records[$name]['scoped'] = $scoped;
    }

    // :: STRING -> VOID
    public function delete(string $name): void {
        $this->_record('delete');
        unset($this->_records[$name]);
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

    // Static Factory Method :: {records?:[ARRAY]} -> ctgMemoryRoleStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

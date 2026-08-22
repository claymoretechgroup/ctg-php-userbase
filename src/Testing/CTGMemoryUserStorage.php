<?php
declare(strict_types=1);

namespace CTG\Userbase\Testing;

use CTG\Userbase\Interfaces\UserStorage;

// Conformance double for the UserStorage port — a map of user records with no persistence between cases
// NOTE: It holds memberships itself and has no referential integrity, so it does by hand what the MySQL binding's foreign keys do:
//       delete() drops the user's memberships with the record, and every group_ids it returns is sorted ASCENDING BY ID,
//       matching CTGMySQLUserStorage's assembly order. It is also the only binding in which a membership can name a group
//       that does not exist — which is where the design doc's unknown-group rule is asserted.
class CTGMemoryUserStorage implements UserStorage {

    /* Constants */

    // The user record shape, in the Data Shapes key order; every key is present on every record this storage returns
    public const FIELD_DEFAULTS = [
        'id' => '', 'email' => '', 'password_hash' => '', 'name' => null,
        'roles' => [], 'group_ids' => [], 'status' => 'pending',
        'email_verified_at' => null, 'totp_secret_enc' => null,
        'totp_enabled' => false, 'totp_last_step' => null,
        'pending_email' => null, 'created_at' => 0, 'updated_at' => 0,
    ];

    /* Instance Properties */
    private array $_records = [];      // id => record, without group_ids
    private array $_memberships = [];  // id => [INT], the junction table this binding keeps by hand
    private int $_sequence = 0;
    private array $_modifiedIds = [];
    private array $_calls = [];
    private array $_throwOn = [];

    // CONSTRUCTOR :: {records?:[ARRAY]} -> $this
    // Seeds the map by inserting each supplied record, so seeded and inserted records are shaped identically
    // NOTE: Seeding does not count towards calls('insert') — the counters start at zero once the case begins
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

    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array {
        $this->_record('findById');
        return isset($this->_records[$id]) ? $this->_assemble($id) : null;
    }

    // :: STRING -> ARRAY|NULL
    // NOTE: $email arrives already normalized and is matched exactly
    public function findByEmail(string $email): ?array {
        $this->_record('findByEmail');
        foreach ($this->_records as $id => $stored) {
            if ($stored['email'] === $email) {
                return $this->_assemble($id);
            }
        }
        return null;
    }

    // :: ARRAY -> STRING
    // Stores the record under its supplied id, or under a storage-assigned one when it carries none
    public function insert(array $record): string {
        $this->_record('insert');
        $id = (string) ($record['id'] ?? '');
        if ($id === '') {
            $id = 'u' . (++$this->_sequence);
        }
        $stored = array_merge(self::FIELD_DEFAULTS, $record, ['id' => $id]);
        $this->_memberships[$id] = $this->_normalizeGroupIds($stored['group_ids']);
        unset($stored['group_ids']);
        $this->_records[$id] = $stored;
        return $id;
    }

    // :: STRING, ARRAY<STRING,MIXED> -> VOID
    // Partial field map; a group_ids key rewrites the membership list
    // NOTE: An unknown id changes nothing, exactly as an UPDATE matching no row would, but the id is still recorded as modified
    public function update(string $id, array $fields): void {
        $this->_record('update');
        $this->_modifiedIds[] = $id;
        if (!isset($this->_records[$id])) {
            return;
        }
        if (array_key_exists('group_ids', $fields)) {
            $this->_memberships[$id] = $this->_normalizeGroupIds($fields['group_ids']);
            unset($fields['group_ids']);
        }
        unset($fields['id']);
        $this->_records[$id] = array_merge($this->_records[$id], $fields);
    }

    // :: INT, INT -> [ARRAY]
    // Ordered by created_at ascending, then id ascending
    public function list(int $limit, int $offset): array {
        $this->_record('list');
        return array_slice($this->_ordered(), $offset, $limit);
    }

    // :: [INT], INT, INT -> [ARRAY]
    // The same records in the same order, restricted to those whose group_ids intersect $groupIds
    // NOTE: An empty $groupIds matches NOTHING and returns [] — never everything
    public function listByGroups(array $groupIds, int $limit, int $offset): array {
        $this->_record('listByGroups');
        $wanted = $this->_normalizeGroupIds($groupIds);
        if ($wanted === []) {
            return [];
        }
        $matched = [];
        foreach ($this->_ordered() as $record) {
            if (array_intersect($record['group_ids'], $wanted) !== []) {
                $matched[] = $record;
            }
        }
        return array_slice($matched, $offset, $limit);
    }

    // :: STRING -> VOID
    // Drops the record and, standing in for the MySQL binding's foreign key, its memberships with it
    public function delete(string $id): void {
        $this->_record('delete');
        $this->_modifiedIds[] = $id;
        unset($this->_records[$id], $this->_memberships[$id]);
    }

    // :: STRING -> BOOL
    public function existsWithRole(string $roleName): bool {
        $this->_record('existsWithRole');
        foreach ($this->_records as $stored) {
            if (in_array($roleName, $stored['roles'], true)) {
                return true;
            }
        }
        return false;
    }

    // :: STRING -> INT
    // Strips the role from every holder in one pass, leaving each holder's other roles and their order untouched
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

    // :: INT -> INT
    // Strips the group id from every member in one pass, preserving the order of the ids that remain
    public function removeGroupFromAll(int $groupId): int {
        $this->_record('removeGroupFromAll');
        $changed = 0;
        foreach ($this->_memberships as $id => $ids) {
            if (!in_array($groupId, $ids, true)) {
                continue;
            }
            $this->_memberships[$id] = array_values(
                array_filter($ids, static fn(int $one): bool => $one !== $groupId)
            );
            $changed++;
        }
        return $changed;
    }

    // :: STRING -> INT
    // Returns how many times the named contract method has been invoked since construction; an unrecorded name is 0
    public function calls(string $method): int {
        return $this->_calls[$method] ?? 0;
    }

    // :: VOID -> [STRING]
    // The ids passed to update() or delete(), in call order, duplicates kept
    public function modifiedIds(): array {
        return $this->_modifiedIds;
    }

    // :: STRING -> $this
    // Arms the named method to throw on its next and every subsequent invocation
    public function throwOn(string $method): static {
        $this->_throwOn[$method] = true;
        return $this;
    }

    /**
     *
     * Private Methods
     *
     */

    // :: STRING -> ARRAY
    // Reassembles a stored record with its memberships, ascending by id, as the MySQL binding does
    private function _assemble(string $id): array {
        $record = $this->_records[$id];
        $ids = $this->_memberships[$id] ?? [];
        sort($ids);
        $record['group_ids'] = array_values($ids);
        return $this->_inShape($record);
    }

    // :: ARRAY -> ARRAY
    // Returns the record with its keys in the Data Shapes order, every key present
    private function _inShape(array $record): array {
        $out = [];
        foreach (array_keys(self::FIELD_DEFAULTS) as $key) {
            $out[$key] = $record[$key] ?? self::FIELD_DEFAULTS[$key];
        }
        return $out;
    }

    // :: VOID -> [ARRAY]
    // Every record, ordered by created_at ascending then id ascending
    private function _ordered(): array {
        $ids = array_keys($this->_records);
        usort($ids, function (string $a, string $b): int {
            return [$this->_records[$a]['created_at'], $a] <=> [$this->_records[$b]['created_at'], $b];
        });
        return array_map(fn(string $id): array => $this->_assemble($id), $ids);
    }

    // :: MIXED -> [INT]
    // Coerces a membership list to a list of INT, as every binding above the storage boundary requires
    private function _normalizeGroupIds(mixed $ids): array {
        return array_values(array_map(static fn(mixed $one): int => (int) $one, (array) $ids));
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

    // Static Factory Method :: {records?:[ARRAY]} -> ctgMemoryUserStorage
    public static function init(array $config = []): static {
        return new static($config);
    }

}

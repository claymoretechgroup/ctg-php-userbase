<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for application-defined roles
// NOTE: The reserved `admin` and `user` roles are never rows in it
interface RoleStorage {

    // :: STRING -> ARRAY|NULL
    public function findByName(string $name): ?array;

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array;

    // :: ARRAY -> VOID
    public function insert(array $record): void;

    // :: STRING, [STRING], BOOL -> VOID
    // NOTE: Replaces BOTH the permission list and the scope flag — a role's authority is the pair
    public function update(string $name, array $permissions, bool $scoped): void;

    // :: STRING -> VOID
    public function delete(string $name): void;

}

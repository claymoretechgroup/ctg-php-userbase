<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for groups and the roles they confer
interface GroupStorage {

    // :: INT -> ARRAY|NULL
    public function findById(int $id): ?array;

    // :: STRING -> ARRAY|NULL
    // NOTE: Exists to enforce name uniqueness; matches by exact string equality
    public function findByName(string $name): ?array;

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array;

    // :: [INT] -> [ARRAY]
    // The subset whose ids are in $ids, in name-ascending order; [] for an empty input
    public function listByIds(array $ids): array;

    // :: ARRAY -> INT
    // Assigns the identifier and returns it — ids are storage-assigned and never chosen by a caller
    public function insert(array $record): int;

    // :: INT, ARRAY<STRING,MIXED> -> VOID
    // Partial field map: name and/or roles
    public function update(int $id, array $fields): void;

    // :: INT -> VOID
    public function delete(int $id): void;

    // :: STRING -> INT
    // Strips a role name from every group conferring it, atomically; returns the number of group records changed
    public function removeRoleFromAll(string $roleName): int;

}

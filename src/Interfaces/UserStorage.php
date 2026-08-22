<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for user records, their roles, and their group memberships
interface UserStorage {

    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array;

    // :: STRING -> ARRAY|NULL
    // NOTE: $email arrives already normalized and is matched exactly
    public function findByEmail(string $email): ?array;

    // :: ARRAY -> STRING
    public function insert(array $record): string;

    // :: STRING, ARRAY<STRING,MIXED> -> VOID
    // Partial field map
    public function update(string $id, array $fields): void;

    // :: INT, INT -> [ARRAY]
    // Ordered by created_at ascending, then id ascending, so paging is stable
    public function list(int $limit, int $offset): array;

    // :: [INT], INT, INT -> [ARRAY]
    // Same records, same order, restricted to those whose group_ids intersect $groupIds
    // NOTE: An empty $groupIds matches NOTHING and returns [] — never everything
    public function listByGroups(array $groupIds, int $limit, int $offset): array;

    // :: STRING -> VOID
    public function delete(string $id): void;

    // :: STRING -> BOOL
    // NOTE: Exists for bootstrapAdmin alone and must never be used as an authorization check
    public function existsWithRole(string $roleName): bool;

    // :: STRING -> INT
    // Strips a role name from every user holding it, atomically; returns the number of user records changed
    // NOTE: One storage operation, not a loop — a partially applied cascade is not a conforming outcome
    public function removeRoleFromAll(string $roleName): int;

    // :: INT -> INT
    // Strips a group id from every member's group_ids, atomically, preserving the order of the ids that remain
    public function removeGroupFromAll(int $groupId): int;

}

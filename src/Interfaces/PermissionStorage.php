<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for the application-defined permission registry and its role cascades
// NOTE: The twenty-two reserved permissions are never rows in it
interface PermissionStorage {

    // :: STRING -> ARRAY|NULL
    public function findByName(string $name): ?array;

    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array;

    // :: VOID -> [ARRAY]
    // Ordered by name ascending
    public function list(): array;

    // :: ARRAY -> VOID
    public function insert(array $record): void;

    // :: STRING, STRING -> VOID
    // Changes a record's name while keeping its id, which is what makes a rename an edit
    public function rename(string $id, string $newName): void;

    // :: STRING -> VOID
    public function delete(string $id): void;

    // :: STRING, STRING -> INT
    // Replaces the string in place in every stored role holding it; returns the number of roles touched
    public function renameInRoles(string $oldName, string $newName): int;

    // :: STRING -> INT
    // Removes the string from every stored role holding it; returns the number of roles touched
    public function removeFromRoles(string $name): int;

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for a user's MFA recovery codes
interface RecoveryCodeStorage {

    // :: STRING, [STRING] -> VOID
    // Deletes every existing code for the user and inserts the supplied hashes in one logical operation
    public function replaceAllForUser(string $userId, array $codeHashes): void;

    // :: STRING, STRING -> ARRAY|NULL
    // NOTE: Returns the record whether or not it has been used — the distinction between "never issued" and "already spent" depends on it
    public function findByHash(string $userId, string $codeHash): ?array;

    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void;

    // :: STRING -> INT
    public function countUnused(string $userId): int;

    // :: STRING -> INT
    public function deleteAllForUser(string $userId): int;

}

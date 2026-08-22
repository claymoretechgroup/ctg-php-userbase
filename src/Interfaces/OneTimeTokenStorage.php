<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for the single-use email and password tokens
interface OneTimeTokenStorage {

    // :: ARRAY -> STRING
    public function insert(array $record): string;

    // :: STRING, STRING -> ARRAY|NULL
    // NOTE: Scoped by purpose — a hash minted for password_reset is invisible to a lookup for email_verify
    public function findByHash(string $purpose, string $tokenHash): ?array;

    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void;

    // :: STRING, STRING, INT -> INT
    public function invalidateAllForUser(string $userId, string $purpose, int $at): int;

}

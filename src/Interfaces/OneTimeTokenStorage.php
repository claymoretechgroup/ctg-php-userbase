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

    // :: STRING, INT -> INT
    // CONDITIONAL WRITE. Marks the record used only if it is not already marked, and returns the rows it changed:
    // 1 when this call spent the token, 0 when it was already spent or does not exist.
    // NOTE: The test and the write are ONE indivisible operation — a binding that reads, decides, then writes does not satisfy this port
    public function markUsed(string $id, int $at): int;

    // :: STRING, STRING, INT -> INT
    public function invalidateAllForUser(string $userId, string $purpose, int $at): int;

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for the attempt-delay policy's ledger
interface LoginAttemptStorage {

    // :: STRING, ?STRING, BOOL, INT -> VOID
    public function record(string $identifier, ?string $ip, bool $success, int $at): void;

    // :: STRING, INT -> INT
    // Failed attempts at or after $since, counting only attempts more recent than the identifier's most recent success
    // NOTE: A successful attempt therefore resets the count
    public function countFailuresSince(string $identifier, int $since): int;

    // :: STRING -> INT|NULL
    public function lastAttemptAt(string $identifier): ?int;

}

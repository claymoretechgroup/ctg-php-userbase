<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for the single-use JTI ledger behind the MFA challenge token
interface UsedJTIStorage {

    // :: STRING -> ARRAY|NULL
    public function find(string $jti): ?array;

    // :: ARRAY -> VOID
    public function insert(array $record): void;

    // :: STRING, INT -> VOID
    public function markConsumed(string $jti, int $at): void;

    // :: STRING -> INT
    // Returns the new failure count
    public function incrementFailure(string $jti): int;

}

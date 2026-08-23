<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for the single-use JTI ledger behind the MFA challenge token
interface UsedJTIStorage {

    // :: STRING -> ARRAY|NULL
    public function find(string $jti): ?array;

    // :: ARRAY -> VOID
    public function insert(array $record): void;

    // :: STRING, INT -> INT
    // CONDITIONAL WRITE. Marks the identifier consumed only if it is not already consumed, and returns the rows it changed:
    // 1 when this call claimed it, 0 when it was already claimed or no record exists for it.
    // NOTE: The test and the write are ONE indivisible operation — a binding that reads, decides, then writes does not satisfy this port
    public function markConsumed(string $jti, int $at): int;

    // :: STRING -> INT
    // Returns the new failure count
    public function incrementFailure(string $jti): int;

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// Persistence port for rotating refresh tokens and their reuse-detection chains
interface RefreshTokenStorage {

    // :: ARRAY -> STRING
    public function insert(array $record): string;

    // :: STRING -> ARRAY|NULL
    public function findByHash(string $tokenHash): ?array;

    // :: STRING -> ARRAY|NULL
    public function findById(string $id): ?array;

    // :: STRING -> ARRAY|NULL
    // The READ side of the session identity binding: the record issued alongside the access token carrying $jti, or NULL when no record carries it
    // NOTE: Exact string equality over the WHOLE table — no user_id, revoked_at or expires_at predicate. Ownership is the caller's check, and a
    //       revoked or expired record still coming back is correct: the caller is asking which record its token named, not whether that record is live
    public function findByAccessJTI(string $jti): ?array;

    // :: STRING, STRING -> VOID
    // The WRITE side: records on an already-inserted refresh record the jti of the access token issued with it
    // NOTE: Written by startSession and renewSession and nowhere else. A re-bind is a no-op, never a write failure
    public function bindAccessJTI(string $id, string $jti): void;

    // :: STRING, INT -> VOID
    public function markUsed(string $id, int $at): void;

    // :: STRING, INT, ?STRING -> VOID
    public function revoke(string $id, int $at, ?string $replacedById = null): void;

    // :: STRING, INT -> [ARRAY]
    // Records with revoked_at NULL and expires_at greater than $now, ordered by created_at ascending
    public function listActiveByUser(string $userId, int $now): array;

    // :: STRING, INT -> INT
    // Revokes every record in the rotation chain containing $id — the transitive closure over parent_id / replaced_by_id in both directions
    // NOTE: Returns the number of records THIS call revoked; records already revoked are chain members but are not recounted
    public function revokeChain(string $id, int $at): int;

    // :: STRING, INT, ?STRING -> INT
    public function revokeAllForUser(string $userId, int $at, ?string $exceptId = null): int;

}

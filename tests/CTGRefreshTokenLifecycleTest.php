<?php
declare(strict_types=1);

// Conformance: Refresh Token Lifecycle.
//
// Design doc "Conformance Test Cases" -> "Refresh Token Lifecycle". One
// pipeline per case, in doc order: issue, rotate, reuse detection and
// its chain revocation, chain isolation, the two rejection grounds, the
// concurrent-rotation requirement, and revokeAllForUser's except_id.
//
// All-fakes: fixed clock at 1000, scripted random so every token string
// is exact, in-memory refresh-token storage.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Services\CTGTokenLifecycle;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGMemoryOneTimeTokenStorage;
use CTG\Userbase\Testing\CTGMemoryRefreshTokenStorage;
use CTG\Userbase\Testing\CTGMemoryUsedJTIStorage;
use CTG\Userbase\Testing\CTGScriptedRandom;

$pipelines = [];

$rtTTL = 1209600;

// Eight 32-octet draws, each a distinct repeated byte, so the first
// issued token is 64 hex "11", the second 64 hex "22", and so on.
$rtOctets = '';
foreach ([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88] as $rtByte) {
    $rtOctets .= str_repeat(chr($rtByte), 32);
}
$rtFirstToken = str_repeat('11', 32);

// A lifecycle service and the storages it was bound to.
$rtBuild = static function (int $now = 1000, array $overrides = []) use ($rtOctets, $rtTTL): array {
    $clock   = CTGFixedClock::init(['now' => $now]);
    $storage = CTGMemoryRefreshTokenStorage::init();
    return [
        'clock'   => $clock,
        'storage' => $storage,
        'service' => CTGTokenLifecycle::init(array_merge([
            'refresh_ttl'        => $rtTTL,
            'one_time_ttl'       => [
                'email_verify' => 86400, 'password_reset' => 1800,
                'email_change' => 86400, 'email_change_revert' => 604800,
            ],
            'opaque_token_bytes' => 32,
            'mfa_max_failures'   => 5,
            'refresh_tokens'     => $storage,
            'one_time_tokens'    => CTGMemoryOneTimeTokenStorage::init(),
            'used_jtis'          => CTGMemoryUsedJTIStorage::init(),
            'clock'              => $clock,
            'random'             => CTGScriptedRandom::init(['octets' => $rtOctets]),
        ], $overrides)),
    ];
};

$rtDevice = ['ip' => '1.1.1.1', 'user_agent' => 'UA'];

// The type a call threw, or 'NO_THROW'.
$rtType = static function (callable $call): string {
    try {
        $call();
        return 'NO_THROW';
    } catch (CTGUserbaseError $e) {
        return $e->type;
    }
};

// The error a call threw, or null.
$rtError = static function (callable $call): ?CTGUserbaseError {
    try {
        $call();
        return null;
    } catch (CTGUserbaseError $e) {
        return $e;
    }
};

// ── issueRefreshToken ──────────────────────────────────────────

$pipelines[] = CTGTest::init('issueRefreshToken("u1", {ip: "1.1.1.1", user_agent: "UA"}) with scripted random — the exact 64-hex token and its stored record')
    ->stage('issue', fn(CTGTestState $state) => $rtBuild()['service']->issueRefreshToken('u1', $rtDevice))
    ->assert('the result is {token, record}', fn(CTGTestState $state) => array_keys($state->getSubject()), CTGTestPredicates::equals(['token', 'record']))
    ->assert('the token is the exact 64 hex characters the script determines', fn(CTGTestState $state) => $state->getSubject()['token'], CTGTestPredicates::equals($rtFirstToken))
    ->assert('it is 64 lowercase hex characters', fn(CTGTestState $state) => $state->getSubject()['token'], CTGTestPredicates::matchesPattern('/^[0-9a-f]{64}$/'))
    ->assert('token_hash is its SHA-256', fn(CTGTestState $state) => $state->getSubject()['record']['token_hash'], CTGTestPredicates::equals(hash('sha256', $rtFirstToken)))
    ->assert('expires_at is now + refresh_ttl', fn(CTGTestState $state) => $state->getSubject()['record']['expires_at'], CTGTestPredicates::equals(1000 + $rtTTL))
    ->assert('the device values are stored as supplied', fn(CTGTestState $state) => [$state->getSubject()['record']['ip'], $state->getSubject()['record']['user_agent']], CTGTestPredicates::equals(['1.1.1.1', 'UA']))
    ->assert('a fresh token is unrevoked, unreplaced and parentless', fn(CTGTestState $state) => [
            $state->getSubject()['record']['revoked_at'],
            $state->getSubject()['record']['replaced_by_id'],
            $state->getSubject()['record']['parent_id'],
        ], CTGTestPredicates::equals([null, null, null]))
    ->assert('the plaintext token is never stored', fn(CTGTestState $state) => in_array($state->getSubject()['token'], $state->getSubject()['record'], true), CTGTestPredicates::isFalse())
    ->assert('null device values are accepted and stored as null', fn(CTGTestState $state) => $rtBuild()['service']->issueRefreshToken('u1', ['ip' => null, 'user_agent' => null])['record']['ip'], CTGTestPredicates::isNull())
    ;

// ── rotateRefreshToken ─────────────────────────────────────────

$pipelines[] = CTGTest::init('rotateRefreshToken(t1) — returns t2, t1 is revoked and replaced_by t2, and t2 has parent_id t1')
    ->stage('issue then rotate', function (CTGTestState $state) use ($rtBuild, $rtDevice) {
            $built = $rtBuild();
            $first = $built['service']->issueRefreshToken('u1', $rtDevice);
            $second = $built['service']->rotateRefreshToken($first['token'], $rtDevice);
            return ['built' => $built, 'first' => $first, 'second' => $second];
        })
    ->assert('the result is {token, record, previous}', fn(CTGTestState $state) => array_keys($state->getSubject()['second']), CTGTestPredicates::equals(['token', 'record', 'previous']))
    ->assert('t2 is a different token from t1', fn(CTGTestState $state) => $state->getSubject()['second']['token'] === $state->getSubject()['first']['token'], CTGTestPredicates::isFalse())
    ->assert('t1 now carries revoked_at', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findById($state->getSubject()['first']['record']['id'])['revoked_at'], CTGTestPredicates::equals(1000))
    ->assert('t1 replaced_by_id is t2 id', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findById($state->getSubject()['first']['record']['id'])['replaced_by_id'] === $state->getSubject()['second']['record']['id'], CTGTestPredicates::isTrue())
    ->assert('t2 parent_id is t1 id', fn(CTGTestState $state) => $state->getSubject()['second']['record']['parent_id'] === $state->getSubject()['first']['record']['id'], CTGTestPredicates::isTrue())
    ->assert('previous is the spent t1 record', fn(CTGTestState $state) => $state->getSubject()['second']['previous']['id'] === $state->getSubject()['first']['record']['id'], CTGTestPredicates::isTrue())
    ->assert('t2 expires afresh at now + refresh_ttl', fn(CTGTestState $state) => $state->getSubject()['second']['record']['expires_at'], CTGTestPredicates::equals(1000 + $rtTTL))
    ->assert('exactly one successor was minted', fn(CTGTestState $state) => count($state->getSubject()['built']['storage']->listActiveByUser('u1', 1000)), CTGTestPredicates::equals(1))
    ;

// ── Reuse detection ────────────────────────────────────────────

$pipelines[] = CTGTest::init('rotateRefreshToken(t1) a second time — REFRESH_TOKEN_REUSED, and every record in the chain t1 -> t2 -> t3 is revoked')
    ->stage('rotate the chain twice, then replay t1', function (CTGTestState $state) use ($rtBuild, $rtDevice, $rtError) {
            $built = $rtBuild();
            $t1 = $built['service']->issueRefreshToken('u1', $rtDevice);
            $t2 = $built['service']->rotateRefreshToken($t1['token'], $rtDevice);
            $t3 = $built['service']->rotateRefreshToken($t2['token'], $rtDevice);
            $error = $rtError(fn() => $built['service']->rotateRefreshToken($t1['token'], $rtDevice));
            return ['built' => $built, 't1' => $t1, 't2' => $t2, 't3' => $t3, 'error' => $error];
        })
    ->assert('the replay is REFRESH_TOKEN_REUSED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('t3 — minted after t1 was consumed — is now revoked too', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findById($state->getSubject()['t3']['record']['id'])['revoked_at'], CTGTestPredicates::isNotNull())
    ->assert('every record in the chain carries revoked_at', fn(CTGTestState $state) => array_values(array_filter(
            ['t1', 't2', 't3'],
            fn(string $key): bool => $state->getSubject()['built']['storage']->findById($state->getSubject()[$key]['record']['id'])['revoked_at'] === null
        )), CTGTestPredicates::equals([]))
    ->assert('the user has no active token left', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->listActiveByUser('u1', 1000), CTGTestPredicates::equals([]))
    ->assert('the error carries revoked_count and user_id', fn(CTGTestState $state) => array_keys((array) $state->getSubject()['error']?->data), CTGTestPredicates::equals(['revoked_count', 'user_id']))
    ->assert('user_id is the owner of the replayed token', fn(CTGTestState $state) => $state->getSubject()['error']?->data['user_id'], CTGTestPredicates::equals('u1'))
    ->assert('revoked_count counts the live sessions this detection ended — t3, plus t1 and t2 were already revoked', fn(CTGTestState $state) => $state->getSubject()['error']?->data['revoked_count'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('reuse detection with two independent chains for the same user — only the presented token chain is revoked')
    ->stage('build two chains, replay the first', function (CTGTestState $state) use ($rtBuild, $rtDevice, $rtError) {
            $built = $rtBuild();
            $a1 = $built['service']->issueRefreshToken('u1', $rtDevice);
            $b1 = $built['service']->issueRefreshToken('u1', $rtDevice);
            $a2 = $built['service']->rotateRefreshToken($a1['token'], $rtDevice);
            $error = $rtError(fn() => $built['service']->rotateRefreshToken($a1['token'], $rtDevice));
            return ['built' => $built, 'a1' => $a1, 'a2' => $a2, 'b1' => $b1, 'error' => $error];
        })
    ->assert('the replay is REFRESH_TOKEN_REUSED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('the other chain active token is untouched', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findById($state->getSubject()['b1']['record']['id'])['revoked_at'], CTGTestPredicates::isNull())
    ->assert('and it still rotates successfully', fn(CTGTestState $state) => $rtType(fn() => $state->getSubject()['built']['service']->rotateRefreshToken($state->getSubject()['b1']['token'], $rtDevice)), CTGTestPredicates::equals('NO_THROW'))
    ->assert('the revoked chain a2 is revoked', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findById($state->getSubject()['a2']['record']['id'])['revoked_at'], CTGTestPredicates::isNotNull())
    ;

// ── The two rejection grounds ──────────────────────────────────

$pipelines[] = CTGTest::init('rotateRefreshToken(unknown) — rejected, REFRESH_TOKEN_UNKNOWN')
    ->assert('a token nothing minted is REFRESH_TOKEN_UNKNOWN', fn(CTGTestState $state) => $rtType(fn() => $rtBuild()['service']->rotateRefreshToken(str_repeat('f', 64), $rtDevice)), CTGTestPredicates::equals('REFRESH_TOKEN_UNKNOWN'))
    ->assert('so is a token of the wrong shape entirely', fn(CTGTestState $state) => $rtType(fn() => $rtBuild()['service']->rotateRefreshToken('deadbeef', $rtDevice)), CTGTestPredicates::equals('REFRESH_TOKEN_UNKNOWN'))
    ;

$pipelines[] = CTGTest::init('rotateRefreshToken(t) with the clock advanced past expires_at — rejected, REFRESH_TOKEN_EXPIRED')
    ->stage('issue, then advance past expiry', function (CTGTestState $state) use ($rtBuild, $rtDevice, $rtTTL) {
            $built = $rtBuild();
            $t1 = $built['service']->issueRefreshToken('u1', $rtDevice);
            $built['clock']->set(1000 + $rtTTL + 1);
            return ['built' => $built, 't1' => $t1];
        })
    ->assert('rejected as REFRESH_TOKEN_EXPIRED', fn(CTGTestState $state) => $rtType(fn() => $state->getSubject()['built']['service']->rotateRefreshToken($state->getSubject()['t1']['token'], $rtDevice)), CTGTestPredicates::equals('REFRESH_TOKEN_EXPIRED'))
    ->assert('exactly at expires_at it is expired too — the comparison is <=', function (CTGTestState $state) use ($rtType, $rtDevice, $rtTTL) {
            $state->getSubject()['built']['clock']->set(1000 + $rtTTL);
            return $rtType(fn() => $state->getSubject()['built']['service']->rotateRefreshToken($state->getSubject()['t1']['token'], $rtDevice));
        }, CTGTestPredicates::equals('REFRESH_TOKEN_EXPIRED'))
    ->assert('one second earlier it still rotates', function (CTGTestState $state) use ($rtType, $rtDevice, $rtTTL) {
            $state->getSubject()['built']['clock']->set(1000 + $rtTTL - 1);
            return $rtType(fn() => $state->getSubject()['built']['service']->rotateRefreshToken($state->getSubject()['t1']['token'], $rtDevice));
        }, CTGTestPredicates::equals('NO_THROW'))
    ;

// ── Concurrency ────────────────────────────────────────────────

$pipelines[] = CTGTest::init('two concurrent rotations of t1 — exactly one succeeds; the other observes t1 as revoked and is rejected with REFRESH_TOKEN_REUSED')
    ->stage('rotate the same token twice in a row', function (CTGTestState $state) use ($rtBuild, $rtDevice, $rtType) {
            $built = $rtBuild();
            $t1 = $built['service']->issueRefreshToken('u1', $rtDevice);
            $firstOutcome  = $rtType(fn() => $built['service']->rotateRefreshToken($t1['token'], $rtDevice));
            $secondOutcome = $rtType(fn() => $built['service']->rotateRefreshToken($t1['token'], $rtDevice));
            return ['built' => $built, 't1' => $t1, 'outcomes' => [$firstOutcome, $secondOutcome]];
        })
    ->assert('exactly one of the two succeeded', fn(CTGTestState $state) => count(array_filter($state->getSubject()['outcomes'], static fn(string $o): bool => $o === 'NO_THROW')), CTGTestPredicates::equals(1))
    ->assert('the loser is REFRESH_TOKEN_REUSED', fn(CTGTestState $state) => $state->getSubject()['outcomes'][1], CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('the presented token never yielded two live successors', fn(CTGTestState $state) => count($state->getSubject()['built']['storage']->listActiveByUser('u1', 1000)), CTGTestPredicates::equals(0))
    ;

// ── revokeAllForUser ───────────────────────────────────────────

$pipelines[] = CTGTest::init('revokeAllForUser("u1", except_id: t2.id) with three active tokens — returns 2, and t2 remains active')
    ->stage('issue three, revoke all but the second', function (CTGTestState $state) use ($rtBuild, $rtDevice) {
            $built = $rtBuild();
            $t1 = $built['service']->issueRefreshToken('u1', $rtDevice);
            $t2 = $built['service']->issueRefreshToken('u1', $rtDevice);
            $t3 = $built['service']->issueRefreshToken('u1', $rtDevice);
            return [
                'built' => $built, 't1' => $t1, 't2' => $t2, 't3' => $t3,
                'revoked' => $built['service']->revokeAllForUser('u1', $t2['record']['id']),
            ];
        })
    ->assert('it returns 2', fn(CTGTestState $state) => $state->getSubject()['revoked'], CTGTestPredicates::equals(2))
    ->assert('t2 remains active', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findById($state->getSubject()['t2']['record']['id'])['revoked_at'], CTGTestPredicates::isNull())
    ->assert('t1 and t3 are revoked', fn(CTGTestState $state) => array_values(array_filter(
            ['t1', 't3'],
            fn(string $key): bool => $state->getSubject()['built']['storage']->findById($state->getSubject()[$key]['record']['id'])['revoked_at'] === null
        )), CTGTestPredicates::equals([]))
    ->assert('t2 is the only active token left for the user', fn(CTGTestState $state) => array_column($state->getSubject()['built']['storage']->listActiveByUser('u1', 1000), 'id') === [$state->getSubject()['t2']['record']['id']], CTGTestPredicates::isTrue())
    ->assert('a second call revokes nothing more', fn(CTGTestState $state) => $state->getSubject()['built']['service']->revokeAllForUser('u1', $state->getSubject()['t2']['record']['id']), CTGTestPredicates::equals(0))
    ;

return $pipelines;

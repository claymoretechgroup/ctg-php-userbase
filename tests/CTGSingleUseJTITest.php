<?php
declare(strict_types=1);

// Conformance: Single-Use JTI.
//
// Design doc "Conformance Test Cases" -> "Single-Use JTI". The ledger
// behind the MFA challenge token: a JTI may be claimed exactly once, and
// a run of failures against it burns it before the attempt budget is
// exhausted a second time.
//
// All-fakes: fixed clock at 1000, in-memory used-JTI storage,
// mfa_max_failures 5.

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

$jtBuild = static function (int $maxFailures = 5): array {
    $clock   = CTGFixedClock::init(['now' => 1000]);
    $storage = CTGMemoryUsedJTIStorage::init();
    return [
        'clock'   => $clock,
        'storage' => $storage,
        'service' => CTGTokenLifecycle::init([
            'refresh_ttl'        => 1209600,
            'one_time_ttl'       => [
                'email_verify' => 86400, 'password_reset' => 1800,
                'email_change' => 86400, 'email_change_revert' => 604800,
            ],
            'opaque_token_bytes' => 32,
            'mfa_max_failures'   => $maxFailures,
            'refresh_tokens'     => CTGMemoryRefreshTokenStorage::init(),
            'one_time_tokens'    => CTGMemoryOneTimeTokenStorage::init(),
            'used_jtis'          => $storage,
            'clock'              => $clock,
            'random'             => CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 256)]),
        ]),
    ];
};

// The JTI's identity, as every call in this file supplies it.
$jtPurpose   = 'mfa_pending';
$jtUser      = 'u1';
$jtExpiresAt = 1300;

// The type a call threw, or 'NO_THROW'.
$jtType = static function (callable $call): string {
    try {
        $call();
        return 'NO_THROW';
    } catch (CTGUserbaseError $e) {
        return $e->type;
    }
};

// The error a call threw, or null.
$jtError = static function (callable $call): ?CTGUserbaseError {
    try {
        $call();
        return null;
    } catch (CTGUserbaseError $e) {
        return $e;
    }
};

// ── claimJTI ───────────────────────────────────────────────────

$pipelines[] = CTGTest::init('claimJTI("j1", ...) on a fresh JTI — succeeds')
    ->stage('claim a fresh jti', function (CTGTestState $state) use ($jtBuild, $jtPurpose, $jtUser, $jtExpiresAt, $jtType) {
            $built = $jtBuild();
            return ['built' => $built, 'outcome' => $jtType(fn() => $built['service']->claimJTI('j1', $jtPurpose, $jtUser, $jtExpiresAt))];
        })
    ->assert('the claim succeeds', fn(CTGTestState $state) => $state->getSubject()['outcome'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('a record now exists for the jti', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->find('j1'), CTGTestPredicates::isNotNull())
    ->assert('it is marked consumed, at the clock', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->find('j1')['consumed_at'], CTGTestPredicates::equals(1000))
    ->assert('it carries the purpose, user and expiry it was claimed with', fn(CTGTestState $state) => [
            $state->getSubject()['built']['storage']->find('j1')['purpose'],
            $state->getSubject()['built']['storage']->find('j1')['user_id'],
            $state->getSubject()['built']['storage']->find('j1')['expires_at'],
        ], CTGTestPredicates::equals([$jtPurpose, $jtUser, $jtExpiresAt]))
    ->assert('its failure count starts at 0', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->find('j1')['failure_count'], CTGTestPredicates::equals(0))
    ->assert('a different jti is unaffected', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->find('j2'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('claimJTI("j1", ...) again — rejected, MFA_TOKEN_CONSUMED')
    ->stage('claim once', function (CTGTestState $state) use ($jtBuild, $jtPurpose, $jtUser, $jtExpiresAt) {
            $built = $jtBuild();
            $built['service']->claimJTI('j1', $jtPurpose, $jtUser, $jtExpiresAt);
            return $built;
        })
    ->assert('the second claim is MFA_TOKEN_CONSUMED', fn(CTGTestState $state) => $jtType(fn() => $state->getSubject()['service']->claimJTI('j1', $jtPurpose, $jtUser, $jtExpiresAt)), CTGTestPredicates::equals('MFA_TOKEN_CONSUMED'))
    ->assert('and so is every claim after that', fn(CTGTestState $state) => array_values(array_unique(array_map(
            fn(int $ignored): string => $jtType(fn() => $state->getSubject()['service']->claimJTI('j1', $jtPurpose, $jtUser, $jtExpiresAt)),
            [1, 2, 3]
        ))), CTGTestPredicates::equals(['MFA_TOKEN_CONSUMED']))
    ->assert('a different jti still claims cleanly', fn(CTGTestState $state) => $jtType(fn() => $state->getSubject()['service']->claimJTI('j2', $jtPurpose, $jtUser, $jtExpiresAt)), CTGTestPredicates::equals('NO_THROW'))
    ;

// ── recordJTIFailure ───────────────────────────────────────────

$pipelines[] = CTGTest::init('recordJTIFailure("j1", ...) called four times with mfa_max_failures: 5 — returns 1, 2, 3, 4 and does not throw')
    ->stage('record four failures', function (CTGTestState $state) use ($jtBuild, $jtPurpose, $jtUser, $jtExpiresAt) {
            $built = $jtBuild(5);
            $counts = [];
            for ($attempt = 0; $attempt < 4; $attempt++) {
                $counts[] = $built['service']->recordJTIFailure('j1', $jtPurpose, $jtUser, $jtExpiresAt);
            }
            return ['built' => $built, 'counts' => $counts];
        })
    ->assert('the four calls return 1, 2, 3, 4', fn(CTGTestState $state) => $state->getSubject()['counts'], CTGTestPredicates::equals([1, 2, 3, 4]))
    ->assert('the jti is not consumed yet', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->find('j1')['consumed_at'], CTGTestPredicates::isNull())
    ->assert('the stored failure count agrees', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->find('j1')['failure_count'], CTGTestPredicates::equals(4))
    ->assert('a correct code could still claim it at this point', fn(CTGTestState $state) => $jtType(fn() => $state->getSubject()['built']['service']->claimJTI('j1', $jtPurpose, $jtUser, $jtExpiresAt)), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('the fifth call — rejected, MFA_ATTEMPTS_EXCEEDED, and a subsequent claimJTI("j1", ...) is rejected MFA_TOKEN_CONSUMED even with a correct code')
    ->stage('record five failures', function (CTGTestState $state) use ($jtBuild, $jtPurpose, $jtUser, $jtExpiresAt, $jtError) {
            $built = $jtBuild(5);
            for ($attempt = 0; $attempt < 4; $attempt++) {
                $built['service']->recordJTIFailure('j1', $jtPurpose, $jtUser, $jtExpiresAt);
            }
            return [
                'built' => $built,
                'error' => $jtError(fn() => $built['service']->recordJTIFailure('j1', $jtPurpose, $jtUser, $jtExpiresAt)),
            ];
        })
    ->assert('the fifth failure throws MFA_ATTEMPTS_EXCEEDED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('MFA_ATTEMPTS_EXCEEDED'))
    ->assert('the error carries the failure count', fn(CTGTestState $state) => $state->getSubject()['error']?->data, CTGTestPredicates::equals(['failures' => 5]))
    ->assert('the jti is now consumed, so no attempt against this token can succeed', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->find('j1')['consumed_at'], CTGTestPredicates::isNotNull())
    ->assert('a subsequent claimJTI is MFA_TOKEN_CONSUMED — a correct code does not rescue it', fn(CTGTestState $state) => $jtType(fn() => $state->getSubject()['built']['service']->claimJTI('j1', $jtPurpose, $jtUser, $jtExpiresAt)), CTGTestPredicates::equals('MFA_TOKEN_CONSUMED'))
    ->assert('another failure against the burnt jti still reports MFA_ATTEMPTS_EXCEEDED', fn(CTGTestState $state) => $jtType(fn() => $state->getSubject()['built']['service']->recordJTIFailure('j1', $jtPurpose, $jtUser, $jtExpiresAt)), CTGTestPredicates::equals('MFA_ATTEMPTS_EXCEEDED'))
    ->assert('a fresh jti is unaffected by the burnt one', fn(CTGTestState $state) => $state->getSubject()['built']['service']->recordJTIFailure('j2', $jtPurpose, $jtUser, $jtExpiresAt), CTGTestPredicates::equals(1))
    ;

return $pipelines;

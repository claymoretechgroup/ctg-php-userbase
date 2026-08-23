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

require_once __DIR__ . '/CTGUserbaseFixture.php';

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
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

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

// ── the conditional write ──────────────────────────────────────

$pipelines[] = CTGTest::init('used_jtis.markConsumed("j1", at) on an unclaimed record — returns 1 and sets consumed_at; the SAME call again returns 0 and leaves consumed_at at the value the first call wrote')
    ->stage('consume a jti twice through the port', function (CTGTestState $state) use ($jtBuild, $jtPurpose, $jtUser, $jtExpiresAt) {
            $built = $jtBuild();
            $built['storage']->insert([
                'jti' => 'j1', 'purpose' => $jtPurpose, 'user_id' => $jtUser,
                'failure_count' => 0, 'consumed_at' => null, 'expires_at' => $jtExpiresAt,
            ]);
            return [
                'built'  => $built,
                'first'  => $built['storage']->markConsumed('j1', 1500),
                'after'  => $built['storage']->find('j1')['consumed_at'],
                'second' => $built['storage']->markConsumed('j1', 1600),
                'final'  => $built['storage']->find('j1')['consumed_at'],
            ];
        })
    ->assert('the first call changed one row', fn(CTGTestState $state) => $state->getSubject()['first'], CTGTestPredicates::equals(1))
    ->assert('and stamped consumed_at', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals(1500))
    ->assert('the second call changed nothing', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(0))
    ->assert('and did not restamp the row', fn(CTGTestState $state) => $state->getSubject()['final'], CTGTestPredicates::equals(1500))
    ;

$pipelines[] = CTGTest::init('used_jtis.markConsumed(<unknown jti>, at) — returns 0 and throws nothing')
    ->stage('consume a jti nothing inserted', function (CTGTestState $state) use ($jtBuild, $jtType) {
            $built = $jtBuild();
            return [
                'built'   => $built,
                'outcome' => $jtType(fn() => $built['storage']->markConsumed('j-nothing', 1500)),
                'changed' => $built['storage']->markConsumed('j-nothing', 1500),
            ];
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['outcome'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and no row changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('claimJTI("j1", ...) whose storage reports 0 from markConsumed while find() still shows consumed_at null — rejected, MFA_TOKEN_CONSUMED. The read says unclaimed, the write says otherwise, and the write decides.')
    ->stage('arrange the read and the write to disagree', function (CTGTestState $state) use ($jtBuild, $jtPurpose, $jtUser, $jtExpiresAt, $jtType) {
            $built = $jtBuild();
            $built['storage']->forceUnchanged();
            return [
                'built'   => $built,
                'outcome' => $jtType(fn() => $built['service']->claimJTI('j1', $jtPurpose, $jtUser, $jtExpiresAt)),
            ];
        })
    ->assert('rejected as MFA_TOKEN_CONSUMED', fn(CTGTestState $state) => $state->getSubject()['outcome'], CTGTestPredicates::equals('MFA_TOKEN_CONSUMED'))
    ->assert('and the read still reports the identifier unclaimed — the disagreement is real', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->find('j1')['consumed_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('The same arrangement reached through verifyMFA with a valid challenge and a correct code — rejected, MFA_TOKEN_CONSUMED, NO session is started, no refresh token is written, and no access token is returned. One challenge yields one session and no more.')
    ->stage('open a challenge, arrange the disagreement, then submit the correct code', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
            $world['login'] = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD,
                'ip' => '1.1.1.1', 'user_agent' => 'UA',
            ]);
            $world['used_jtis']->forceUnchanged();
            // ONE submission: a second would be rejected TOTP_CODE_REPLAYED,
            // because the first already advanced totp_last_step. The single
            // call is what the case is about anyway.
            $world['result'] = null;
            $world['error']  = Fixture::error(function () use (&$world) {
                $world['result'] = $world['auth']->verifyMFA([
                    'mfa_token' => $world['login']['mfa_token'], 'code' => Fixture::codeAt(),
                    'ip' => '1.1.1.1', 'user_agent' => 'UA',
                ]);
            });
            return $world;
        })
    ->assert('rejected as MFA_TOKEN_CONSUMED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('MFA_TOKEN_CONSUMED'))
    ->assert('nothing was returned to the caller', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isNull())
    ->assert('no refresh token was written', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('and no session is active for the user', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ;

return $pipelines;

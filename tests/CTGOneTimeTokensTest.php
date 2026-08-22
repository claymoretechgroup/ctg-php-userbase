<?php
declare(strict_types=1);

// Conformance: One-Time Tokens.
//
// Design doc "Conformance Test Cases" -> "One-Time Tokens". One pipeline
// per case, in doc order. The error type a rejection carries depends on
// the purpose: password_reset has its own three types, every other
// purpose reports through the VERIFICATION_TOKEN_* pair.
//
// All-fakes: fixed clock at 1000, scripted random so every token is
// exact, in-memory one-time-token storage.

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

// Six 32-octet draws, each a distinct repeated byte.
$ottOctets = '';
foreach ([0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6] as $ottByte) {
    $ottOctets .= str_repeat(chr($ottByte), 32);
}
$ottFirstToken = str_repeat('a1', 32);

$ottBuild = static function (int $now = 1000) use ($ottOctets): array {
    $clock   = CTGFixedClock::init(['now' => $now]);
    $storage = CTGMemoryOneTimeTokenStorage::init();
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
            'mfa_max_failures'   => 5,
            'refresh_tokens'     => CTGMemoryRefreshTokenStorage::init(),
            'one_time_tokens'    => $storage,
            'used_jtis'          => CTGMemoryUsedJTIStorage::init(),
            'clock'              => $clock,
            'random'             => CTGScriptedRandom::init(['octets' => $ottOctets]),
        ]),
    ];
};

// The type a call threw, or 'NO_THROW'.
$ottType = static function (callable $call): string {
    try {
        $call();
        return 'NO_THROW';
    } catch (CTGUserbaseError $e) {
        return $e->type;
    }
};

// ── issueOneTimeToken ──────────────────────────────────────────

$pipelines[] = CTGTest::init('issueOneTimeToken("u1", "password_reset") — token is exact from scripted random, expires_at is now + 1800')
    ->stage('issue', fn(CTGTestState $state) => $ottBuild()['service']->issueOneTimeToken('u1', 'password_reset'))
    ->assert('the result is {token, record}', fn(CTGTestState $state) => array_keys($state->getSubject()), CTGTestPredicates::equals(['token', 'record']))
    ->assert('the token is exact', fn(CTGTestState $state) => $state->getSubject()['token'], CTGTestPredicates::equals($ottFirstToken))
    ->assert('token_hash is its SHA-256', fn(CTGTestState $state) => $state->getSubject()['record']['token_hash'], CTGTestPredicates::equals(hash('sha256', $ottFirstToken)))
    ->assert('expires_at is now + 1800', fn(CTGTestState $state) => $state->getSubject()['record']['expires_at'], CTGTestPredicates::equals(2800))
    ->assert('used_at starts null', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::isNull())
    ->assert('the purpose is stored on the record', fn(CTGTestState $state) => $state->getSubject()['record']['purpose'], CTGTestPredicates::equals('password_reset'))
    ->assert('each of the four one-time purposes gets its configured ttl', fn(CTGTestState $state) => array_map(
            fn(string $purpose): int => $ottBuild()['service']->issueOneTimeToken('u1', $purpose)['record']['expires_at'] - 1000,
            ['email_verify', 'password_reset', 'email_change', 'email_change_revert']
        ), CTGTestPredicates::equals([86400, 1800, 86400, 604800]))
    ;

$pipelines[] = CTGTest::init('issueOneTimeToken("u1", "mfa_pending") — rejected, INVALID_ARGUMENT; mfa_pending is a JTI purpose, not a one-time token purpose')
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $ottType(fn() => $ottBuild()['service']->issueOneTimeToken('u1', 'mfa_pending')), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('nothing was stored', function (CTGTestState $state) use ($ottBuild, $ottType) {
            $built = $ottBuild();
            $ottType(fn() => $built['service']->issueOneTimeToken('u1', 'mfa_pending'));
            return $built['storage']->calls('insert');
        }, CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('issueOneTimeToken("u1", "nonsense") — rejected, INVALID_ARGUMENT')
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $ottType(fn() => $ottBuild()['service']->issueOneTimeToken('u1', 'nonsense')), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the empty purpose is rejected too', fn(CTGTestState $state) => $ottType(fn() => $ottBuild()['service']->issueOneTimeToken('u1', '')), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

// ── consumeOneTimeToken ────────────────────────────────────────

$pipelines[] = CTGTest::init('consumeOneTimeToken(t, "mfa_pending") — rejected, INVALID_ARGUMENT')
    ->stage('mint a reset token', function (CTGTestState $state) use ($ottBuild) {
            $built = $ottBuild();
            return ['built' => $built, 'issued' => $built['service']->issueOneTimeToken('u1', 'password_reset')];
        })
    ->assert('consuming under a JTI purpose is INVALID_ARGUMENT, not a lookup failure', fn(CTGTestState $state) => $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'mfa_pending')), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the token was not spent by the attempt', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findByHash('password_reset', hash('sha256', $state->getSubject()['issued']['token']))['used_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('consumeOneTimeToken(t, "password_reset") — returns the record and sets used_at')
    ->stage('mint and consume', function (CTGTestState $state) use ($ottBuild) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            return [
                'built' => $built, 'issued' => $issued,
                'consumed' => $built['service']->consumeOneTimeToken($issued['token'], 'password_reset'),
            ];
        })
    ->assert('the record comes back', fn(CTGTestState $state) => $state->getSubject()['consumed']['id'] === $state->getSubject()['issued']['record']['id'], CTGTestPredicates::isTrue())
    ->assert('used_at is now set in storage', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findByHash('password_reset', hash('sha256', $state->getSubject()['issued']['token']))['used_at'], CTGTestPredicates::equals(1000))
    ;

$pipelines[] = CTGTest::init('consumeOneTimeToken(t, "password_reset") again — rejected, RESET_TOKEN_USED')
    ->stage('mint and consume once', function (CTGTestState $state) use ($ottBuild) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            $built['service']->consumeOneTimeToken($issued['token'], 'password_reset');
            return ['built' => $built, 'issued' => $issued];
        })
    ->assert('the second consume is RESET_TOKEN_USED', fn(CTGTestState $state) => $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'password_reset')), CTGTestPredicates::equals('RESET_TOKEN_USED'))
    ;

$pipelines[] = CTGTest::init('consumeOneTimeToken(t, "email_verify") where t was minted for password_reset — rejected, VERIFICATION_TOKEN_INVALID (purpose is part of the lookup)')
    ->stage('mint a reset token', function (CTGTestState $state) use ($ottBuild) {
            $built = $ottBuild();
            return ['built' => $built, 'issued' => $built['service']->issueOneTimeToken('u1', 'password_reset')];
        })
    ->assert('the wrong purpose is VERIFICATION_TOKEN_INVALID', fn(CTGTestState $state) => $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'email_verify')), CTGTestPredicates::equals('VERIFICATION_TOKEN_INVALID'))
    ->assert('the token is still good under its own purpose', fn(CTGTestState $state) => $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'password_reset')), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('consumeOneTimeToken(t, "password_reset") with the clock past expiry — rejected, RESET_TOKEN_EXPIRED')
    ->stage('mint, then advance past 1800', function (CTGTestState $state) use ($ottBuild) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            $built['clock']->set(2801);
            return ['built' => $built, 'issued' => $issued];
        })
    ->assert('rejected as RESET_TOKEN_EXPIRED', fn(CTGTestState $state) => $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'password_reset')), CTGTestPredicates::equals('RESET_TOKEN_EXPIRED'))
    ->assert('exactly at expires_at it is expired — the comparison is <=', function (CTGTestState $state) use ($ottType) {
            $state->getSubject()['built']['clock']->set(2800);
            return $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'password_reset'));
        }, CTGTestPredicates::equals('RESET_TOKEN_EXPIRED'))
    ->assert('one second earlier it consumes', function (CTGTestState $state) use ($ottType) {
            $state->getSubject()['built']['clock']->set(2799);
            return $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'password_reset'));
        }, CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('consumeOneTimeToken("deadbeef", "password_reset") — rejected, RESET_TOKEN_UNKNOWN')
    ->assert('an unknown token under password_reset is RESET_TOKEN_UNKNOWN', fn(CTGTestState $state) => $ottType(fn() => $ottBuild()['service']->consumeOneTimeToken('deadbeef', 'password_reset')), CTGTestPredicates::equals('RESET_TOKEN_UNKNOWN'))
    ->assert('an unknown token under any other purpose is VERIFICATION_TOKEN_INVALID', fn(CTGTestState $state) => array_values(array_unique(array_map(
            fn(string $purpose): string => $ottType(fn() => $ottBuild()['service']->consumeOneTimeToken('deadbeef', $purpose)),
            ['email_verify', 'email_change', 'email_change_revert']
        ))), CTGTestPredicates::equals(['VERIFICATION_TOKEN_INVALID']))
    ;

$pipelines[] = CTGTest::init('consumeOneTimeToken(t, "email_verify") with the clock past expiry — rejected, VERIFICATION_TOKEN_EXPIRED')
    ->stage('mint a verification token, then advance past 86400', function (CTGTestState $state) use ($ottBuild) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'email_verify');
            $built['clock']->set(1000 + 86400 + 1);
            return ['built' => $built, 'issued' => $issued];
        })
    ->assert('rejected as VERIFICATION_TOKEN_EXPIRED', fn(CTGTestState $state) => $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'email_verify')), CTGTestPredicates::equals('VERIFICATION_TOKEN_EXPIRED'))
    ->assert('a spent verification token is VERIFICATION_TOKEN_INVALID, not RESET_TOKEN_USED', function (CTGTestState $state) use ($ottBuild, $ottType) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'email_verify');
            $built['service']->consumeOneTimeToken($issued['token'], 'email_verify');
            return $ottType(fn() => $built['service']->consumeOneTimeToken($issued['token'], 'email_verify'));
        }, CTGTestPredicates::equals('VERIFICATION_TOKEN_INVALID'))
    ;

// ── resolveOneTimeToken ────────────────────────────────────────

$pipelines[] = CTGTest::init('resolveOneTimeToken(t, "password_reset") on a live token — returns the record and leaves used_at null; calling it repeatedly keeps returning the record')
    ->stage('mint and resolve', function (CTGTestState $state) use ($ottBuild) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            return [
                'built' => $built, 'issued' => $issued,
                'resolved' => $built['service']->resolveOneTimeToken($issued['token'], 'password_reset'),
            ];
        })
    ->assert('the record comes back', fn(CTGTestState $state) => $state->getSubject()['resolved']['id'] === $state->getSubject()['issued']['record']['id'], CTGTestPredicates::isTrue())
    ->assert('used_at is still null on the returned record', fn(CTGTestState $state) => $state->getSubject()['resolved']['used_at'], CTGTestPredicates::isNull())
    ->assert('used_at is still null in storage', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findByHash('password_reset', hash('sha256', $state->getSubject()['issued']['token']))['used_at'], CTGTestPredicates::isNull())
    ->assert('resolving four more times keeps returning the record', fn(CTGTestState $state) => count(array_unique(array_map(
            fn(int $ignored): string => (string) $state->getSubject()['built']['service']->resolveOneTimeToken($state->getSubject()['issued']['token'], 'password_reset')['id'],
            [1, 2, 3, 4]
        ))), CTGTestPredicates::equals(1))
    ->assert('and the token is still unspent', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findByHash('password_reset', hash('sha256', $state->getSubject()['issued']['token']))['used_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('resolveOneTimeToken then consumeOneTimeToken on the same token — the consume succeeds; a second consume is rejected RESET_TOKEN_USED')
    ->stage('resolve, then consume', function (CTGTestState $state) use ($ottBuild) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            $built['service']->resolveOneTimeToken($issued['token'], 'password_reset');
            return [
                'built' => $built, 'issued' => $issued,
                'consumed' => $built['service']->consumeOneTimeToken($issued['token'], 'password_reset'),
            ];
        })
    ->assert('the consume returned the record', fn(CTGTestState $state) => $state->getSubject()['consumed']['id'] === $state->getSubject()['issued']['record']['id'], CTGTestPredicates::isTrue())
    ->assert('the second consume is RESET_TOKEN_USED', fn(CTGTestState $state) => $ottType(fn() => $state->getSubject()['built']['service']->consumeOneTimeToken($state->getSubject()['issued']['token'], 'password_reset')), CTGTestPredicates::equals('RESET_TOKEN_USED'))
    ->assert('and resolve now rejects on the same ground', fn(CTGTestState $state) => $ottType(fn() => $state->getSubject()['built']['service']->resolveOneTimeToken($state->getSubject()['issued']['token'], 'password_reset')), CTGTestPredicates::equals('RESET_TOKEN_USED'))
    ;

$pipelines[] = CTGTest::init('resolveOneTimeToken rejects on exactly the same grounds as consumeOneTimeToken — unknown, used, expired, wrong purpose — with the same error types')
    ->assert('unknown: both are RESET_TOKEN_UNKNOWN', fn(CTGTestState $state) => [
            $ottType(fn() => $ottBuild()['service']->resolveOneTimeToken('deadbeef', 'password_reset')),
            $ottType(fn() => $ottBuild()['service']->consumeOneTimeToken('deadbeef', 'password_reset')),
        ], CTGTestPredicates::equals(['RESET_TOKEN_UNKNOWN', 'RESET_TOKEN_UNKNOWN']))
    ->assert('used: both are RESET_TOKEN_USED', function (CTGTestState $state) use ($ottBuild, $ottType) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            $built['service']->consumeOneTimeToken($issued['token'], 'password_reset');
            return [
                $ottType(fn() => $built['service']->resolveOneTimeToken($issued['token'], 'password_reset')),
                $ottType(fn() => $built['service']->consumeOneTimeToken($issued['token'], 'password_reset')),
            ];
        }, CTGTestPredicates::equals(['RESET_TOKEN_USED', 'RESET_TOKEN_USED']))
    ->assert('expired: both are RESET_TOKEN_EXPIRED', function (CTGTestState $state) use ($ottBuild, $ottType) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            $built['clock']->set(2801);
            return [
                $ottType(fn() => $built['service']->resolveOneTimeToken($issued['token'], 'password_reset')),
                $ottType(fn() => $built['service']->consumeOneTimeToken($issued['token'], 'password_reset')),
            ];
        }, CTGTestPredicates::equals(['RESET_TOKEN_EXPIRED', 'RESET_TOKEN_EXPIRED']))
    ->assert('wrong purpose: both are VERIFICATION_TOKEN_INVALID', function (CTGTestState $state) use ($ottBuild, $ottType) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            return [
                $ottType(fn() => $built['service']->resolveOneTimeToken($issued['token'], 'email_verify')),
                $ottType(fn() => $built['service']->consumeOneTimeToken($issued['token'], 'email_verify')),
            ];
        }, CTGTestPredicates::equals(['VERIFICATION_TOKEN_INVALID', 'VERIFICATION_TOKEN_INVALID']))
    ->assert('an unrecognized purpose is INVALID_ARGUMENT for both', function (CTGTestState $state) use ($ottBuild, $ottType) {
            $built = $ottBuild();
            $issued = $built['service']->issueOneTimeToken('u1', 'password_reset');
            return [
                $ottType(fn() => $built['service']->resolveOneTimeToken($issued['token'], 'mfa_pending')),
                $ottType(fn() => $built['service']->consumeOneTimeToken($issued['token'], 'mfa_pending')),
            ];
        }, CTGTestPredicates::equals(['INVALID_ARGUMENT', 'INVALID_ARGUMENT']))
    ;

return $pipelines;

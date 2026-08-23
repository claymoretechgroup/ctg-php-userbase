<?php
declare(strict_types=1);

// Staging: CTGMySQLLoginAttemptStorage against real MySQL.
//
// `countFailuresSince` carries the one comparison in this library that
// two bindings could plausibly disagree on:
//
//     created_at >= ?  AND  created_at > COALESCE(last success, 0)
//
// — inclusive on the window bound, STRICTLY greater than the last
// success. Whole-second timestamps make the same-second case real, and
// the strict `>` is what decides it: a failure recorded in the same
// second as a success is NOT counted, because the alternative locks a
// user out for a failure that may have preceded the success.
//
// Every timestamp here comes from the injected fixed clock, so the
// window boundaries are exact rather than approximately now.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

$pipelines[] = CTGStagingTest::init('record appends an attempt row per call, and the columns round-trip — including a null ip, which is what an attempt with no forwarded address stores')
    ->stage('record a failure with an ip and one without', function (CTGTestState $state) {
            $world = Staging::storages();
            $now   = $world['clock']->now();
            $world['login_attempts']->record('user@example.com', '203.0.113.7', false, $now);
            $world['login_attempts']->record('user@example.com', null, true, $now + 10);
            $world['rows'] = Staging::rows('SELECT identifier, ip, success, created_at FROM login_attempts ORDER BY created_at ASC');
            return $world;
        })
    ->assert('both attempts were stored', fn(CTGTestState $state) => $state->getSubject()['rows'], CTGTestPredicates::hasCount(2))
    ->assert('the identifier round-trips', fn(CTGTestState $state) => $state->getSubject()['rows'][0]['identifier'], CTGTestPredicates::equals('user@example.com'))
    ->assert('the ip round-trips', fn(CTGTestState $state) => $state->getSubject()['rows'][0]['ip'], CTGTestPredicates::equals('203.0.113.7'))
    ->assert('a null ip is stored as NULL rather than as an empty string', fn(CTGTestState $state) => $state->getSubject()['rows'][1]['ip'], CTGTestPredicates::isNull())
    ->assert('the failure stored success = 0', fn(CTGTestState $state) => (int) $state->getSubject()['rows'][0]['success'], CTGTestPredicates::equals(0))
    ->assert('and the success stored success = 1', fn(CTGTestState $state) => (int) $state->getSubject()['rows'][1]['success'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('countFailuresSince counts the identifier\'s failures at or after the window bound, ignores its successes, and ignores every other identifier')
    ->stage('record four failures across the window bound and one for someone else', function (CTGTestState $state) {
            $world = Staging::storages();
            $now   = $world['clock']->now();
            $world['now'] = $now;
            $world['login_attempts']->record('user@example.com', null, false, $now - 100);
            $world['login_attempts']->record('user@example.com', null, false, $now - 50);
            $world['login_attempts']->record('user@example.com', null, false, $now - 10);
            $world['login_attempts']->record('user@example.com', null, false, $now);
            $world['login_attempts']->record('other@example.com', null, false, $now);
            $world['whole']    = $world['login_attempts']->countFailuresSince('user@example.com', $now - 1000);
            $world['narrow']   = $world['login_attempts']->countFailuresSince('user@example.com', $now - 50);
            $world['boundary'] = $world['login_attempts']->countFailuresSince('user@example.com', $now);
            $world['future']   = $world['login_attempts']->countFailuresSince('user@example.com', $now + 1);
            $world['other']    = $world['login_attempts']->countFailuresSince('other@example.com', $now - 1000);
            $world['unknown']  = $world['login_attempts']->countFailuresSince('nobody@example.com', $now - 1000);
            return $world;
        })
    ->assert('a wide window counts all four', fn(CTGTestState $state) => $state->getSubject()['whole'], CTGTestPredicates::equals(4))
    ->assert('a narrower one counts the three inside it — the bound is inclusive', fn(CTGTestState $state) => $state->getSubject()['narrow'], CTGTestPredicates::equals(3))
    ->assert('a window starting at the last failure counts that one', fn(CTGTestState $state) => $state->getSubject()['boundary'], CTGTestPredicates::equals(1))
    ->assert('a window starting after every failure counts none', fn(CTGTestState $state) => $state->getSubject()['future'], CTGTestPredicates::equals(0))
    ->assert('the other identifier is counted on its own', fn(CTGTestState $state) => $state->getSubject()['other'], CTGTestPredicates::equals(1))
    ->assert('and an identifier with no attempts counts 0', fn(CTGTestState $state) => $state->getSubject()['unknown'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('a success resets the count: only failures STRICTLY more recent than the identifier\'s last success are counted, and the failures before it are not')
    ->stage('fail twice, succeed, then fail once', function (CTGTestState $state) {
            $world = Staging::storages();
            $now   = $world['clock']->now();
            $world['now'] = $now;
            $world['login_attempts']->record('user@example.com', null, false, $now - 300);
            $world['login_attempts']->record('user@example.com', null, false, $now - 200);
            $world['before'] = $world['login_attempts']->countFailuresSince('user@example.com', $now - 1000);
            $world['login_attempts']->record('user@example.com', null, true, $now - 100);
            $world['reset']  = $world['login_attempts']->countFailuresSince('user@example.com', $now - 1000);
            $world['login_attempts']->record('user@example.com', null, false, $now - 50);
            $world['after']  = $world['login_attempts']->countFailuresSince('user@example.com', $now - 1000);
            return $world;
        })
    ->assert('two failures count before the success', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals(2))
    ->assert('the success drops them to zero', fn(CTGTestState $state) => $state->getSubject()['reset'], CTGTestPredicates::equals(0))
    ->assert('and only the failure after it is counted', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('the same-second case: a failure recorded in the same whole second as a success is NOT counted — the comparison against the last success is strict, deliberately')
    ->stage('record a success and a failure at one instant', function (CTGTestState $state) {
            $world = Staging::storages();
            $now   = $world['clock']->now();
            $world['login_attempts']->record('user@example.com', null, true, $now);
            $world['login_attempts']->record('user@example.com', null, false, $now);
            $world['same']  = $world['login_attempts']->countFailuresSince('user@example.com', $now - 1000);
            $world['login_attempts']->record('user@example.com', null, false, $now + 1);
            $world['later'] = $world['login_attempts']->countFailuresSince('user@example.com', $now - 1000);
            return $world;
        })
    ->assert('the same-second failure is not counted', fn(CTGTestState $state) => $state->getSubject()['same'], CTGTestPredicates::equals(0))
    ->assert('and a failure one second later is', fn(CTGTestState $state) => $state->getSubject()['later'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('lastAttemptAt returns the most recent attempt of that identifier whether it succeeded or failed, and null when the identifier has none')
    ->stage('record attempts out of order and ask for the latest', function (CTGTestState $state) {
            $world = Staging::storages();
            $now   = $world['clock']->now();
            $world['now'] = $now;
            $world['none'] = $world['login_attempts']->lastAttemptAt('user@example.com');
            $world['login_attempts']->record('user@example.com', null, false, $now - 100);
            $world['login_attempts']->record('user@example.com', null, true, $now - 50);
            $world['login_attempts']->record('user@example.com', null, false, $now - 75);
            $world['login_attempts']->record('other@example.com', null, false, $now);
            $world['last']  = $world['login_attempts']->lastAttemptAt('user@example.com');
            $world['other'] = $world['login_attempts']->lastAttemptAt('other@example.com');
            return $world;
        })
    ->assert('an identifier with no attempts is null', fn(CTGTestState $state) => $state->getSubject()['none'], CTGTestPredicates::isNull())
    ->assert('the latest attempt wins whatever order the rows were written in', fn(CTGTestState $state) => $state->getSubject()['last'] === $state->getSubject()['now'] - 50, CTGTestPredicates::isTrue())
    ->assert('it comes back as an int, not a numeric string', fn(CTGTestState $state) => $state->getSubject()['last'], CTGTestPredicates::isType('integer'))
    ->assert('and the other identifier reports its own', fn(CTGTestState $state) => $state->getSubject()['other'] === $state->getSubject()['now'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGStagingTest::init('the ledger is append-only: recording the identical attempt twice stores two rows, and neither count nor last-attempt collapses them')
    ->stage('record the same attempt twice', function (CTGTestState $state) {
            $world = Staging::storages();
            $now   = $world['clock']->now();
            $world['login_attempts']->record('user@example.com', '203.0.113.7', false, $now);
            $world['login_attempts']->record('user@example.com', '203.0.113.7', false, $now);
            $world['rows']  = Staging::scalar('SELECT COUNT(*) FROM login_attempts');
            $world['count'] = $world['login_attempts']->countFailuresSince('user@example.com', $now - 1000);
            return $world;
        })
    ->assert('two rows were stored', fn(CTGTestState $state) => (int) $state->getSubject()['rows'], CTGTestPredicates::equals(2))
    ->assert('and both are counted', fn(CTGTestState $state) => $state->getSubject()['count'], CTGTestPredicates::equals(2))
    ;

return $pipelines;

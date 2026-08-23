<?php
declare(strict_types=1);

// Staging: CTGMySQLUsedJTIStorage against real MySQL.
//
// The ledger is keyed by the jti itself, so single use is the primary
// key rather than a check: a second insert of the same jti cannot
// succeed, whatever the caller believes. `failure_count` is an
// INT UNSIGNED that `incrementFailure` returns the NEW value of, which
// is what the MFA attempt cases count against.
//
// CHAR(32) is the column width because a jti is bin2hex of sixteen
// octets — not a SHA-256 digest, which is twice as wide and would pad.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

// The used-JTI record shape, in Data Shapes key order
$jtiKeys = ['jti', 'purpose', 'user_id', 'failure_count', 'consumed_at', 'expires_at'];

// Two jtis of the exact width CTGJWTService::issue produces
$jtiA = str_repeat('a1b2', 8);
$jtiB = str_repeat('c3d4', 8);

$jtiUser = static fn(array $world, string $email = 'user@example.com'): string
    => $world['users']->insert(Staging::userRecord(['email' => $email]));

$pipelines[] = CTGStagingTest::init('insert then find returns the ledger entry with every Data Shapes key, failure_count as an int and consumed_at null')
    ->stage('write one ledger entry and read it back', function (CTGTestState $state) use ($jtiUser, $jtiA) {
            $world = Staging::storages();
            $world['used_jtis']->insert(Staging::jtiRecord($jtiA, $jtiUser($world)));
            $world['record'] = $world['used_jtis']->find($jtiA);
            return $world;
        })
    ->assert('the record carries the six keys in Data Shapes order', fn(CTGTestState $state) => array_keys($state->getSubject()['record']), CTGTestPredicates::equals($jtiKeys))
    ->assert('the jti round-trips at its full width', fn(CTGTestState $state) => $state->getSubject()['record']['jti'], CTGTestPredicates::equals($jtiA))
    ->assert('the purpose round-trips', fn(CTGTestState $state) => $state->getSubject()['record']['purpose'], CTGTestPredicates::equals('mfa_pending'))
    ->assert('failure_count starts at 0 as an int', fn(CTGTestState $state) => $state->getSubject()['record']['failure_count'], CTGTestPredicates::equals(0))
    ->assert('and is typed as an int, not a numeric string', fn(CTGTestState $state) => $state->getSubject()['record']['failure_count'], CTGTestPredicates::isType('integer'))
    ->assert('expires_at is an int', fn(CTGTestState $state) => $state->getSubject()['record']['expires_at'], CTGTestPredicates::isType('integer'))
    ->assert('and an unconsumed entry has consumed_at null with the key present', fn(CTGTestState $state) => $state->getSubject()['record']['consumed_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('find returns null for a jti that is not in the ledger — which is how a token whose jti was never recorded is told from one that was')
    ->stage('look up an unrecorded jti', function (CTGTestState $state) use ($jtiUser, $jtiA, $jtiB) {
            $world = Staging::storages();
            $world['used_jtis']->insert(Staging::jtiRecord($jtiA, $jtiUser($world)));
            $world['absent'] = $world['used_jtis']->find($jtiB);
            return $world;
        })
    ->assert('an unrecorded jti is null', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('the jti is the primary key: a second insert of the same jti is refused and reaches the caller as CTGDBError, so single use is a property of the schema rather than of a check')
    ->stage('record the same jti twice', function (CTGTestState $state) use ($jtiUser, $jtiA) {
            $world = Staging::storages();
            $user  = $jtiUser($world);
            $world['used_jtis']->insert(Staging::jtiRecord($jtiA, $user, ['purpose' => 'mfa_pending']));
            $world['second'] = Staging::threw(fn() => $world['used_jtis']->insert(
                Staging::jtiRecord($jtiA, $user, ['purpose' => 'password_reset'])
            ));
            $world['record'] = $world['used_jtis']->find($jtiA);
            $world['count']  = Staging::scalar('SELECT COUNT(*) FROM used_jtis');
            return $world;
        })
    ->assert('the second insert threw CTGDBError', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ->assert('one row survives', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ->assert('and it is the first entry — the second did not overwrite its purpose', fn(CTGTestState $state) => $state->getSubject()['record']['purpose'], CTGTestPredicates::equals('mfa_pending'))
    ;

$pipelines[] = CTGStagingTest::init('markConsumed is a CONDITIONAL write against the real table — 1 on the call that claims the identifier, 0 on a second call and on an unknown jti, and the timestamp the first call wrote is never overwritten')
    ->stage('consume a jti, then consume it again', function (CTGTestState $state) use ($jtiUser, $jtiA) {
            $world = Staging::storages();
            $world['used_jtis']->insert(Staging::jtiRecord($jtiA, $jtiUser($world)));
            $world['changedFirst'] = $world['used_jtis']->markConsumed($jtiA, 1500);
            $world['first'] = $world['used_jtis']->find($jtiA);
            $world['changedSecond'] = $world['used_jtis']->markConsumed($jtiA, 1600);
            $world['second'] = $world['used_jtis']->find($jtiA);
            $world['count']  = Staging::scalar('SELECT COUNT(*) FROM used_jtis');
            $world['absent'] = Staging::threw(fn() => $world['used_jtis']->markConsumed(str_repeat('0', 32), 1500));
            $world['changedAbsent'] = $world['used_jtis']->markConsumed(str_repeat('0', 32), 1500);
            return $world;
        })
    ->assert('the entry is still there after being consumed', fn(CTGTestState $state) => $state->getSubject()['first'], CTGTestPredicates::isNotNull())
    ->assert('the first call reports one row changed', fn(CTGTestState $state) => $state->getSubject()['changedFirst'], CTGTestPredicates::equals(1))
    ->assert('carrying the instant it was consumed', fn(CTGTestState $state) => $state->getSubject()['first']['consumed_at'], CTGTestPredicates::equals(1500))
    ->assert('a second consumption changes nothing', fn(CTGTestState $state) => $state->getSubject()['changedSecond'], CTGTestPredicates::equals(0))
    ->assert('and leaves the first caller timestamp in place', fn(CTGTestState $state) => $state->getSubject()['second']['consumed_at'], CTGTestPredicates::equals(1500))
    ->assert('and adds no row', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ->assert('consuming a jti that is not there raises nothing', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and reports zero rows changed', fn(CTGTestState $state) => $state->getSubject()['changedAbsent'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('incrementFailure returns the NEW count each time and persists it — the value the MFA attempt ceiling is compared against')
    ->stage('fail against one jti three times', function (CTGTestState $state) use ($jtiUser, $jtiA, $jtiB) {
            $world = Staging::storages();
            $user  = $jtiUser($world);
            $world['used_jtis']->insert(Staging::jtiRecord($jtiA, $user));
            $world['used_jtis']->insert(Staging::jtiRecord($jtiB, $user));
            $world['counts'] = [
                $world['used_jtis']->incrementFailure($jtiA),
                $world['used_jtis']->incrementFailure($jtiA),
                $world['used_jtis']->incrementFailure($jtiA),
            ];
            $world['stored'] = $world['used_jtis']->find($jtiA)['failure_count'];
            $world['other']  = $world['used_jtis']->find($jtiB)['failure_count'];
            return $world;
        })
    ->assert('each call returns the count after its own increment', fn(CTGTestState $state) => $state->getSubject()['counts'], CTGTestPredicates::equals([1, 2, 3]))
    ->assert('the stored count matches the last returned one', fn(CTGTestState $state) => $state->getSubject()['stored'], CTGTestPredicates::equals(3))
    ->assert('as an int', fn(CTGTestState $state) => $state->getSubject()['stored'], CTGTestPredicates::isType('integer'))
    ->assert('and the other ledger entry is untouched', fn(CTGTestState $state) => $state->getSubject()['other'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('incrementFailure against a jti that is not in the ledger returns 0 and creates nothing — a failure has nothing to count against until the jti is recorded')
    ->stage('increment an unrecorded jti', function (CTGTestState $state) use ($jtiUser, $jtiA, $jtiB) {
            $world = Staging::storages();
            $world['used_jtis']->insert(Staging::jtiRecord($jtiA, $jtiUser($world)));
            $world['count'] = $world['used_jtis']->incrementFailure($jtiB);
            $world['rows']  = Staging::scalar('SELECT COUNT(*) FROM used_jtis');
            return $world;
        })
    ->assert('the increment returns 0', fn(CTGTestState $state) => $state->getSubject()['count'], CTGTestPredicates::equals(0))
    ->assert('and no ledger row was created', fn(CTGTestState $state) => (int) $state->getSubject()['rows'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('a consumed entry still counts failures, and a failed entry can still be consumed — the two columns are independent')
    ->stage('interleave a consumption and a failure on one entry', function (CTGTestState $state) use ($jtiUser, $jtiA) {
            $world = Staging::storages();
            $world['used_jtis']->insert(Staging::jtiRecord($jtiA, $jtiUser($world)));
            $world['used_jtis']->incrementFailure($jtiA);
            $world['used_jtis']->markConsumed($jtiA, 1500);
            $world['after_consume'] = $world['used_jtis']->incrementFailure($jtiA);
            $world['record'] = $world['used_jtis']->find($jtiA);
            return $world;
        })
    ->assert('the failure count kept climbing after consumption', fn(CTGTestState $state) => $state->getSubject()['after_consume'], CTGTestPredicates::equals(2))
    ->assert('the consumption stamp survived the increment', fn(CTGTestState $state) => $state->getSubject()['record']['consumed_at'], CTGTestPredicates::equals(1500))
    ->assert('and both columns read back together', fn(CTGTestState $state) => $state->getSubject()['record']['failure_count'], CTGTestPredicates::equals(2))
    ;

return $pipelines;

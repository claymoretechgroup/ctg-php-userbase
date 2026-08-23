<?php
declare(strict_types=1);

// Staging: CTGMySQLRecoveryCodeStorage against real MySQL.
//
// `findByHash` deliberately carries NO `used_at` predicate: an
// unused-only lookup returns null for both "never issued" and "already
// spent", which collapses the distinction RECOVERY_CODE_INVALID and
// RECOVERY_CODE_ALREADY_USED exist to draw. That is the case this file
// exists for, and it is asserted directly rather than through the flow.
//
// `uq_recovery_user_hash` is a real constraint here, which is what the
// spec's test-author note is about: two identical hashes in one
// replaceAllForUser call is an insert failure, not a silent dedupe.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

// The recovery code record shape, in Data Shapes key order
$rcKeys = ['id', 'user_id', 'code_hash', 'used_at', 'created_at'];

$rcUser = static fn(array $world, string $email = 'user@example.com'): string
    => $world['users']->insert(Staging::userRecord(['email' => $email]));

// Ten distinct hashes, as a real generate() produces
$rcHashes = static fn(string $seed, int $count = 10): array => array_map(
    static fn(int $index): string => hash('sha256', $seed . ':' . $index),
    range(1, $count)
);

$pipelines[] = CTGStagingTest::init('replaceAllForUser stores one row per hash, each with a hex id and a null used_at, and findByHash returns the whole record')
    ->stage('issue ten codes and look one up', function (CTGTestState $state) use ($rcUser, $rcHashes) {
            $world = Staging::storages();
            $user  = $rcUser($world);
            $world['user']   = $user;
            $world['hashes'] = $rcHashes('codes');
            $world['recovery_codes']->replaceAllForUser($user, $world['hashes']);
            $world['record'] = $world['recovery_codes']->findByHash($user, $world['hashes'][3]);
            $world['stored'] = Staging::scalar('SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?', [$user]);
            return $world;
        })
    ->assert('ten rows were stored', fn(CTGTestState $state) => (int) $state->getSubject()['stored'], CTGTestPredicates::equals(10))
    ->assert('the record carries the five keys in Data Shapes order', fn(CTGTestState $state) => array_keys($state->getSubject()['record']), CTGTestPredicates::equals($rcKeys))
    ->assert('under a storage-assigned hex id', fn(CTGTestState $state) => $state->getSubject()['record']['id'], Staging::isHexId())
    ->assert('for the right user', fn(CTGTestState $state) => $state->getSubject()['record']['user_id'] === $state->getSubject()['user'], CTGTestPredicates::isTrue())
    ->assert('carrying the hash it was issued under', fn(CTGTestState $state) => $state->getSubject()['record']['code_hash'] === $state->getSubject()['hashes'][3], CTGTestPredicates::isTrue())
    ->assert('and unused', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('findByHash returns the record whether or not it has been spent — that is the whole distinction between "never issued" and "already used", and it is one lookup')
    ->stage('spend one code, then look up a spent, an unspent and an unissued hash', function (CTGTestState $state) use ($rcUser, $rcHashes) {
            $world = Staging::storages();
            $user  = $rcUser($world);
            $hashes = $rcHashes('codes', 3);
            $world['recovery_codes']->replaceAllForUser($user, $hashes);
            $spent = $world['recovery_codes']->findByHash($user, $hashes[0]);
            $world['recovery_codes']->markUsed($spent['id'], 1500);
            $world['spent']    = $world['recovery_codes']->findByHash($user, $hashes[0]);
            $world['unspent']  = $world['recovery_codes']->findByHash($user, $hashes[1]);
            $world['unissued'] = $world['recovery_codes']->findByHash($user, hash('sha256', 'never-issued'));
            return $world;
        })
    ->assert('the spent code is still found', fn(CTGTestState $state) => $state->getSubject()['spent'], CTGTestPredicates::isNotNull())
    ->assert('carrying the instant it was spent', fn(CTGTestState $state) => $state->getSubject()['spent']['used_at'], CTGTestPredicates::equals(1500))
    ->assert('an unspent code is found and unused', fn(CTGTestState $state) => $state->getSubject()['unspent']['used_at'], CTGTestPredicates::isNull())
    ->assert('and a hash that was never issued is null', fn(CTGTestState $state) => $state->getSubject()['unissued'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('findByHash is scoped to the user: one user\'s code hash does not resolve for another, even though both rows exist')
    ->stage('issue the same hash to two users', function (CTGTestState $state) use ($rcUser) {
            $world = Staging::storages();
            $a = $rcUser($world, 'a@example.com');
            $b = $rcUser($world, 'b@example.com');
            $shared = hash('sha256', 'shared-code');
            $world['recovery_codes']->replaceAllForUser($a, [$shared]);
            $world['recovery_codes']->replaceAllForUser($b, [$shared]);
            $world['a'] = $a;
            $world['as_a'] = $world['recovery_codes']->findByHash($a, $shared);
            $world['as_b'] = $world['recovery_codes']->findByHash($b, $shared);
            $world['stranger'] = $world['recovery_codes']->findByHash(str_repeat('0', 32), $shared);
            return $world;
        })
    ->assert('each user resolves their own row', fn(CTGTestState $state) => $state->getSubject()['as_a']['user_id'] === $state->getSubject()['a'], CTGTestPredicates::isTrue())
    ->assert('the two rows are different rows', fn(CTGTestState $state) => $state->getSubject()['as_a']['id'] !== $state->getSubject()['as_b']['id'], CTGTestPredicates::isTrue())
    ->assert('and a user who was issued nothing resolves nothing', fn(CTGTestState $state) => $state->getSubject()['stranger'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('uq_recovery_user_hash refuses a duplicate hash inside one issuance — a random source that emits the same octets twice is a fixture bug, and it surfaces as CTGDBError rather than as a short code set')
    ->stage('issue a set containing the same hash twice', function (CTGTestState $state) use ($rcUser) {
            $world = Staging::storages();
            $user  = $rcUser($world);
            $repeat = hash('sha256', 'same');
            $world['threw'] = Staging::threw(fn() => $world['recovery_codes']->replaceAllForUser($user, [$repeat, $repeat]));
            return $world;
        })
    ->assert('the issuance threw CTGDBError', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ;

$pipelines[] = CTGStagingTest::init('replaceAllForUser replaces: the previous set is gone, spent codes included, and only the new set resolves')
    ->stage('issue, spend one, then reissue', function (CTGTestState $state) use ($rcUser, $rcHashes) {
            $world = Staging::storages();
            $user  = $rcUser($world);
            $first  = $rcHashes('first', 3);
            $second = $rcHashes('second', 4);
            $world['recovery_codes']->replaceAllForUser($user, $first);
            $world['recovery_codes']->markUsed($world['recovery_codes']->findByHash($user, $first[0])['id'], 1500);
            $world['recovery_codes']->replaceAllForUser($user, $second);
            $world['old_spent']   = $world['recovery_codes']->findByHash($user, $first[0]);
            $world['old_unspent'] = $world['recovery_codes']->findByHash($user, $first[1]);
            $world['new']         = $world['recovery_codes']->findByHash($user, $second[0]);
            $world['count']       = Staging::scalar('SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?', [$user]);
            return $world;
        })
    ->assert('the spent code from the old set is gone', fn(CTGTestState $state) => $state->getSubject()['old_spent'], CTGTestPredicates::isNull())
    ->assert('so is the unspent one', fn(CTGTestState $state) => $state->getSubject()['old_unspent'], CTGTestPredicates::isNull())
    ->assert('the new set resolves and is unused', fn(CTGTestState $state) => $state->getSubject()['new']['used_at'], CTGTestPredicates::isNull())
    ->assert('and exactly the new set is stored', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(4))
    ;

$pipelines[] = CTGStagingTest::init('replaceAllForUser touches only the named user, and an empty list leaves that user with no codes')
    ->stage('reissue for one user and clear another', function (CTGTestState $state) use ($rcUser, $rcHashes) {
            $world = Staging::storages();
            $a = $rcUser($world, 'a@example.com');
            $b = $rcUser($world, 'b@example.com');
            $world['recovery_codes']->replaceAllForUser($a, $rcHashes('a', 3));
            $world['recovery_codes']->replaceAllForUser($b, $rcHashes('b', 3));
            $world['recovery_codes']->replaceAllForUser($a, []);
            $world['a_count'] = $world['recovery_codes']->countUnused($a);
            $world['b_count'] = $world['recovery_codes']->countUnused($b);
            return $world;
        })
    ->assert('the cleared user has none', fn(CTGTestState $state) => $state->getSubject()['a_count'], CTGTestPredicates::equals(0))
    ->assert('and the other user still has all three', fn(CTGTestState $state) => $state->getSubject()['b_count'], CTGTestPredicates::equals(3))
    ;

$pipelines[] = CTGStagingTest::init('markUsed spends exactly one code; countUnused reports what is left and is scoped to the user')
    ->stage('spend two of five codes', function (CTGTestState $state) use ($rcUser, $rcHashes) {
            $world = Staging::storages();
            $user  = $rcUser($world, 'a@example.com');
            $other = $rcUser($world, 'b@example.com');
            $hashes = $rcHashes('codes', 5);
            $world['recovery_codes']->replaceAllForUser($user, $hashes);
            $world['recovery_codes']->replaceAllForUser($other, $rcHashes('other', 2));
            $world['before'] = $world['recovery_codes']->countUnused($user);
            foreach ([0, 1] as $index) {
                $world['recovery_codes']->markUsed($world['recovery_codes']->findByHash($user, $hashes[$index])['id'], 1500);
            }
            $world['after']  = $world['recovery_codes']->countUnused($user);
            $world['others'] = $world['recovery_codes']->countUnused($other);
            $world['none']   = $world['recovery_codes']->countUnused(str_repeat('0', 32));
            $world['absent'] = Staging::threw(fn() => $world['recovery_codes']->markUsed(str_repeat('0', 32), 1500));
            return $world;
        })
    ->assert('five were unused to begin with', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals(5))
    ->assert('three are unused after two are spent', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals(3))
    ->assert('the other user is unaffected', fn(CTGTestState $state) => $state->getSubject()['others'], CTGTestPredicates::equals(2))
    ->assert('a user who was issued nothing counts 0', fn(CTGTestState $state) => $state->getSubject()['none'], CTGTestPredicates::equals(0))
    ->assert('and spending an id that is not there raises nothing', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGStagingTest::init('deleteAllForUser removes every code of that user — spent ones included — returns how many it deleted, and returns 0 for a user with none')
    ->stage('delete one user\'s codes', function (CTGTestState $state) use ($rcUser, $rcHashes) {
            $world = Staging::storages();
            $user  = $rcUser($world, 'a@example.com');
            $other = $rcUser($world, 'b@example.com');
            $hashes = $rcHashes('codes', 4);
            $world['recovery_codes']->replaceAllForUser($user, $hashes);
            $world['recovery_codes']->replaceAllForUser($other, $rcHashes('other', 2));
            $world['recovery_codes']->markUsed($world['recovery_codes']->findByHash($user, $hashes[0])['id'], 1500);
            $world['deleted'] = $world['recovery_codes']->deleteAllForUser($user);
            $world['again']   = $world['recovery_codes']->deleteAllForUser($user);
            $world['left']    = Staging::scalar('SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?', [$user]);
            $world['others']  = $world['recovery_codes']->countUnused($other);
            return $world;
        })
    ->assert('all four were deleted, the spent one counted among them', fn(CTGTestState $state) => $state->getSubject()['deleted'], CTGTestPredicates::equals(4))
    ->assert('a second call deletes nothing', fn(CTGTestState $state) => $state->getSubject()['again'], CTGTestPredicates::equals(0))
    ->assert('no row survives for that user', fn(CTGTestState $state) => (int) $state->getSubject()['left'], CTGTestPredicates::equals(0))
    ->assert('and the other user keeps theirs', fn(CTGTestState $state) => $state->getSubject()['others'], CTGTestPredicates::equals(2))
    ;

return $pipelines;

<?php
declare(strict_types=1);

// Staging: CTGMySQLOneTimeTokenStorage against real MySQL.
//
// The contract's distinguishing feature is that lookup is keyed by the
// PAIR (purpose, token_hash) — `uq_ott_purpose_hash` is the constraint,
// and a hash minted for password_reset is invisible to a lookup for
// email_verify. `payload` is a nullable JSON column, which is the one
// place in this schema where a JSON value is a map rather than a list.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

// The one-time token record shape, in Data Shapes key order
$ottKeys = ['id', 'user_id', 'purpose', 'token_hash', 'payload', 'expires_at', 'used_at', 'created_at'];

$ottUser = static fn(array $world, string $email = 'user@example.com'): string
    => $world['users']->insert(Staging::userRecord(['email' => $email]));

$pipelines[] = CTGStagingTest::init('insert assigns a hex id and findByHash returns the whole record, every Data Shapes key present and correctly typed')
    ->stage('mint one email_verify token and look it up', function (CTGTestState $state) use ($ottUser) {
            $world = Staging::storages();
            $user  = $ottUser($world);
            $world['id']     = $world['one_time_tokens']->insert(Staging::oneTimeRecord($user, 'email_verify', [
                'token_hash' => hash('sha256', 'verify-me'),
            ]));
            $world['record'] = $world['one_time_tokens']->findByHash('email_verify', hash('sha256', 'verify-me'));
            return $world;
        })
    ->assert('the returned id is bin2hex of sixteen octets', fn(CTGTestState $state) => $state->getSubject()['id'], Staging::isHexId())
    ->assert('the record carries the eight keys in Data Shapes order', fn(CTGTestState $state) => array_keys($state->getSubject()['record']), CTGTestPredicates::equals($ottKeys))
    ->assert('and is the record just inserted', fn(CTGTestState $state) => $state->getSubject()['record']['id'] === $state->getSubject()['id'], CTGTestPredicates::isTrue())
    ->assert('the purpose round-trips', fn(CTGTestState $state) => $state->getSubject()['record']['purpose'], CTGTestPredicates::equals('email_verify'))
    ->assert('expires_at is an int', fn(CTGTestState $state) => $state->getSubject()['record']['expires_at'], CTGTestPredicates::isType('integer'))
    ->assert('an unused token has used_at null, with the key present', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::isNull())
    ->assert('and an absent payload is null rather than an absent key', fn(CTGTestState $state) => $state->getSubject()['record']['payload'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('findByHash is keyed by the PAIR: the same hash under a different purpose is invisible, and an unminted hash is null')
    ->stage('mint one hash under two purposes and cross-look them up', function (CTGTestState $state) use ($ottUser) {
            $world = Staging::storages();
            $user  = $ottUser($world);
            $shared = hash('sha256', 'shared-secret');
            $world['reset']  = $world['one_time_tokens']->insert(Staging::oneTimeRecord($user, 'password_reset', ['token_hash' => $shared]));
            $world['verify'] = $world['one_time_tokens']->insert(Staging::oneTimeRecord($user, 'email_verify', ['token_hash' => $shared]));
            $world['as_reset']  = $world['one_time_tokens']->findByHash('password_reset', $shared);
            $world['as_verify'] = $world['one_time_tokens']->findByHash('email_verify', $shared);
            $world['as_change'] = $world['one_time_tokens']->findByHash('email_change', $shared);
            $world['unminted']  = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', 'never-minted'));
            return $world;
        })
    ->assert('the reset lookup finds the reset token', fn(CTGTestState $state) => $state->getSubject()['as_reset']['id'] === $state->getSubject()['reset'], CTGTestPredicates::isTrue())
    ->assert('the verify lookup finds the verify token', fn(CTGTestState $state) => $state->getSubject()['as_verify']['id'] === $state->getSubject()['verify'], CTGTestPredicates::isTrue())
    ->assert('a purpose nothing was minted under finds nothing', fn(CTGTestState $state) => $state->getSubject()['as_change'], CTGTestPredicates::isNull())
    ->assert('and an unminted hash is null', fn(CTGTestState $state) => $state->getSubject()['unminted'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('the (purpose, hash) pair is unique: minting the same hash twice under one purpose is refused and reaches the caller as CTGDBError')
    ->stage('mint the same pair twice', function (CTGTestState $state) use ($ottUser) {
            $world = Staging::storages();
            $user  = $ottUser($world);
            $world['one_time_tokens']->insert(Staging::oneTimeRecord($user, 'email_verify', ['token_hash' => hash('sha256', 'x')]));
            $world['second'] = Staging::threw(fn() => $world['one_time_tokens']->insert(
                Staging::oneTimeRecord($user, 'email_verify', ['token_hash' => hash('sha256', 'x')])
            ));
            $world['count'] = Staging::scalar('SELECT COUNT(*) FROM one_time_tokens');
            return $world;
        })
    ->assert('the second mint threw CTGDBError', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ->assert('and one row survives', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('a payload map round-trips through the JSON column with its keys and value types intact')
    ->stage('mint a token carrying a payload', function (CTGTestState $state) use ($ottUser) {
            $world = Staging::storages();
            $world['one_time_tokens']->insert(Staging::oneTimeRecord($ottUser($world), 'email_change', [
                'token_hash' => hash('sha256', 'change-me'),
                'payload'    => ['new_email' => 'new@example.com', 'previous_email' => 'user@example.com'],
            ]));
            $world['record'] = $world['one_time_tokens']->findByHash('email_change', hash('sha256', 'change-me'));
            return $world;
        })
    ->assert('the payload came back as an array', fn(CTGTestState $state) => $state->getSubject()['record']['payload'], CTGTestPredicates::isType('array'))
    ->assert('with its keys', fn(CTGTestState $state) => array_keys($state->getSubject()['record']['payload']), CTGTestPredicates::equals(['new_email', 'previous_email']))
    ->assert('and its values', fn(CTGTestState $state) => $state->getSubject()['record']['payload']['new_email'], CTGTestPredicates::equals('new@example.com'))
    ;

$pipelines[] = CTGStagingTest::init('markUsed is a CONDITIONAL write against the real table — 1 on the call that spends the token, 0 on a second call and on an unknown id, the first caller timestamp survives, and findByHash STILL returns the record afterwards')
    ->stage('spend a token, spend it again, and look it up', function (CTGTestState $state) use ($ottUser) {
            $world = Staging::storages();
            $world['id'] = $world['one_time_tokens']->insert(Staging::oneTimeRecord($ottUser($world), 'password_reset', [
                'token_hash' => hash('sha256', 'reset-me'),
            ]));
            $world['changedFirst'] = $world['one_time_tokens']->markUsed($world['id'], 1500);
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', 'reset-me'));
            $world['changedSecond'] = $world['one_time_tokens']->markUsed($world['id'], 1600);
            $world['after'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', 'reset-me'));
            $world['absent'] = Staging::threw(fn() => $world['one_time_tokens']->markUsed(str_repeat('0', 32), 1500));
            $world['changedAbsent'] = $world['one_time_tokens']->markUsed(str_repeat('0', 32), 1500);
            return $world;
        })
    ->assert('the spent token is still found', fn(CTGTestState $state) => $state->getSubject()['record'], CTGTestPredicates::isNotNull())
    ->assert('the first call reports one row changed', fn(CTGTestState $state) => $state->getSubject()['changedFirst'], CTGTestPredicates::equals(1))
    ->assert('carrying the instant it was spent', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::equals(1500))
    ->assert('a second call changes nothing', fn(CTGTestState $state) => $state->getSubject()['changedSecond'], CTGTestPredicates::equals(0))
    ->assert('and does not overwrite the timestamp of the caller that spent it', fn(CTGTestState $state) => $state->getSubject()['after']['used_at'], CTGTestPredicates::equals(1500))
    ->assert('and marking an absent id raises nothing', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and reports zero rows changed', fn(CTGTestState $state) => $state->getSubject()['changedAbsent'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('invalidateAllForUser spends every unused token of that user AND that purpose, counts only what it changed, and leaves other purposes and other users alone')
    ->stage('invalidate one user\'s outstanding password_reset tokens', function (CTGTestState $state) use ($ottUser) {
            $world = Staging::storages();
            $user  = $ottUser($world, 'a@example.com');
            $other = $ottUser($world, 'b@example.com');
            $world['first']  = $world['one_time_tokens']->insert(Staging::oneTimeRecord($user, 'password_reset', ['token_hash' => hash('sha256', 'r1')]));
            $world['second'] = $world['one_time_tokens']->insert(Staging::oneTimeRecord($user, 'password_reset', ['token_hash' => hash('sha256', 'r2')]));
            $world['spent']  = $world['one_time_tokens']->insert(Staging::oneTimeRecord($user, 'password_reset', ['token_hash' => hash('sha256', 'r3')]));
            $world['one_time_tokens']->markUsed($world['spent'], 1400);
            $world['verify']   = $world['one_time_tokens']->insert(Staging::oneTimeRecord($user, 'email_verify', ['token_hash' => hash('sha256', 'v1')]));
            $world['stranger'] = $world['one_time_tokens']->insert(Staging::oneTimeRecord($other, 'password_reset', ['token_hash' => hash('sha256', 's1')]));
            $world['changed'] = $world['one_time_tokens']->invalidateAllForUser($user, 'password_reset', 2000);
            $world['again']   = $world['one_time_tokens']->invalidateAllForUser($user, 'password_reset', 3000);
            $world['spent_at']    = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', 'r3'))['used_at'];
            $world['first_at']    = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', 'r1'))['used_at'];
            $world['verify_at']   = $world['one_time_tokens']->findByHash('email_verify', hash('sha256', 'v1'))['used_at'];
            $world['stranger_at'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', 's1'))['used_at'];
            return $world;
        })
    ->assert('the two unused tokens were spent, and the already-spent one was not recounted', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(2))
    ->assert('a second call finds nothing left', fn(CTGTestState $state) => $state->getSubject()['again'], CTGTestPredicates::equals(0))
    ->assert('the newly spent token carries this call\'s instant', fn(CTGTestState $state) => $state->getSubject()['first_at'], CTGTestPredicates::equals(2000))
    ->assert('the already-spent one keeps its own', fn(CTGTestState $state) => $state->getSubject()['spent_at'], CTGTestPredicates::equals(1400))
    ->assert('the other purpose is untouched', fn(CTGTestState $state) => $state->getSubject()['verify_at'], CTGTestPredicates::isNull())
    ->assert('and so is the other user', fn(CTGTestState $state) => $state->getSubject()['stranger_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('invalidateAllForUser returns 0 for a user with nothing outstanding, including a user id nothing was ever minted for')
    ->stage('invalidate nothing', function (CTGTestState $state) use ($ottUser) {
            $world = Staging::storages();
            $user  = $ottUser($world);
            $world['no_tokens'] = $world['one_time_tokens']->invalidateAllForUser($user, 'password_reset', 2000);
            $world['no_user']   = $world['one_time_tokens']->invalidateAllForUser(str_repeat('0', 32), 'password_reset', 2000);
            return $world;
        })
    ->assert('a user with no outstanding tokens changes nothing', fn(CTGTestState $state) => $state->getSubject()['no_tokens'], CTGTestPredicates::equals(0))
    ->assert('and neither does an id nothing was minted for', fn(CTGTestState $state) => $state->getSubject()['no_user'], CTGTestPredicates::equals(0))
    ;

return $pipelines;

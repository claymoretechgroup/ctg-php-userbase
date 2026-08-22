<?php
declare(strict_types=1);

// Conformance: Password Change.
//
// Design doc "Conformance Test Cases" -> "Password Change". Five cases:
// the change itself, the two session-revocation shapes, and the two
// rejections. The `current_refresh_token` exception is the whole point
// of the middle two — a user changing their password keeps the session
// they are sitting in, and loses every other one.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// A world holding one active user with three live sessions on it.
$pcWorld = static function (): array {
    $world = Fixture::world(['users' => [Fixture::userRecord()]]);
    $world['sessions'] = [];
    foreach ([['1.1.1.1', 'UA one'], ['2.2.2.2', 'UA two'], ['3.3.3.3', 'UA three']] as $device) {
        $world['sessions'][] = $world['token_lifecycle']->issueRefreshToken('u1', [
            'ip' => $device[0], 'user_agent' => $device[1],
        ]);
    }
    return $world;
};

$pipelines[] = CTGTest::init('Correct current password, valid new password — the hash is updated and the mailer recorded PASSWORD_CHANGED')
    ->stage('change the password', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['result'] = $world['auth']->changePassword([
                'actor'            => Fixture::actor(),
                'current_password' => Fixture::PASSWORD,
                'new_password'     => Fixture::NEW_PASSWORD,
            ]);
            return $world;
        })
    ->assert('the result is exactly {status: "password_changed"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'password_changed']))
    ->assert('the stored hash is the new one', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['password_hash'], CTGTestPredicates::equals('hash:' . Fixture::NEW_PASSWORD))
    ->assert('exactly one PASSWORD_CHANGED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_CHANGED)), CTGTestPredicates::equals(1))
    ->assert('addressed to the account address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_CHANGED)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_CHANGED)[0]['data']), CTGTestPredicates::equals(['changed_at']))
    ;

$pipelines[] = CTGTest::init('With current_refresh_token supplied — every other session is revoked and that one survives')
    ->stage('change the password from inside one of the three sessions', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['auth']->changePassword([
                'actor'                 => Fixture::actor(),
                'current_password'      => Fixture::PASSWORD,
                'new_password'          => Fixture::NEW_PASSWORD,
                'current_refresh_token' => $world['sessions'][1]['token'],
            ]);
            return $world;
        })
    ->assert('exactly one session is left active', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(1))
    ->assert('and it is the one the caller was sitting in', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)[0]['id'] === $state->getSubject()['sessions'][1]['record']['id'], CTGTestPredicates::isTrue())
    ->assert('the other two are revoked', fn(CTGTestState $state) => array_values(array_filter(
            [0, 2],
            fn(int $index): bool => $state->getSubject()['refresh_tokens']->findById($state->getSubject()['sessions'][$index]['record']['id'])['revoked_at'] === null
        )), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Without current_refresh_token — every session is revoked')
    ->stage('change the password with no current token', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['auth']->changePassword([
                'actor'            => Fixture::actor(),
                'current_password' => Fixture::PASSWORD,
                'new_password'     => Fixture::NEW_PASSWORD,
            ]);
            return $world;
        })
    ->assert('nothing is left active', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Wrong current password — rejected, INVALID_CREDENTIALS, and no session is revoked')
    ->stage('change the password with a wrong current one', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->changePassword([
                'actor'            => Fixture::actor(),
                'current_password' => 'wrongpasswordentirely',
                'new_password'     => Fixture::NEW_PASSWORD,
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_CREDENTIALS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ->assert('all three sessions are still active', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(3))
    ->assert('the hash is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['password_hash'], CTGTestPredicates::equals('hash:' . Fixture::PASSWORD))
    ->assert('and nothing was mailed', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('New password failing the policy — rejected with the policy error, and the old hash is unchanged')
    ->stage('change to a too-short password', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->changePassword([
                'actor'            => Fixture::actor(),
                'current_password' => Fixture::PASSWORD,
                'new_password'     => 'short',
            ]));
            return $world;
        })
    ->assert('rejected with the policy error', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PASSWORD_TOO_SHORT'))
    ->assert('the old hash is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['password_hash'], CTGTestPredicates::equals('hash:' . Fixture::PASSWORD))
    ->assert('no session was revoked', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(3))
    ->assert('and nothing was mailed', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

return $pipelines;

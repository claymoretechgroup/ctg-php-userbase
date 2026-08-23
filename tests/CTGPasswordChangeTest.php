<?php
declare(strict_types=1);

// Conformance: Password Change.
//
// Design doc "Conformance Test Cases" -> "Password Change". The change
// itself, the session-revocation shapes, and the two rejections.
//
// Since the 2026-08-23 amendment the caller's own session is identified
// from the ACCESS TOKEN — `sessionOfActor`, reading the `jti` binding
// that `startSession` and `renewSession` write onto the refresh record.
// `changePassword` takes no `current_refresh_token` and no conforming
// client could fill one, so every case about "mine survives" is written
// through Fixture::session(), and every case whose actor is a hand-built
// CTGFixedGrants claim set is a case where the caller CANNOT be
// identified and therefore nothing is spared.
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

$pipelines[] = CTGTest::init('The caller\'s session is identified from the access token alone — three sessions, changePassword carrying only the first login\'s access token: that chain still renews, the other two are rejected, and the count revoked is 2')
    ->stage('log in three times, then change the password from inside the first session', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $world['sessions'] = Fixture::sessions($world, 3);
            $world['auth']->changePassword([
                'actor'            => $world['sessions'][0]['actor'],
                'current_password' => Fixture::PASSWORD,
                'new_password'     => Fixture::NEW_PASSWORD,
            ]);
            return $world;
        })
    ->assert('exactly one session is left active', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10)), CTGTestPredicates::equals(1))
    ->assert('and it is the one the access token named', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10)[0]['access_jti'] === $state->getSubject()['sessions'][0]['jti'], CTGTestPredicates::isTrue())
    ->assert('the first login\'s refresh token still renews', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][0]['token'], 'ip' => '1.1.1.1', 'user_agent' => 'UA 1',
        ])), CTGTestPredicates::equals('NO_THROW'))
    ->assert('the second login\'s refresh token does not', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][1]['token'], 'ip' => '2.2.2.2', 'user_agent' => 'UA 2',
        ])), CTGTestPredicates::notEquals('NO_THROW'))
    ->assert('and neither does the third', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][2]['token'], 'ip' => '3.3.3.3', 'user_agent' => 'UA 3',
        ])), CTGTestPredicates::notEquals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('changePassword with an actor whose jti names no refresh record — succeeds, and EVERY session is revoked including the caller\'s own. Failing to identify the caller spares nothing.')
    ->stage('change the password with a hand-built actor', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $world['sessions'] = Fixture::sessions($world, 3);
            $world['result'] = $world['auth']->changePassword([
                'actor'            => Fixture::actor(),
                'current_password' => Fixture::PASSWORD,
                'new_password'     => Fixture::NEW_PASSWORD,
            ]);
            return $world;
        })
    ->assert('the call succeeded', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'password_changed']))
    ->assert('and nothing is left active', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('changePassword with an actor whose jti names a refresh record belonging to a DIFFERENT user — every session of actor.sub is revoked and the other user\'s record is untouched. A token never spares a session it does not own.')
    ->stage('change u1\'s password carrying a jti bound to u2\'s session', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [
                Fixture::userRecord(['id' => 'u1', 'email' => 'alice@example.com']),
                Fixture::userRecord(['id' => 'u2', 'email' => 'bob@example.com']),
            ]]);
            $world['mine']    = Fixture::sessions($world, 2, 'u1');
            $world['strange'] = Fixture::session($world, 'u2', ['ip' => '9.9.9.9', 'user_agent' => 'Bob UA']);
            $world['auth']->changePassword([
                'actor'            => Fixture::actor(['sub' => 'u1', 'jti' => $world['strange']['jti']]),
                'current_password' => Fixture::PASSWORD,
                'new_password'     => Fixture::NEW_PASSWORD,
            ]);
            return $world;
        })
    ->assert('every one of u1\'s sessions is revoked', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10), CTGTestPredicates::equals([]))
    ->assert('and u2\'s record is untouched', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findById($state->getSubject()['strange']['record']['id'])['revoked_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('renewSession rebinds — log in, refresh once, then changePassword with the access token the REFRESH returned: the chain survives and the other sessions do not. The binding follows the chain forward.')
    ->stage('log in three times, rotate the first chain, then change the password from the renewed token', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $world['sessions'] = Fixture::sessions($world, 3);
            $world['renewed']  = $world['auth']->refresh([
                'refresh_token' => $world['sessions'][0]['token'], 'ip' => '1.1.1.1', 'user_agent' => 'UA 1',
            ])['state'];
            $world['auth']->changePassword([
                'actor'            => $world['jwt']->verify($world['renewed']['access_token'], 'full'),
                'current_password' => Fixture::PASSWORD,
                'new_password'     => Fixture::NEW_PASSWORD,
            ]);
            return $world;
        })
    ->assert('exactly one session is left active', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10)), CTGTestPredicates::equals(1))
    ->assert('and the renewed refresh token still renews', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['renewed']['refresh_token'], 'ip' => '1.1.1.1', 'user_agent' => 'UA 1',
        ])), CTGTestPredicates::equals('NO_THROW'))
    ->assert('while the second login\'s does not', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][1]['token'], 'ip' => '2.2.2.2', 'user_agent' => 'UA 2',
        ])), CTGTestPredicates::notEquals('NO_THROW'))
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

<?php
declare(strict_types=1);

// Conformance: Session Management.
//
// Design doc "Conformance Test Cases" -> "Session Management". The three
// operations share one subject — `actor.sub` — so there is no input by
// which one user could list or revoke another's sessions; the
// SESSION_NOT_OWNED case is what pins that.
//
// The three sessions are minted one second apart, because the ordering
// requirement is `created_at` ascending and a fixed clock would make
// every record tie.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// A world holding one user and three sessions, minted a second apart.
$smWorld = static function (?array $users = null): array {
    $world = Fixture::world(['users' => $users ?? [Fixture::userRecord()]]);
    $world['sessions'] = [];
    foreach ([['1.1.1.1', 'UA one'], ['2.2.2.2', 'UA two'], ['3.3.3.3', 'UA three']] as $index => $device) {
        $world['clock']->set(Fixture::NOW + $index);
        $world['sessions'][] = $world['token_lifecycle']->issueRefreshToken('u1', [
            'ip' => $device[0], 'user_agent' => $device[1],
        ]);
    }
    $world['clock']->set(Fixture::NOW + 10);
    return $world;
};

$pipelines[] = CTGTest::init('listSessions with three active tokens — three summaries ordered by created_at ascending, with current: true on exactly the one matching the supplied token')
    ->stage('list the sessions from inside the second one', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['result'] = $world['auth']->listSessions([
                'actor' => Fixture::actor(),
                'current_refresh_token' => $world['sessions'][1]['token'],
            ]);
            return $world;
        })
    ->assert('three summaries came back', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(3))
    ->assert('ordered by created_at ascending', fn(CTGTestState $state) => array_column($state->getSubject()['result'], 'created_at'), CTGTestPredicates::equals([Fixture::NOW, Fixture::NOW + 1, Fixture::NOW + 2]))
    ->assert('each is the session summary shape', fn(CTGTestState $state) => array_keys($state->getSubject()['result'][0]), CTGTestPredicates::equals(['id', 'ip', 'user_agent', 'created_at', 'last_used_at', 'current']))
    ->assert('exactly one carries current: true', fn(CTGTestState $state) => count(array_filter($state->getSubject()['result'], static fn(array $one): bool => $one['current'] === true)), CTGTestPredicates::equals(1))
    ->assert('and it is the one matching the supplied token', fn(CTGTestState $state) => array_values(array_filter(
            $state->getSubject()['result'],
            static fn(array $one): bool => $one['current'] === true
        ))[0]['id'] === $state->getSubject()['sessions'][1]['record']['id'], CTGTestPredicates::isTrue())
    ->assert('with no current token supplied, none is current', fn(CTGTestState $state) => count(array_filter(
            $state->getSubject()['auth']->listSessions(['actor' => Fixture::actor()]),
            static fn(array $one): bool => $one['current'] === true
        )), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('Summaries contain no token_hash field')
    ->stage('list the sessions', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['result'] = $world['auth']->listSessions(['actor' => Fixture::actor()]);
            return $world;
        })
    ->assert('no summary carries token_hash', fn(CTGTestState $state) => array_values(array_filter(
            $state->getSubject()['result'],
            static fn(array $one): bool => array_key_exists('token_hash', $one)
        )), CTGTestPredicates::equals([]))
    ->assert('and no summary carries the plaintext either', fn(CTGTestState $state) => str_contains(json_encode($state->getSubject()['result']), $state->getSubject()['sessions'][0]['token']), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('revokeSession for an owned session — the record is revoked; a subsequent refresh with that token is rejected')
    ->stage('revoke the first session, then try to refresh with it', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['result'] = $world['auth']->revokeSession([
                'actor' => Fixture::actor(), 'session_id' => $world['sessions'][0]['record']['id'],
            ]);
            $world['refreshType'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $world['sessions'][0]['token'], 'ip' => '1.1.1.1', 'user_agent' => 'UA one',
            ]));
            return $world;
        })
    ->assert('the result is exactly {status: "revoked"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'revoked']))
    ->assert('the record carries revoked_at', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findById($state->getSubject()['sessions'][0]['record']['id'])['revoked_at'], CTGTestPredicates::isNotNull())
    ->assert('a subsequent refresh with that token is rejected', fn(CTGTestState $state) => $state->getSubject()['refreshType'], CTGTestPredicates::notEquals('NO_THROW'))
    ->assert('and the other two sessions are untouched', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10)), CTGTestPredicates::equals(2))
    ;

$pipelines[] = CTGTest::init('revokeSession for a session id that does not exist — rejected, SESSION_NOT_FOUND')
    ->stage('revoke an id nothing minted', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->revokeSession([
                'actor' => Fixture::actor(), 'session_id' => 'rt-nothing',
            ]));
            return $world;
        })
    ->assert('rejected as SESSION_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('SESSION_NOT_FOUND'))
    ->assert('and every session is still active', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10)), CTGTestPredicates::equals(3))
    ;

$pipelines[] = CTGTest::init('revokeSession for a session belonging to another user — rejected, SESSION_NOT_OWNED, and the other user session is untouched')
    ->stage('revoke a session belonging to somebody else', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld([
                Fixture::userRecord(['id' => 'u1', 'email' => 'alice@example.com']),
                Fixture::userRecord(['id' => 'u2', 'email' => 'bob@example.com']),
            ]);
            $world['other'] = $world['token_lifecycle']->issueRefreshToken('u2', ['ip' => '9.9.9.9', 'user_agent' => 'Bob UA']);
            $world['type'] = Fixture::type(fn() => $world['auth']->revokeSession([
                'actor' => Fixture::actor(), 'session_id' => $world['other']['record']['id'],
            ]));
            return $world;
        })
    ->assert('rejected as SESSION_NOT_OWNED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('SESSION_NOT_OWNED'))
    ->assert('and it is distinguished from a missing session', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::notEquals('SESSION_NOT_FOUND'))
    ->assert('the other user session is untouched', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findById($state->getSubject()['other']['record']['id'])['revoked_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('revokeOtherSessions with three active sessions and a current token — returns count: 2, and the current session still refreshes')
    ->stage('revoke everything but the second session', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['result'] = $world['auth']->revokeOtherSessions([
                'actor' => Fixture::actor(),
                'current_refresh_token' => $world['sessions'][1]['token'],
            ]);
            $world['refreshType'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $world['sessions'][1]['token'], 'ip' => '2.2.2.2', 'user_agent' => 'UA two',
            ]));
            return $world;
        })
    ->assert('the result carries the status and the count', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'revoked', 'count' => 2]))
    ->assert('and the current session still refreshes', fn(CTGTestState $state) => $state->getSubject()['refreshType'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('with no current token supplied it revokes everything', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            return $world['auth']->revokeOtherSessions(['actor' => Fixture::actor()]);
        }, CTGTestPredicates::equals(['status' => 'revoked', 'count' => 3]))
    ;

return $pipelines;

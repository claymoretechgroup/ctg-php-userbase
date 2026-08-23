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
// Since the 2026-08-23 amendment none of the three takes a token
// parameter: "mine" is resolved through Session Identity from the
// presented access token's `jti`, so the sessions are started through
// Fixture::sessions() (which goes through `startSession` and therefore
// writes the binding) and the actor is the claim array that session's
// own access token carries.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// A world holding one user and three sessions, minted a second apart
// through startSession — so each carries the access-token binding
// Session Identity reads, and each element is what Fixture::session()
// returns.
$smWorld = static function (?array $users = null): array {
    $world = Fixture::world(['users' => $users ?? [Fixture::userRecord()]]);
    $world['sessions'] = Fixture::sessions($world, 3);
    return $world;
};

$pipelines[] = CTGTest::init('listSessions with three active tokens — three summaries ordered by created_at ascending, with current: true on exactly the one bound to the presented access token jti and false on the other two; no token parameter is supplied')
    ->stage('list the sessions from inside the second one', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['result'] = $world['auth']->listSessions([
                'actor' => $world['sessions'][1]['actor'],
            ]);
            return $world;
        })
    ->assert('three summaries came back', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(3))
    ->assert('ordered by created_at ascending', fn(CTGTestState $state) => array_column($state->getSubject()['result'], 'created_at'), CTGTestPredicates::equals([Fixture::NOW, Fixture::NOW + 1, Fixture::NOW + 2]))
    ->assert('each is the session summary shape', fn(CTGTestState $state) => array_keys($state->getSubject()['result'][0]), CTGTestPredicates::equals(['id', 'ip', 'user_agent', 'created_at', 'last_used_at', 'current']))
    ->assert('exactly one carries current: true', fn(CTGTestState $state) => count(array_filter($state->getSubject()['result'], static fn(array $one): bool => $one['current'] === true)), CTGTestPredicates::equals(1))
    ->assert('and it is the one the access token names', fn(CTGTestState $state) => array_values(array_filter(
            $state->getSubject()['result'],
            static fn(array $one): bool => $one['current'] === true
        ))[0]['id'] === $state->getSubject()['sessions'][1]['record']['id'], CTGTestPredicates::isTrue())
    ->assert('and the other two carry current: false, never an absent key', fn(CTGTestState $state) => array_values(array_filter(
            array_column($state->getSubject()['result'], 'current'),
            static fn(bool $one): bool => $one === false
        )), CTGTestPredicates::equals([false, false]))
    ;

$pipelines[] = CTGTest::init('listSessions with an actor whose jti names no refresh record — every summary comes back with current: false')
    ->stage('list the sessions with a hand-built actor', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['result'] = $world['auth']->listSessions(['actor' => Fixture::actor()]);
            return $world;
        })
    ->assert('three summaries came back', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(3))
    ->assert('and none is current', fn(CTGTestState $state) => array_column($state->getSubject()['result'], 'current'), CTGTestPredicates::equals([false, false, false]))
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

$pipelines[] = CTGTest::init('revokeOtherSessions with three active sessions, called with the first session access token — returns count: 2, that session still refreshes, and the other two do not')
    ->stage('revoke everything but the first session', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['result'] = $world['auth']->revokeOtherSessions([
                'actor' => $world['sessions'][0]['actor'],
            ]);
            $world['refreshType'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $world['sessions'][0]['token'], 'ip' => '1.1.1.1', 'user_agent' => 'UA 1',
            ]));
            return $world;
        })
    ->assert('the result carries the status and the count', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'revoked', 'count' => 2]))
    ->assert('and that session still refreshes', fn(CTGTestState $state) => $state->getSubject()['refreshType'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('the second does not', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][1]['token'], 'ip' => '2.2.2.2', 'user_agent' => 'UA 2',
        ])), CTGTestPredicates::notEquals('NO_THROW'))
    ->assert('and neither does the third', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][2]['token'], 'ip' => '3.3.3.3', 'user_agent' => 'UA 3',
        ])), CTGTestPredicates::notEquals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('revokeOtherSessions with an actor whose jti names no refresh record — returns count: 3; every session including the caller own is revoked')
    ->stage('revoke the others with a hand-built actor', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $world['result'] = $world['auth']->revokeOtherSessions(['actor' => Fixture::actor()]);
            return $world;
        })
    ->assert('the count is three', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'revoked', 'count' => 3]))
    ->assert('and nothing is left active', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Session Identity checks the OWNER, not just the jti — an actor whose sub is one user and whose jti names a refresh record belonging to ANOTHER account identifies no session: revokeOtherSessions spares nothing of the caller own, and the other account session is untouched')
    ->stage('present one user claims carrying another user session jti', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld([
                Fixture::userRecord(['id' => 'u1', 'email' => 'alice@example.com']),
                Fixture::userRecord(['id' => 'u2', 'email' => 'bob@example.com']),
            ]);
            $world['other'] = Fixture::session($world, 'u2', ['ip' => '9.9.9.9', 'user_agent' => 'Bob UA']);
            $world['borrowed'] = array_merge(
                $world['sessions'][0]['actor'],
                ['jti' => $world['other']['actor']['jti']]
            );
            $world['resolved'] = $world['auth']->sessionOfActor($world['borrowed']);
            $world['result']   = $world['auth']->revokeOtherSessions(['actor' => $world['borrowed']]);
            $world['listing']  = $world['auth']->listSessions(['actor' => $world['borrowed']]);
            return $world;
        })
    ->assert('sessionOfActor resolves nothing, because the record user_id is not the actor sub', fn(CTGTestState $state) => $state->getSubject()['resolved'], CTGTestPredicates::isNull())
    ->assert('the jti does name a real record, so the null is the ownership check and not a missing binding', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findByAccessJTI($state->getSubject()['other']['actor']['jti']), CTGTestPredicates::isNotNull())
    ->assert('every one of the caller three sessions is revoked — nothing is spared', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'revoked', 'count' => 3]))
    ->assert('and the caller has nothing left active', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 20), CTGTestPredicates::equals([]))
    ->assert('the OTHER account session was never touched', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findById($state->getSubject()['other']['record']['id'])['revoked_at'], CTGTestPredicates::isNull())
    ->assert('and the listing marks no summary current', fn(CTGTestState $state) => array_filter(array_column($state->getSubject()['listing'], 'current')), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('A STALE access token — one whose chain has since rotated — identifies the superseded record and therefore spares no LIVE session: revokeOtherSessions presented with the pre-rotation jti leaves nothing active, which is the fail-closed direction for an operation whose purpose is to end sessions')
    ->stage('rotate one session chain, then present the pre-rotation access token', function (CTGTestState $state) use ($smWorld) {
            $world = $smWorld();
            $stale = $world['sessions'][0];
            $world['renewed'] = $world['auth']->refresh([
                'refresh_token' => $stale['token'], 'ip' => '1.1.1.1', 'user_agent' => 'UA 1',
            ]);
            $world['staleResolved'] = $world['auth']->sessionOfActor($stale['actor']);
            $world['result'] = $world['auth']->revokeOtherSessions(['actor' => $stale['actor']]);
            return $world;
        })
    ->assert('the stale jti still resolves a record — the binding is not unbound by rotation', fn(CTGTestState $state) => $state->getSubject()['staleResolved'], CTGTestPredicates::isNotNull())
    ->assert('but that record is the revoked predecessor, never the live successor', fn(CTGTestState $state) => $state->getSubject()['staleResolved']['revoked_at'], CTGTestPredicates::isNotNull())
    ->assert('so all three live sessions — the rotated successor included — are revoked', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'revoked', 'count' => 3]))
    ->assert('and nothing is left active', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 20), CTGTestPredicates::equals([]))
    ;

return $pipelines;

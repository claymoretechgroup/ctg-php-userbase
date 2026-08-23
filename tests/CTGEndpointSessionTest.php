<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — sessions.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer": the bodyless
// 204 on an item DELETE, and the session half of "item endpoints take
// their identifier from the query string" together with the
// missing-identifier parameter failure.
//
// The collection/item split is the subject alongside them: /me/sessions
// lists and revokes the others, /me/session?id= acts on exactly one, and
// the singular path is what keeps them distinct.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogin;
use CTG\Userbase\Endpoints\CTGUserbaseMeSession;
use CTG\Userbase\Endpoints\CTGUserbaseMeSessions;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$seWorld = static fn(): array => Fixture::world(['users' => [Fixture::userRecord()]]);

// :: ARRAY -> VOID
// One login, so the world holds a live session
$seLogin = static function (array $world): void {
    Endpoints::serve([
        'world'     => $world,
        'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
        'method'    => 'POST',
        'body'      => ['email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD],
    ]);
};

// :: ARRAY -> ARRAY
// GET /me/sessions
$seList = static fn(array $world): array => Endpoints::serve([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseMeSessions::class, 'GET'],
        [CTGUserbaseMeSessions::class, 'DELETE'],
    ],
    'method' => 'GET',
    'token'  => Fixture::userToken($world),
]);

// :: ARRAY, ARRAY -> ARRAY
// DELETE /me/session?id=
$seRevoke = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseMeSession::class, 'DELETE']],
    'method'    => 'DELETE',
    'token'     => Fixture::userToken($world),
], $options));

// :: ARRAY -> ?STRING
// The id of the first session the listing reported
$seFirstId = static function (array $world) use ($seList): ?string {
    $sessions = Endpoints::result($seList($world));
    return is_array($sessions) && isset($sessions[0]['id']) ? (string) $sessions[0]['id'] : null;
};


// ═══════════════════════════════════════════════════════════════
// THE BODYLESS 204
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('DELETE /me/session?id= for an owned session — 204 with NO body at all, not an empty envelope')
    ->stage('log in twice, then revoke one of the two sessions by id', function (CTGTestState $state) use ($seWorld, $seLogin, $seFirstId, $seRevoke) {
            $world = $seWorld();
            $seLogin($world);
            $world['clock']->advance(1);
            $seLogin($world);
            $id = $seFirstId($world);
            return ['id' => $id, 'response' => $seRevoke($world, ['query' => ['id' => $id]])];
        })
    ->assert('the status is 204', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(204))
    ->assert('nothing at all was written to the body — not "" and not an envelope', fn(CTGTestState $state) => $state->getSubject()['response']['body'], CTGTestPredicates::isNull())
    ->assert('so there is no envelope to decode', fn(CTGTestState $state) => $state->getSubject()['response']['json'], CTGTestPredicates::isNull())
    ->assert('and no Content-Type line went out for a body that does not exist', fn(CTGTestState $state) => $state->getSubject()['response']['server']->getCapturedHeaderValues('Content-Type'), CTGTestPredicates::equals([]))
    ;


// ═══════════════════════════════════════════════════════════════
// THE IDENTIFIER IS AN ORDINARY QUERY PARAMETER
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('/me/session takes its identifier from the query string — the item endpoint of the five that is self-service')
    ->stage('revoke by query id, and try the same id in the body instead', function (CTGTestState $state) use ($seWorld, $seLogin, $seFirstId, $seRevoke) {
            $viaQuery = $seWorld();
            $seLogin($viaQuery);
            $viaQuery['clock']->advance(1);
            $seLogin($viaQuery);
            $queryId = $seFirstId($viaQuery);

            $viaBody = $seWorld();
            $seLogin($viaBody);
            $viaBody['clock']->advance(1);
            $seLogin($viaBody);
            $bodyId = $seFirstId($viaBody);

            return [
                'query' => $seRevoke($viaQuery, ['query' => ['id' => $queryId]]),
                'body'  => $seRevoke($viaBody, ['body' => ['id' => $bodyId]]),
            ];
        })
    ->assert('the query form resolves — 204', fn(CTGTestState $state) => $state->getSubject()['query']['status'], CTGTestPredicates::equals(204))
    ->assert('the body form does not — the id is a query parameter and nothing else', fn(CTGTestState $state) => $state->getSubject()['body']['status'], CTGTestPredicates::equals(400))
    ->assert('and it is reported as a missing required parameter', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['body']), CTGTestPredicates::equals(['id' => 'Required']))
    ;

$pipelines[] = CTGTest::init('DELETE /me/session with its identifier missing — 400 with { success: false, result: { id: "Required" } }; the identifier is an ordinary query parameter, not a routing concern')
    ->stage('revoke with no id at all', function (CTGTestState $state) use ($seWorld, $seLogin, $seRevoke) {
            $world = $seWorld();
            $seLogin($world);
            return ['response' => $seRevoke($world), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('success is false', fn(CTGTestState $state) => Endpoints::success($state->getSubject()['response']), CTGTestPredicates::isFalse())
    ->assert('and the result is the ordinary parameter-failure shape', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['id' => 'Required']))
    ->assert('the operation never ran — no refresh token was read', fn(CTGTestState $state) => $state->getSubject()['world']['refresh_tokens']->calls('findById'), CTGTestPredicates::equals(0))
    ;


// ═══════════════════════════════════════════════════════════════
// COLLECTION AND ITEM ARE DIFFERENT ENDPOINTS
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('GET /me/sessions lists and DELETE /me/session?id= acts on one — the singular/plural split is what keeps the collection and the item distinct')
    ->stage('log in twice, list, revoke one, list again', function (CTGTestState $state) use ($seWorld, $seLogin, $seList, $seFirstId, $seRevoke) {
            $world = $seWorld();
            $seLogin($world);
            $world['clock']->advance(1);
            $seLogin($world);
            $before = Endpoints::result($seList($world));
            $seRevoke($world, ['query' => ['id' => $seFirstId($world)]]);
            $after = Endpoints::result($seList($world));
            return ['before' => $before, 'after' => $after];
        })
    ->assert('the listing reported two live sessions', fn(CTGTestState $state) => count($state->getSubject()['before'] ?? []), CTGTestPredicates::equals(2))
    ->assert('and one after the item DELETE', fn(CTGTestState $state) => count($state->getSubject()['after'] ?? []), CTGTestPredicates::equals(1))
    ;

return $pipelines;

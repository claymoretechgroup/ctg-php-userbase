<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — administration of users.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer": the user item
// endpoint's query identifier, the 201 on the collection POST, the
// permission predicates on /admin/users and /admin/user, the
// scoping-is-invisible case, the 401/403 boundary asserted as a set, and
// the rule that the permission check precedes every read.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAdminUser;
use CTG\Userbase\Endpoints\CTGUserbaseAdminUsers;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// Two accounts and one group, so a scoped actor has somewhere to belong
// and someone to be refused
$auWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users' => [
        Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com']),
        Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com']),
    ],
    'roles'  => [Fixture::roleRecord('user', Fixture::USER_PERMISSIONS)],
    'groups' => [Fixture::groupRecord('east', [])],
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/users collection, both verbs composed
$auCollection = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminUsers::class, 'GET'],
        [CTGUserbaseAdminUsers::class, 'POST'],
    ],
    'method' => 'GET',
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/user item, all three verbs composed
$auItem = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminUser::class, 'GET'],
        [CTGUserbaseAdminUser::class, 'PATCH'],
        [CTGUserbaseAdminUser::class, 'DELETE'],
    ],
    'method' => 'GET',
], $options));


// ═══════════════════════════════════════════════════════════════
// THE ITEM ENDPOINT TAKES ITS IDENTIFIER FROM THE QUERY STRING
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('GET /admin/user?id=u1 returns that user\'s profile; the identifier rides in the query string and nowhere else')
    ->stage('read one account by query id, and try the same id in the body', function (CTGTestState $state) use ($auWorld, $auItem) {
            $world = $auWorld();
            $token = Fixture::adminToken($world);
            return [
                'query' => $auItem($world, ['token' => $token, 'query' => ['id' => 'u1']]),
                'body'  => $auItem($world, ['token' => $token, 'body' => ['id' => 'u1']]),
            ];
        })
    ->assert('the query form answers 200', fn(CTGTestState $state) => $state->getSubject()['query']['status'], CTGTestPredicates::equals(200))
    ->assert('with that account\'s profile', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['query']) ?? [])['id'] ?? null, CTGTestPredicates::equals('u1'))
    ->assert('and its email', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['query']) ?? [])['email'] ?? null, CTGTestPredicates::equals('one@example.com'))
    ->assert('the body form is a parameter failure — the id is not read from a body', fn(CTGTestState $state) => $state->getSubject()['body']['status'], CTGTestPredicates::equals(400))
    ->assert('keyed id', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['body']), CTGTestPredicates::equals(['id' => 'Required']))
    ;

$pipelines[] = CTGTest::init('The collection and the item are different endpoints — an id on /admin/users is not an item read, which is what the singular path buys')
    ->stage('list with an id in the query anyway', function (CTGTestState $state) use ($auWorld, $auCollection) {
            $world = $auWorld();
            return $auCollection($world, ['token' => Fixture::adminToken($world), 'query' => ['id' => 'u1']]);
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('and the whole collection came back, not one profile', fn(CTGTestState $state) => count(Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::equals(2))
    ;

$pipelines[] = CTGTest::init('GET /admin/user with its identifier missing — 400 with { success: false, result: { id: "Required" } }, the same parameter-failure shape as any other missing required parameter')
    ->stage('read an item with no id', function (CTGTestState $state) use ($auWorld, $auItem) {
            $world = $auWorld();
            return ['response' => $auItem($world, ['token' => Fixture::adminToken($world)]), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('the result is the parameter-failure map', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['id' => 'Required']))
    ->assert('and the operation never ran', fn(CTGTestState $state) => $state->getSubject()['world']['users']->calls('findById'), CTGTestPredicates::equals(0))
    ;


// ═══════════════════════════════════════════════════════════════
// THE COLLECTION POST
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /admin/users on success — 201, the envelope carries the profile')
    ->stage('create an account', function (CTGTestState $state) use ($auWorld, $auCollection) {
            $world = $auWorld();
            return $auCollection($world, [
                'token'  => Fixture::adminToken($world),
                'method' => 'POST',
                'body'   => ['email' => 'three@example.com', 'password' => Fixture::PASSWORD],
            ]);
        })
    ->assert('the status is 201', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(201))
    ->assert('success is true', fn(CTGTestState $state) => Endpoints::success($state->getSubject()), CTGTestPredicates::isTrue())
    ->assert('the envelope carries the new account\'s profile', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['email'] ?? null, CTGTestPredicates::equals('three@example.com'))
    ->assert('with a storage-assigned id', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['id'] ?? null, CTGTestPredicates::isNotNull())
    ->assert('and no password hash', fn(CTGTestState $state) => array_key_exists('password_hash', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isFalse())
    ;


// ═══════════════════════════════════════════════════════════════
// PERMISSION PREDICATES
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('GET /admin/users with a token carrying users:read — 200')
    ->stage('list with exactly that one permission', function (CTGTestState $state) use ($auWorld, $auCollection) {
            $world = $auWorld();
            return $auCollection($world, ['token' => Fixture::accessToken($world, ['permissions' => ['users:read']])]);
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('and the listing came back', fn(CTGTestState $state) => count(Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::equals(2))
    ;

$pipelines[] = CTGTest::init('GET /admin/users with a valid full token carrying NO permissions — 403 with the operation failure shape, distinguishable from the 401 a missing token gets')
    ->stage('list with a permissionless token, and again with none at all', function (CTGTestState $state) use ($auWorld, $auCollection) {
            $world = $auWorld();
            return [
                'denied'  => $auCollection($world, ['token' => Fixture::accessToken($world)]),
                'missing' => $auCollection($auWorld()),
            ];
        })
    ->assert('the status is 403', fn(CTGTestState $state) => $state->getSubject()['denied']['status'], CTGTestPredicates::equals(403))
    ->assert('the result is a map, not the plain-string authorization shape', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['denied']), CTGTestPredicates::isType('array'))
    ->assert('carrying type PERMISSION_DENIED', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['denied']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the message Insufficient permissions', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['denied']) ?? [])['message'] ?? null, CTGTestPredicates::equals('Insufficient permissions'))
    ->assert('while a missing token gets 401', fn(CTGTestState $state) => $state->getSubject()['missing']['status'], CTGTestPredicates::equals(401))
    ->assert('and the two bodies differ — the split is observable', fn(CTGTestState $state) => $state->getSubject()['denied']['body'] !== $state->getSubject()['missing']['body'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('GET /admin/users with a token carrying users:create but not users:read — 403; permissions do not imply one another')
    ->stage('list with the sibling permission only', function (CTGTestState $state) use ($auWorld, $auCollection) {
            $world = $auWorld();
            return $auCollection($world, ['token' => Fixture::accessToken($world, ['permissions' => ['users:create']])]);
        })
    ->assert('the status is 403', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(403))
    ->assert('with PERMISSION_DENIED', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('The 401/403 boundary, asserted as a set: a missing, garbage, expired and mfa_pending token all answer 401 with the identical plain-string body, and a valid full token without the permission answers 403. Five requests, two distinct responses.')
    ->stage('make the five requests against one gated endpoint', function (CTGTestState $state) use ($auWorld, $auCollection) {
            $expiredWorld = $auWorld();
            $expiredToken = Fixture::accessToken($expiredWorld, ['permissions' => ['users:read']]);
            $expiredWorld['clock']->advance(
                Fixture::SCALARS['access_ttl'] + Fixture::SCALARS['leeway_seconds'] + 1
            );
            $scopeWorld = $auWorld();
            $denyWorld  = $auWorld();
            return [
                'missing' => $auCollection($auWorld()),
                'garbage' => $auCollection($auWorld(), ['token' => Fixture::garbageToken()]),
                'expired' => $auCollection($expiredWorld, ['token' => $expiredToken]),
                'pending' => $auCollection($scopeWorld, [
                    'token' => Fixture::accessToken($scopeWorld, ['permissions' => ['users:read']], 'mfa_pending'),
                ]),
                'denied' => $auCollection($denyWorld, ['token' => Fixture::accessToken($denyWorld)]),
            ];
        })
    ->assert('four of the five answer 401', function (CTGTestState $state) {
            $subject = $state->getSubject();
            return array_map(
                static fn(string $key): ?int => $subject[$key]['status'],
                ['missing', 'garbage', 'expired', 'pending']
            ) === [401, 401, 401, 401];
        }, CTGTestPredicates::isTrue())
    ->assert('with one body between them', function (CTGTestState $state) {
            $subject = $state->getSubject();
            $bodies = array_map(
                static fn(string $key): ?string => $subject[$key]['body'],
                ['missing', 'garbage', 'expired', 'pending']
            );
            return count(array_unique($bodies, SORT_REGULAR)) === 1;
        }, CTGTestPredicates::isTrue())
    ->assert('the fifth answers 403', fn(CTGTestState $state) => $state->getSubject()['denied']['status'], CTGTestPredicates::equals(403))
    ->assert('with the operation failure body', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['denied']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the split falls exactly on "is this token good?"', fn(CTGTestState $state) => $state->getSubject()['denied']['body'] !== $state->getSubject()['missing']['body'], CTGTestPredicates::isTrue())
    ;


// ═══════════════════════════════════════════════════════════════
// SCOPING IS INVISIBLE, AND THE PERMISSION CHECK COMES FIRST
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('GET /admin/user?id= for a user sharing no group with a scoped-only actor — 403 with the ordinary PERMISSION_DENIED envelope, byte-identical to the response for an actor lacking users:read entirely')
    ->stage('read a foreign account as a scoped-only actor, and as an actor with no permission at all', function (CTGTestState $state) use ($auWorld, $auItem) {
            $scopedWorld = $auWorld();
            $bareWorld   = $auWorld();
            return [
                'scoped' => $auItem($scopedWorld, [
                    'token' => Fixture::accessToken($scopedWorld, [
                        'sub'                => 'u1',
                        'scoped_permissions' => ['users:read'],
                        'group_ids'          => [1],
                    ]),
                    'query' => ['id' => 'u2'],
                ]),
                'bare' => $auItem($bareWorld, [
                    'token' => Fixture::accessToken($bareWorld, ['sub' => 'u1']),
                    'query' => ['id' => 'u2'],
                ]),
            ];
        })
    ->assert('the scoped actor gets 403', fn(CTGTestState $state) => $state->getSubject()['scoped']['status'], CTGTestPredicates::equals(403))
    ->assert('with the ordinary PERMISSION_DENIED envelope', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['scoped']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the actor with no permission gets 403 too', fn(CTGTestState $state) => $state->getSubject()['bare']['status'], CTGTestPredicates::equals(403))
    ->assert('and the two bodies are byte-identical — the response says nothing about group membership', fn(CTGTestState $state) => $state->getSubject()['scoped']['body'] === $state->getSubject()['bare']['body'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('The permission check precedes every read: GET /admin/user?id= for a NON-EXISTENT id, called with a token lacking users:read — 403, not 404. A caller without the permission cannot probe for which ids exist.')
    ->stage('read an id that does not exist, without the permission', function (CTGTestState $state) use ($auWorld, $auItem) {
            $world  = $auWorld();
            $absent = $auItem($world, [
                'token' => Fixture::accessToken($world, ['sub' => 'u1']),
                'query' => ['id' => 'no-such-user'],
            ]);
            $present = $auItem($world, [
                'token' => Fixture::accessToken($world, ['sub' => 'u1']),
                'query' => ['id' => 'u2'],
            ]);
            return ['absent' => $absent, 'present' => $present, 'world' => $world];
        })
    ->assert('the status is 403, not 404', fn(CTGTestState $state) => $state->getSubject()['absent']['status'], CTGTestPredicates::equals(403))
    ->assert('with PERMISSION_DENIED', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['absent']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('byte-identical to the same request for an id that does exist', fn(CTGTestState $state) => $state->getSubject()['absent']['body'] === $state->getSubject()['present']['body'], CTGTestPredicates::isTrue())
    ->assert('and no read happened at all', fn(CTGTestState $state) => $state->getSubject()['world']['users']->calls('findById'), CTGTestPredicates::equals(0))
    ;

return $pipelines;

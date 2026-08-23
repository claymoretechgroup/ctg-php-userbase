<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — groups and group membership.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer": the
// groups:read predicate on the collection, the 201 on the collection
// POST, the groups:update predicate on the item PATCH, the two answers
// an unknown group id earns (404 for a global holder, 403 for a scoped
// one, and the scoped answer byte-identical to a foreign group), the
// membership endpoint's two query identifiers, its 200 and its 204, its
// missing-user_id parameter failure, and the rule that membership is
// authorized against the GROUP.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000. Group ids
// are the memory double's counter from 1 in seeding order.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAdminGroup;
use CTG\Userbase\Endpoints\CTGUserbaseAdminGroupMember;
use CTG\Userbase\Endpoints\CTGUserbaseAdminGroups;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// Two groups — `east` is id 1 and `west` is id 2 — and two accounts, so
// a scoped actor can belong to one group and be refused the other
$agWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users' => [
        Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com', 'group_ids' => [1]]),
        Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com']),
    ],
    'permissions' => [Fixture::permissionRecord('posts:read')],
    'roles'       => [Fixture::roleRecord('editor', ['posts:read'])],
    'groups'      => [
        Fixture::groupRecord('east', ['editor']),   // id 1
        Fixture::groupRecord('west', ['editor']),   // id 2
    ],
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/groups collection
$agCollection = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminGroups::class, 'GET'],
        [CTGUserbaseAdminGroups::class, 'POST'],
    ],
    'method' => 'GET',
    'token'  => Fixture::adminToken($world),
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/group item, all three verbs composed — the case that
// declares `id` on GET, PATCH and DELETE alike, which composition keeps
// separate rather than deduplicating
$agItem = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminGroup::class, 'GET'],
        [CTGUserbaseAdminGroup::class, 'PATCH'],
        [CTGUserbaseAdminGroup::class, 'DELETE'],
    ],
    'method' => 'GET',
    'token'  => Fixture::adminToken($world),
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/group/member relationship endpoint
$agMember = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminGroupMember::class, 'POST'],
        [CTGUserbaseAdminGroupMember::class, 'DELETE'],
    ],
    'method' => 'POST',
    'token'  => Fixture::adminToken($world),
], $options));


// ═══════════════════════════════════════════════════════════════
// THE COLLECTION
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('GET /admin/groups with a token carrying groups:read — 200 with the group entries; with a token carrying every permission except groups:read — 403')
    ->stage('list with the permission and without it', function (CTGTestState $state) use ($agWorld, $agCollection) {
            $allowed = $agWorld();
            $refused = $agWorld();
            return [
                'allowed' => $agCollection($allowed, ['token' => Fixture::accessToken($allowed, ['permissions' => ['groups:read']])]),
                'refused' => $agCollection($refused, ['token' => Fixture::adminTokenWithout($refused, ['groups:read'])]),
            ];
        })
    ->assert('the holder gets 200', fn(CTGTestState $state) => $state->getSubject()['allowed']['status'], CTGTestPredicates::equals(200))
    ->assert('with both group entries', fn(CTGTestState $state) => count(Endpoints::result($state->getSubject()['allowed']) ?? []), CTGTestPredicates::equals(2))
    ->assert('each carrying its storage-assigned id', fn(CTGTestState $state) => array_column(Endpoints::result($state->getSubject()['allowed']) ?? [], 'id'), CTGTestPredicates::equals([1, 2]))
    ->assert('the non-holder gets 403', fn(CTGTestState $state) => $state->getSubject()['refused']['status'], CTGTestPredicates::equals(403))
    ->assert('with PERMISSION_DENIED — fifteen of sixteen permissions is still a refusal', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['refused']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('POST /admin/groups on success — 201, the envelope carries the group entry with its storage-assigned id')
    ->stage('create a group', function (CTGTestState $state) use ($agWorld, $agCollection) {
            return $agCollection($agWorld(), [
                'method' => 'POST',
                'body'   => ['name' => 'north'],
            ]);
        })
    ->assert('the status is 201', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(201))
    ->assert('the envelope carries the group entry', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['name'] ?? null, CTGTestPredicates::equals('north'))
    ->assert('with the id storage assigned it', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['id'] ?? null, CTGTestPredicates::equals(3))
    ->assert('and the core\'s own default for the omitted roles list', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['roles'] ?? null, CTGTestPredicates::equals([]))
    ;


// ═══════════════════════════════════════════════════════════════
// THE ITEM
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('PATCH /admin/group?id= with a token carrying groups:read but not groups:update — 403')
    ->stage('rename a group with the read permission only', function (CTGTestState $state) use ($agWorld, $agItem) {
            $world = $agWorld();
            return ['response' => $agItem($world, [
                'method' => 'PATCH',
                'query'  => ['id' => '1'],
                'body'   => ['name' => 'renamed'],
                'token'  => Fixture::accessToken($world, ['permissions' => ['groups:read']]),
            ]), 'world' => $world];
        })
    ->assert('the status is 403', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(403))
    ->assert('with PERMISSION_DENIED', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the group keeps its name', fn(CTGTestState $state) => $state->getSubject()['world']['groups']->findById(1)['name'], CTGTestPredicates::equals('east'))
    ;

$pipelines[] = CTGTest::init('DELETE /admin/group?id= for an unknown id, with a token carrying groups:delete in permissions — 404, "Resource not found"')
    ->stage('delete a group id that does not exist, as a global holder', function (CTGTestState $state) use ($agWorld, $agItem) {
            $world = $agWorld();
            return $agItem($world, [
                'method' => 'DELETE',
                'query'  => ['id' => '99'],
                'token'  => Fixture::accessToken($world, ['permissions' => ['groups:delete']]),
            ]);
        })
    ->assert('the status is 404', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(404))
    ->assert('with the generic message', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['message'] ?? null, CTGTestPredicates::equals('Resource not found'))
    ->assert('carrying the type', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['type'] ?? null, CTGTestPredicates::equals('GROUP_NOT_FOUND'))
    ->assert('and no details in either exposure setting', fn(CTGTestState $state) => array_key_exists('details', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The same request with a token carrying groups:delete only in scoped_permissions — 403, byte-identical to the response for a group that exists outside the caller\'s memberships. Two requests, one response: a scoped caller cannot tell absent from foreign.')
    ->stage('delete an absent group and a foreign group, both as a scoped-only holder', function (CTGTestState $state) use ($agWorld, $agItem) {
            $absentWorld  = $agWorld();
            $foreignWorld = $agWorld();
            $scoped = static fn(array $world): string => Fixture::accessToken($world, [
                'sub'                => 'u1',
                'scoped_permissions' => ['groups:delete'],
                'group_ids'          => [1],
            ]);
            return [
                'absent' => $agItem($absentWorld, [
                    'method' => 'DELETE', 'query' => ['id' => '99'], 'token' => $scoped($absentWorld),
                ]),
                'foreign' => $agItem($foreignWorld, [
                    'method' => 'DELETE', 'query' => ['id' => '2'], 'token' => $scoped($foreignWorld),
                ]),
            ];
        })
    ->assert('the absent id answers 403, not 404', fn(CTGTestState $state) => $state->getSubject()['absent']['status'], CTGTestPredicates::equals(403))
    ->assert('with PERMISSION_DENIED', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['absent']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the foreign id answers 403 too', fn(CTGTestState $state) => $state->getSubject()['foreign']['status'], CTGTestPredicates::equals(403))
    ->assert('and the two bodies are byte-identical', fn(CTGTestState $state) => $state->getSubject()['absent']['body'] === $state->getSubject()['foreign']['body'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('GET /admin/group?id= takes its identifier from the query string; absent, it is a 400 { id: "Required" }')
    ->stage('read a group by query id, and again with no id', function (CTGTestState $state) use ($agWorld, $agItem) {
            $world  = $agWorld();
            $bare   = $agWorld();
            return [
                'named' => $agItem($world, ['query' => ['id' => '1']]),
                'bare'  => $agItem($bare),
                'world' => $bare,
            ];
        })
    ->assert('the query form answers 200', fn(CTGTestState $state) => $state->getSubject()['named']['status'], CTGTestPredicates::equals(200))
    ->assert('with that group entry', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['named']) ?? [])['name'] ?? null, CTGTestPredicates::equals('east'))
    ->assert('the decimal-string form the query carries was handed to the core as an int', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['named']) ?? [])['id'] ?? null, CTGTestPredicates::equals(1))
    ->assert('the missing identifier is a 400 keyed id', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['bare']), CTGTestPredicates::equals(['id' => 'Required']))
    ->assert('and nothing was read', fn(CTGTestState $state) => $state->getSubject()['world']['groups']->calls('findById'), CTGTestPredicates::equals(0))
    ;


// ═══════════════════════════════════════════════════════════════
// MEMBERSHIP — BOTH IDENTIFIERS RIDE IN THE QUERY STRING
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /admin/group/member?id=&user_id= on success — 200, { success: true, result: { status: "member_added" } }')
    ->stage('add an account to a group', function (CTGTestState $state) use ($agWorld, $agMember) {
            $world = $agWorld();
            return ['response' => $agMember($world, ['query' => ['id' => '2', 'user_id' => 'u2']]), 'world' => $world];
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(200))
    ->assert('success is true', fn(CTGTestState $state) => Endpoints::success($state->getSubject()['response']), CTGTestPredicates::isTrue())
    ->assert('with the status shape in the envelope', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['status' => 'member_added']))
    ->assert('and the membership was really written', fn(CTGTestState $state) => $state->getSubject()['world']['users']->findById('u2')['group_ids'], CTGTestPredicates::equals([2]))
    ;

$pipelines[] = CTGTest::init('DELETE /admin/group/member?id=&user_id= on success — 204 with NO body at all')
    ->stage('remove an account from a group it belongs to', function (CTGTestState $state) use ($agWorld, $agMember) {
            $world = $agWorld();
            return ['response' => $agMember($world, [
                'method' => 'DELETE',
                'query'  => ['id' => '1', 'user_id' => 'u1'],
            ]), 'world' => $world];
        })
    ->assert('the status is 204', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(204))
    ->assert('nothing at all was written to the body — the core\'s member_removed shape is discarded', fn(CTGTestState $state) => $state->getSubject()['response']['body'], CTGTestPredicates::isNull())
    ->assert('and the membership is gone', fn(CTGTestState $state) => $state->getSubject()['world']['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('POST /admin/group/member with id present and user_id missing — 400, { success: false, result: { user_id: "Required" } }; the operation never runs')
    ->stage('add a member without naming one', function (CTGTestState $state) use ($agWorld, $agMember) {
            $world = $agWorld();
            return ['response' => $agMember($world, ['query' => ['id' => '1']]), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('the result names only the missing identifier', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['user_id' => 'Required']))
    ->assert('the operation never ran — no group was read', fn(CTGTestState $state) => $state->getSubject()['world']['groups']->calls('findById'), CTGTestPredicates::equals(0))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['world']['users']->calls('update'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /admin/group/member?id=&user_id= with a token carrying users:update but not groups:update — 403. Membership is authorized against the group.')
    ->stage('add a member with the user permission instead of the group one', function (CTGTestState $state) use ($agWorld, $agMember) {
            $world = $agWorld();
            return ['response' => $agMember($world, [
                'query' => ['id' => '2', 'user_id' => 'u2'],
                'token' => Fixture::accessToken($world, ['permissions' => ['users:update']]),
            ]), 'world' => $world];
        })
    ->assert('the status is 403', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(403))
    ->assert('with PERMISSION_DENIED', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and no membership was written', fn(CTGTestState $state) => $state->getSubject()['world']['users']->findById('u2')['group_ids'], CTGTestPredicates::equals([]))
    ;

return $pipelines;

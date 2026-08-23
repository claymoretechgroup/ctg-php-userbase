<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — administration of roles.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer": the three
// `scoped` parameter cases (absent on POST, absent on PUT, and the
// uncoerced string), the roles:delete permission predicate, and the role
// item endpoint's query identifier.
//
// `scoped` is the case that matters most here: at the boundary a
// required parameter's absence is a parameter failure (400), while the
// same absence reaching createRole directly is INVALID_ARGUMENT (422).
// Both are correct and both are asserted — the 422 half lives in
// CTGRoleCRUDTest, which calls the operation directly.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAdminRole;
use CTG\Userbase\Endpoints\CTGUserbaseAdminRoles;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// One registered application permission and one role holding it, so a
// create and an update both have something legitimate to name
$arWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users'       => [Fixture::userRecord()],
    'permissions' => [
        Fixture::permissionRecord('posts:read'),
        Fixture::permissionRecord('posts:write'),
    ],
    'roles' => [Fixture::roleRecord('editor', ['posts:read'])],
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/roles collection
$arCollection = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminRoles::class, 'GET'],
        [CTGUserbaseAdminRoles::class, 'POST'],
    ],
    'method' => 'GET',
    'token'  => Fixture::adminToken($world),
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/role item
$arItem = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminRole::class, 'PUT'],
        [CTGUserbaseAdminRole::class, 'DELETE'],
    ],
    'method' => 'PUT',
    'token'  => Fixture::adminToken($world),
], $options));


// ═══════════════════════════════════════════════════════════════
// THE `scoped` FLAG IS REQUIRED, AND IS NOT COERCED
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /admin/roles with name and permissions but NO scoped — 400, { success: false, result: { scoped: "Required" } }; the operation never runs')
    ->stage('create a role without the flag', function (CTGTestState $state) use ($arWorld, $arCollection) {
            $world = $arWorld();
            return ['response' => $arCollection($world, [
                'method' => 'POST',
                'body'   => ['name' => 'writer', 'permissions' => ['posts:write']],
            ]), 'world' => $world];
        })
    ->assert('the status is 400, not the 422 the core would give a direct caller', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('success is false', fn(CTGTestState $state) => Endpoints::success($state->getSubject()['response']), CTGTestPredicates::isFalse())
    ->assert('and the result is exactly the parameter-failure map keyed scoped', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['scoped' => 'Required']))
    ->assert('the operation never ran — nothing was written', fn(CTGTestState $state) => $state->getSubject()['world']['roles']->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('and no role was looked up either', fn(CTGTestState $state) => $state->getSubject()['world']['roles']->calls('findByName'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('PUT /admin/role?name= with permissions but no scoped — 400 with the identical shape, keyed scoped')
    ->stage('update a role without the flag, and compare with the create refusal', function (CTGTestState $state) use ($arWorld, $arCollection, $arItem) {
            $updateWorld = $arWorld();
            $createWorld = $arWorld();
            return [
                'update' => $arItem($updateWorld, [
                    'query' => ['name' => 'editor'],
                    'body'  => ['permissions' => ['posts:read', 'posts:write']],
                ]),
                'create' => $arCollection($createWorld, [
                    'method' => 'POST',
                    'body'   => ['name' => 'writer', 'permissions' => ['posts:write']],
                ]),
                'world' => $updateWorld,
            ];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['update']['status'], CTGTestPredicates::equals(400))
    ->assert('keyed scoped', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['update']), CTGTestPredicates::equals(['scoped' => 'Required']))
    ->assert('identical to the create refusal', fn(CTGTestState $state) => $state->getSubject()['update']['body'] === $state->getSubject()['create']['body'], CTGTestPredicates::isTrue())
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['world']['roles']->calls('update'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /admin/roles with scoped: "true" — 400, keyed scoped; the parameter is a boolean and the string is not coerced')
    ->stage('create a role with the string "true", and with the other lenient-boolean spellings', function (CTGTestState $state) use ($arWorld, $arCollection) {
            $submit = static fn(mixed $value): array => $arCollection($arWorld(), [
                'method' => 'POST',
                'body'   => ['name' => 'writer', 'permissions' => ['posts:write'], 'scoped' => $value],
            ]);
            return [
                'string_true'  => $submit('true'),
                'string_false' => $submit('false'),
                'zero'         => $submit(0),
                'one'          => $submit(1),
                'null'         => $submit(null),
                'real_false'   => $submit(false),
            ];
        })
    ->assert('the string "true" is a 400', fn(CTGTestState $state) => $state->getSubject()['string_true']['status'], CTGTestPredicates::equals(400))
    ->assert('keyed scoped', fn(CTGTestState $state) => array_keys(Endpoints::result($state->getSubject()['string_true']) ?? []), CTGTestPredicates::equals(['scoped']))
    ->assert('and so are "false", 0, 1 and null — a lenient boolean would have accepted every one', function (CTGTestState $state) {
            $subject = $state->getSubject();
            return array_map(
                static fn(string $key): ?int => $subject[$key]['status'],
                ['string_false', 'zero', 'one', 'null']
            ) === [400, 400, 400, 400];
        }, CTGTestPredicates::isTrue())
    ->assert('while the real boolean false is accepted', fn(CTGTestState $state) => $state->getSubject()['real_false']['status'], CTGTestPredicates::equals(201))
    ;


// ═══════════════════════════════════════════════════════════════
// THE COLLECTION POST AND THE ITEM'S QUERY IDENTIFIER
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /admin/roles on success — 201, the envelope carries the role entry')
    ->stage('create a role', function (CTGTestState $state) use ($arWorld, $arCollection) {
            return $arCollection($arWorld(), [
                'method' => 'POST',
                'body'   => ['name' => 'writer', 'permissions' => ['posts:write'], 'scoped' => false],
            ]);
        })
    ->assert('the status is 201', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(201))
    ->assert('the envelope carries the role entry', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['name'] ?? null, CTGTestPredicates::equals('writer'))
    ->assert('with its permissions', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['permissions'] ?? null, CTGTestPredicates::equals(['posts:write']))
    ->assert('and its scope flag', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['scoped'] ?? null, CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The role item endpoint takes its identifier from the query string, keyed name; absent, it is a 400 { name: "Required" }')
    ->stage('delete by query name, and delete with no name at all', function (CTGTestState $state) use ($arWorld, $arItem) {
            $named   = $arWorld();
            $unnamed = $arWorld();
            return [
                'named'   => $arItem($named, ['method' => 'DELETE', 'query' => ['name' => 'editor']]),
                'unnamed' => $arItem($unnamed, ['method' => 'DELETE']),
                'world'   => $unnamed,
            ];
        })
    ->assert('the query form resolves — 204 with no body', fn(CTGTestState $state) => $state->getSubject()['named']['status'], CTGTestPredicates::equals(204))
    ->assert('and carries no body at all', fn(CTGTestState $state) => $state->getSubject()['named']['body'], CTGTestPredicates::isNull())
    ->assert('the missing identifier is a 400', fn(CTGTestState $state) => $state->getSubject()['unnamed']['status'], CTGTestPredicates::equals(400))
    ->assert('keyed name', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['unnamed']), CTGTestPredicates::equals(['name' => 'Required']))
    ->assert('and the operation never ran', fn(CTGTestState $state) => $state->getSubject()['world']['roles']->calls('delete'), CTGTestPredicates::equals(0))
    ;


// ═══════════════════════════════════════════════════════════════
// PERMISSION PREDICATE
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('DELETE /admin/role?name= with a token carrying every permission except roles:delete — 403')
    ->stage('delete a role with fifteen of the sixteen admin permissions', function (CTGTestState $state) use ($arWorld, $arItem) {
            $world = $arWorld();
            return ['response' => $arItem($world, [
                'method' => 'DELETE',
                'query'  => ['name' => 'editor'],
                'token'  => Fixture::adminTokenWithout($world, ['roles:delete']),
            ]), 'world' => $world];
        })
    ->assert('the status is 403', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(403))
    ->assert('with PERMISSION_DENIED', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the role is still there', fn(CTGTestState $state) => $state->getSubject()['world']['roles']->findByName('editor'), CTGTestPredicates::isNotNull())
    ;

return $pipelines;

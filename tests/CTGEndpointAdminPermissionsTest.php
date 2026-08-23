<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — the permission registry endpoints.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer": the
// permission half of "assert for all five item endpoints", and the
// missing-identifier parameter failure. The malformed-`name` case is the
// PHP spec's Endpoint Binding rule 5 — the query parameter carries
// permissionString(), so a bad name is a 400 keyed `name` and never a
// lookup miss; the 422 the same input earns when it reaches
// updatePermission directly lives in CTGPermissionRegistryTest.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAdminPermission;
use CTG\Userbase\Endpoints\CTGUserbaseAdminPermissions;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$apWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users'       => [Fixture::userRecord()],
    'permissions' => [Fixture::permissionRecord('posts:read')],
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/permissions collection
$apCollection = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminPermissions::class, 'GET'],
        [CTGUserbaseAdminPermissions::class, 'POST'],
    ],
    'method' => 'GET',
    'token'  => Fixture::adminToken($world),
], $options));

// :: ARRAY, ARRAY -> ARRAY
// The /admin/permission item
$apItem = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [
        [CTGUserbaseAdminPermission::class, 'PUT'],
        [CTGUserbaseAdminPermission::class, 'DELETE'],
    ],
    'method' => 'PUT',
    'token'  => Fixture::adminToken($world),
], $options));


$pipelines[] = CTGTest::init('The permission item endpoint takes its identifier from the query string, keyed name — PUT /admin/permission?name= renames the entry it names')
    ->stage('rename by query name', function (CTGTestState $state) use ($apWorld, $apItem) {
            $world = $apWorld();
            return ['response' => $apItem($world, [
                'query' => ['name' => 'posts:read'],
                'body'  => ['new_name' => 'articles:read'],
            ]), 'world' => $world];
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(200))
    ->assert('the envelope carries the renamed entry', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['name'] ?? null, CTGTestPredicates::equals('articles:read'))
    ->assert('and the registry really holds the new name', fn(CTGTestState $state) => $state->getSubject()['world']['permissions']->findByName('articles:read'), CTGTestPredicates::isNotNull())
    ;

$pipelines[] = CTGTest::init('An item endpoint called with its identifier missing — 400 with { success: false, result: { name: "Required" } }, the same parameter-failure shape as any other missing required parameter')
    ->stage('delete a permission with no name at all', function (CTGTestState $state) use ($apWorld, $apItem) {
            $world = $apWorld();
            return ['response' => $apItem($world, ['method' => 'DELETE']), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('the result is the parameter-failure map', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['name' => 'Required']))
    ->assert('and the registry was never read', fn(CTGTestState $state) => $state->getSubject()['world']['permissions']->calls('findByName'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('PUT /admin/permission?name= validates name as well as new_name — a malformed name is a 400 keyed name, not a lookup miss')
    ->stage('rename from a name that is not a permission string', function (CTGTestState $state) use ($apWorld, $apItem) {
            $world = $apWorld();
            return ['response' => $apItem($world, [
                'query' => ['name' => 'bad name'],
                'body'  => ['new_name' => 'stock:write'],
            ]), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('keyed name', fn(CTGTestState $state) => array_keys(Endpoints::result($state->getSubject()['response']) ?? []), CTGTestPredicates::equals(['name']))
    ->assert('it is not a 404 — a malformed name is a bad request, not a lookup miss', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::notEquals(404))
    ->assert('and the registry was never read', fn(CTGTestState $state) => $state->getSubject()['world']['permissions']->calls('findByName'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /admin/permissions on success — 201, the envelope carries the permission entry')
    ->stage('register an application permission', function (CTGTestState $state) use ($apWorld, $apCollection) {
            return $apCollection($apWorld(), [
                'method' => 'POST',
                'body'   => ['name' => 'stock:write'],
            ]);
        })
    ->assert('the status is 201', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(201))
    ->assert('the envelope carries the entry', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['name'] ?? null, CTGTestPredicates::equals('stock:write'))
    ->assert('with a storage-assigned id', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['id'] ?? null, CTGTestPredicates::isNotNull())
    ;

return $pipelines;

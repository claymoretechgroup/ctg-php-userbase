<?php
declare(strict_types=1);

// Conformance: Composition Against the Registry.
//
// Design doc "Conformance Test Cases" -> "Composition Against the
// Registry". A role may only be composed from capabilities that exist,
// and the registry check runs BEFORE the mayGrant check so that a typo
// reports itself as a typo.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$rcWorld = static fn(array $permissions = [], array $roles = []): array => Fixture::adminWorld([
    'permissions' => $permissions, 'roles' => $roles,
]);

$pipelines[] = CTGTest::init('createRole({ actor, name: "warehouse", permissions: ["inventory:write"], scoped: false }) where inventory:write is NOT registered — rejected, PERMISSION_NOT_FOUND with details.name of "inventory:write", and no role is created')
    ->stage('compose an unregistered string', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'warehouse',
                'permissions' => ['inventory:write'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('PERMISSION_NOT_FOUND'))
    ->assert('the details name the string', fn(CTGTestState $state) => $state->getSubject()['error']->data['name'], CTGTestPredicates::equals('inventory:write'))
    ->assert('and no role was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('The same call after createPermission("inventory:write") — succeeds')
    ->stage('register the string, then compose it', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['admin_ops']->createPermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]);
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'warehouse',
                'permissions' => ['inventory:write'], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the role was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse')['permissions'], CTGTestPredicates::equals(['inventory:write']))
    ->assert('and the entry came back', fn(CTGTestState $state) => $state->getSubject()['entry']['permissions'], CTGTestPredicates::equals(['inventory:write']))
    ;

$pipelines[] = CTGTest::init('createRole({ actor, name: "selfserve", permissions: ["profile:read"], scoped: false }), composing a RESERVED permission — succeeds without any registry row; reserved permissions are always registered')
    ->stage('compose a reserved permission against an empty registry', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'selfserve',
                'permissions' => ['profile:read'], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the role was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('selfserve')['permissions'], CTGTestPredicates::equals(['profile:read']))
    ->assert('and the registry is still empty', fn(CTGTestState $state) => $state->getSubject()['permissions']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createRole({ ..., permissions: ["inventroy:write"] }) — a typo string, rejected PERMISSION_NOT_FOUND, not silently accepted')
    ->stage('compose a mistyped string while the correct one is registered', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld([Fixture::permissionRecord('inventory:write')]);
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'warehouse',
                'permissions' => ['inventroy:write'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('PERMISSION_NOT_FOUND'))
    ->assert('the details name the mistyped string', fn(CTGTestState $state) => $state->getSubject()['error']->data['name'], CTGTestPredicates::equals('inventroy:write'))
    ->assert('and no role granting nothing was left behind', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('updateRole({ actor, name: "warehouse", permissions: ["unregistered:string"], scoped: false }) — rejected, PERMISSION_NOT_FOUND, and the role is unchanged')
    ->stage('replace a role permission list with an unregistered string', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld(
                [Fixture::permissionRecord('inventory:write')],
                [Fixture::roleRecord('warehouse', ['inventory:write'])]
            );
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->updateRole([
                'actor' => Fixture::admin(), 'name' => 'warehouse',
                'permissions' => ['unregistered:string'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('PERMISSION_NOT_FOUND'))
    ->assert('and the role is unchanged', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse')['permissions'], CTGTestPredicates::equals(['inventory:write']))
    ;

$pipelines[] = CTGTest::init('The registry check precedes the mayGrant check: a caller holding permissions:create who submits an unregistered string gets PERMISSION_NOT_FOUND, not PERMISSION_DENIED')
    ->stage('compose an unregistered string as a caller whose mayGrant would pass', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::actor(['permissions' => ['roles:create', 'permissions:create']]),
                'name' => 'warehouse', 'permissions' => ['inventory:write'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('the registry answers first', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_NOT_FOUND'))
    ->assert('and no role was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse'), CTGTestPredicates::isNull())
    ;

return $pipelines;

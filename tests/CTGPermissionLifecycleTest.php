<?php
declare(strict_types=1);

// Conformance: The Application-Permission Lifecycle.
//
// Design doc "Conformance Test Cases" -> "The Application-Permission
// Lifecycle". The full path a new capability travels, as ONE ordered
// scenario, plus the four negative counterparts that pin what
// delegating composition does and does not hand over.
//
// NOTE: "a resource gated on that string admits them" and "the same
//       resource refuses the admin" are bound through
//       hasPermission(claims, "inventory:write") on the token each
//       actually received — the library has no resource of its own, and
//       that predicate IS what a gated resource calls. See DECISIONS
//       "## Tests".
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// One administrator who can log in, and one ordinary user
$plWorld = static fn(array $overrides = []): array => Fixture::adminWorld(array_merge([
    'users' => [
        Fixture::userRecord(['id' => 'admin1', 'email' => 'admin@example.com', 'roles' => ['admin']]),
        Fixture::userRecord(['id' => 'u1', 'email' => 'user@example.com', 'roles' => ['user']]),
    ],
], $overrides));

// The composition manager: roles:create, roles:update and users:update,
// and no permissions:* at all
$plManager = static fn(): array => Fixture::actor([
    'sub' => 'cm', 'permissions' => ['roles:create', 'roles:update', 'users:update', 'posts:read'],
]);

$pipelines[] = CTGTest::init('The full path a new capability travels, as one ordered scenario: register, compose, assign, admit, refuse the minter, rename, delete')
    ->stage('step 1: an admin registers inventory:write, and nobody holds it', function (CTGTestState $state) use ($plWorld) {
            $world = $plWorld();
            $world['registered'] = $world['admin_ops']->createPermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]);
            $world['holders_at_step_1'] = array_values(array_filter(
                $world['roles']->list(),
                static fn(array $one): bool => in_array('inventory:write', $one['permissions'], true)
            ));
            return $world;
        })
    ->assert('the capability exists', fn(CTGTestState $state) => $state->getSubject()['registered']['name'], CTGTestPredicates::equals('inventory:write'))
    ->assert('and nobody holds it', fn(CTGTestState $state) => $state->getSubject()['holders_at_step_1'], CTGTestPredicates::equals([]))
    ->stage('step 2: the same admin composes it into a role they do not themselves hold', function (CTGTestState $state) {
            $world = $state->getSubject();
            $world['composed'] = $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'warehouse',
                'permissions' => ['inventory:write'], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the role confers the new capability', fn(CTGTestState $state) => $state->getSubject()['composed']['permissions'], CTGTestPredicates::equals(['inventory:write']))
    ->stage('step 3: the admin assigns warehouse to a user', function (CTGTestState $state) {
            $world = $state->getSubject();
            $world['assigned'] = $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => ['user', 'warehouse'],
            ]);
            return $world;
        })
    ->assert('the user holds the role', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user', 'warehouse']))
    ->stage('steps 4 and 5: both log in, and the gate is asked about each token', function (CTGTestState $state) {
            $world = $state->getSubject();
            $userLogin = $world['auth']->login([
                'email' => 'user@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $adminLogin = $world['auth']->login([
                'email' => 'admin@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['user_claims']  = $world['jwt']->verify($userLogin['state']['access_token']);
            $world['admin_claims'] = $world['jwt']->verify($adminLogin['state']['access_token']);
            $world['user_refresh'] = $userLogin['state']['refresh_token'];
            $world['user_admitted']  = $world['permission_service']->hasPermission($world['user_claims'], 'inventory:write');
            $world['admin_admitted'] = $world['permission_service']->hasPermission($world['admin_claims'], 'inventory:write');
            return $world;
        })
    ->assert('the user token carries the capability', fn(CTGTestState $state) => in_array('inventory:write', $state->getSubject()['user_claims']['permissions'], true), CTGTestPredicates::isTrue())
    ->assert('and a resource gated on that string admits them', fn(CTGTestState $state) => $state->getSubject()['user_admitted'], CTGTestPredicates::isTrue())
    ->assert('the admin own token does not carry it', fn(CTGTestState $state) => in_array('inventory:write', $state->getSubject()['admin_claims']['permissions'], true), CTGTestPredicates::isFalse())
    ->assert('and the same resource refuses them — minting a capability never confers it', fn(CTGTestState $state) => $state->getSubject()['admin_admitted'], CTGTestPredicates::isFalse())
    ->stage('step 6: the admin renames it, and the holder refreshes', function (CTGTestState $state) {
            $world = $state->getSubject();
            $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]);
            $world['role_after_rename'] = $world['roles']->findByName('warehouse')['permissions'];
            $renewed = $world['auth']->refresh([
                'refresh_token' => $world['user_refresh'], 'ip' => null,
            ]);
            $world['user_refresh'] = $renewed['state']['refresh_token'];
            $world['claims_after_rename'] = $world['jwt']->verify($renewed['state']['access_token']);
            return $world;
        })
    ->assert('the role followed the rename', fn(CTGTestState $state) => $state->getSubject()['role_after_rename'], CTGTestPredicates::equals(['stock:write']))
    ->assert('and the holder next token carries the new string', fn(CTGTestState $state) => in_array('stock:write', $state->getSubject()['claims_after_rename']['permissions'], true), CTGTestPredicates::isTrue())
    ->stage('step 7: the admin deletes it, and the holder refreshes again', function (CTGTestState $state) {
            $world = $state->getSubject();
            $world['admin_ops']->deletePermission([
                'actor' => Fixture::admin(), 'name' => 'stock:write',
            ]);
            $world['role_after_delete'] = $world['roles']->findByName('warehouse')['permissions'];
            $renewed = $world['auth']->refresh([
                'refresh_token' => $world['user_refresh'], 'ip' => null,
            ]);
            $world['claims_after_delete'] = $world['jwt']->verify($renewed['state']['access_token']);
            return $world;
        })
    ->assert('the role no longer holds it', fn(CTGTestState $state) => $state->getSubject()['role_after_delete'], CTGTestPredicates::equals([]))
    ->assert('and the holder next token no longer carries it', fn(CTGTestState $state) => array_values(array_intersect(['inventory:write', 'stock:write'], $state->getSubject()['claims_after_delete']['permissions'])), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('A composition manager holding roles:create, roles:update and users:update but no permissions:* attempts step 1 — rejected, PERMISSION_DENIED')
    ->stage('register a capability as a composition manager', function (CTGTestState $state) use ($plWorld, $plManager) {
            $world = $plWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createPermission([
                'actor' => $plManager(), 'name' => 'inventory:write',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and nothing was registered', fn(CTGTestState $state) => $state->getSubject()['permissions']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The same manager attempts step 2 with inventory:write already registered by someone else, without holding it — rejected, PERMISSION_DENIED. They may compose only from permissions they themselves hold.')
    ->stage('compose a registered capability the manager does not hold', function (CTGTestState $state) use ($plWorld, $plManager) {
            $world = $plWorld(['permissions' => [Fixture::permissionRecord('inventory:write')]]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => $plManager(), 'name' => 'warehouse',
                'permissions' => ['inventory:write'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and no role was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('The same manager calls createRole({ name: "drafts", permissions: ["posts:read"], scoped: false }), composing from a permission they DO hold — succeeds, and they may assign it')
    ->stage('compose from a held permission, then assign the role', function (CTGTestState $state) use ($plWorld, $plManager) {
            $world = $plWorld(['permissions' => [Fixture::permissionRecord('posts:read')]]);
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => $plManager(), 'name' => 'drafts',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]);
            $world['assigned'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $plManager(), 'user_id' => 'u1', 'roles' => ['user', 'drafts'],
            ]));
            return $world;
        })
    ->assert('the role was created', fn(CTGTestState $state) => $state->getSubject()['entry']['permissions'], CTGTestPredicates::equals(['posts:read']))
    ->assert('the assignment was permitted', fn(CTGTestState $state) => $state->getSubject()['assigned'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and it took effect', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user', 'drafts']))
    ;

$pipelines[] = CTGTest::init('The same manager attempts deletePermission — rejected, PERMISSION_DENIED. Delegating composition does not hand over the permission lifecycle.')
    ->stage('delete a registered capability as a composition manager', function (CTGTestState $state) use ($plWorld, $plManager) {
            $world = $plWorld(['permissions' => [Fixture::permissionRecord('inventory:write')]]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->deletePermission([
                'actor' => $plManager(), 'name' => 'inventory:write',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the capability is still registered', fn(CTGTestState $state) => $state->getSubject()['permissions']->findByName('inventory:write')['name'], CTGTestPredicates::equals('inventory:write'))
    ;

return $pipelines;

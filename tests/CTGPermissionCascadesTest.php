<?php
declare(strict_types=1);

// Conformance: Permission Rename and Delete Cascades.
//
// Design doc "Conformance Test Cases" -> "Permission Rename and Delete
// Cascades". A permission is a string composed into roles, so both
// cascades are over the ROLE table and there is no group-side pass: a
// group holds role names, never permission strings.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// inventory:write is registered and composed into warehouse and ops;
// a third role holds neither
$pcWorld = static function (array $overrides = []): array {
    return Fixture::adminWorld(array_merge([
        'permissions' => [Fixture::permissionRecord('inventory:write')],
        'roles'       => [
            Fixture::roleRecord('warehouse', ['inventory:write', 'profile:read']),
            Fixture::roleRecord('ops', ['profile:read', 'inventory:write']),
            Fixture::roleRecord('bystander', ['profile:read']),
        ],
    ], $overrides));
};

$pipelines[] = CTGTest::init('Rename cascades into roles. updatePermission({ name: "inventory:write", new_name: "stock:write" }) — both roles now hold stock:write, neither holds inventory:write, and each role other permissions and their order are unchanged.')
    ->stage('rename a composed permission', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]);
            return $world;
        })
    ->assert('the first role holds the new string in place', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse')['permissions'], CTGTestPredicates::equals(['stock:write', 'profile:read']))
    ->assert('and so does the second, in its own order', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('ops')['permissions'], CTGTestPredicates::equals(['profile:read', 'stock:write']))
    ->assert('the role holding neither is untouched', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('bystander')['permissions'], CTGTestPredicates::equals(['profile:read']))
    ->assert('and the registry carries the new name', fn(CTGTestState $state) => $state->getSubject()['permissions']->findByName('stock:write')['name'], CTGTestPredicates::equals('stock:write'))
    ;

$pipelines[] = CTGTest::init('Rename reaches tokens at the next issue. A holder token minted before the rename carries inventory:write; after refresh, the newly issued token carries stock:write. The old token remains valid until it expires.')
    ->stage('log a holder in, rename the permission, then refresh', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld(['users' => [
                Fixture::userRecord(['roles' => ['user', 'warehouse']]),
            ]]);
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['old_token'] = $login['state']['access_token'];
            $world['before'] = $world['jwt']->verify($world['old_token'])['permissions'];
            $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]);
            $renewed = $world['auth']->refresh([
                'refresh_token' => $login['state']['refresh_token'], 'ip' => null,
            ]);
            $world['after'] = $world['jwt']->verify($renewed['state']['access_token'])['permissions'];
            $world['old_still_valid'] = $world['jwt']->verify($world['old_token'])['permissions'];
            return $world;
        })
    ->assert('the earlier token carried the old string', fn(CTGTestState $state) => in_array('inventory:write', $state->getSubject()['before'], true), CTGTestPredicates::isTrue())
    ->assert('the renewed token carries the new one', fn(CTGTestState $state) => in_array('stock:write', $state->getSubject()['after'], true), CTGTestPredicates::isTrue())
    ->assert('and not the old one', fn(CTGTestState $state) => in_array('inventory:write', $state->getSubject()['after'], true), CTGTestPredicates::isFalse())
    ->assert('while the old token still verifies, carrying what it carried', fn(CTGTestState $state) => $state->getSubject()['old_still_valid'] === $state->getSubject()['before'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('After a rename, composing a role from the OLD string — rejected, PERMISSION_NOT_FOUND')
    ->stage('rename, then compose a role from the old string', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]);
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'depot',
                'permissions' => ['inventory:write'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('PERMISSION_NOT_FOUND'))
    ->assert('the details name the string', fn(CTGTestState $state) => $state->getSubject()['error']->data['name'], CTGTestPredicates::equals('inventory:write'))
    ->assert('and no role was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('depot'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('Delete cascades out of roles. deletePermission("stock:write") where two roles hold it — the record is gone and neither role mentions the string; their other permissions are untouched.')
    ->stage('rename then delete, and read both roles back', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]);
            $world['result'] = $world['admin_ops']->deletePermission([
                'actor' => Fixture::admin(), 'name' => 'stock:write',
            ]);
            return $world;
        })
    ->assert('the registry record is gone', fn(CTGTestState $state) => $state->getSubject()['permissions']->findByName('stock:write'), CTGTestPredicates::isNull())
    ->assert('the first role kept its other permission', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse')['permissions'], CTGTestPredicates::equals(['profile:read']))
    ->assert('and so did the second', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('ops')['permissions'], CTGTestPredicates::equals(['profile:read']))
    ->assert('and the status came back', fn(CTGTestState $state) => $state->getSubject()['result']['status'], CTGTestPredicates::equals('deleted'))
    ;

$pipelines[] = CTGTest::init('After the delete, a holder of one of those roles resolves without that permission at their next token issue')
    ->stage('delete the permission and re-resolve a holder', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['before'] = $world['permission_service']->resolvePermissions(['warehouse']);
            $world['admin_ops']->deletePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]);
            $world['after'] = $world['permission_service']->resolvePermissions(['warehouse']);
            return $world;
        })
    ->assert('the holder resolved it before', fn(CTGTestState $state) => in_array('inventory:write', $state->getSubject()['before'], true), CTGTestPredicates::isTrue())
    ->assert('and resolves it no longer', fn(CTGTestState $state) => in_array('inventory:write', $state->getSubject()['after'], true), CTGTestPredicates::isFalse())
    ->assert('while the role other permission survives', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals(['profile:read']))
    ;

$pipelines[] = CTGTest::init('Re-registering a deleted name — succeeds, and ZERO roles hold it. Re-composition goes through updateRole and the Subset Rule.')
    ->stage('delete, re-register, and count the holders', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['admin_ops']->deletePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]);
            $world['entry'] = $world['admin_ops']->createPermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]);
            $world['holders'] = array_values(array_filter(
                $world['roles']->list(),
                static fn(array $one): bool => in_array('inventory:write', $one['permissions'], true)
            ));
            $world['recompose'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => Fixture::actor(['permissions' => ['roles:update', 'profile:read']]),
                'name' => 'warehouse', 'permissions' => ['profile:read', 'inventory:write'],
                'scoped' => false,
            ]));
            return $world;
        })
    ->assert('the re-registration succeeded', fn(CTGTestState $state) => $state->getSubject()['entry']['name'], CTGTestPredicates::equals('inventory:write'))
    ->assert('and zero roles hold it', fn(CTGTestState $state) => $state->getSubject()['holders'], CTGTestPredicates::equals([]))
    ->assert('re-composition goes through the Subset Rule', fn(CTGTestState $state) => $state->getSubject()['recompose'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('so the role still does not hold it', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('warehouse')['permissions'], CTGTestPredicates::equals(['profile:read']))
    ;

$pipelines[] = CTGTest::init('After a delete, no stored role anywhere mentions the string — asserted by scanning every stored role')
    ->stage('delete the permission and scan every role', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld();
            $world['admin_ops']->deletePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]);
            $world['scan'] = array_values(array_filter(
                $world['roles']->list(),
                static fn(array $one): bool => in_array('inventory:write', $one['permissions'], true)
            ));
            return $world;
        })
    ->assert('three roles were scanned', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::hasCount(3))
    ->assert('and not one of them mentions the string', fn(CTGTestState $state) => $state->getSubject()['scan'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The cascades reach group members through the roles the group confers, and the group record is unchanged. Neither cascade issues a write to group storage.')
    ->stage('resolve a group-only holder, rename, then delete', function (CTGTestState $state) use ($pcWorld) {
            $world = $pcWorld([
                'groups' => [Fixture::groupRecord('depot', ['warehouse'])],   // id 1
                'users'  => [Fixture::userRecord(['roles' => [], 'group_ids' => [1]])],
            ]);
            $resolve = fn(): array => $world['permission_service']->resolvePermissions(
                $world['permission_service']->effectiveRoles([], [1])
            );
            $world['before'] = $resolve();
            $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]);
            $world['after_rename'] = $resolve();
            $world['group_after_rename'] = $world['groups']->findById(1)['roles'];
            $world['admin_ops']->deletePermission([
                'actor' => Fixture::admin(), 'name' => 'stock:write',
            ]);
            $world['after_delete'] = $resolve();
            return $world;
        })
    ->assert('the member drew the old string through the group', fn(CTGTestState $state) => in_array('inventory:write', $state->getSubject()['before'], true), CTGTestPredicates::isTrue())
    ->assert('after the rename they draw the new one', fn(CTGTestState $state) => in_array('stock:write', $state->getSubject()['after_rename'], true), CTGTestPredicates::isTrue())
    ->assert('and not the old one', fn(CTGTestState $state) => in_array('inventory:write', $state->getSubject()['after_rename'], true), CTGTestPredicates::isFalse())
    ->assert('the group record is unchanged — it holds a role name, not a permission string', fn(CTGTestState $state) => $state->getSubject()['group_after_rename'], CTGTestPredicates::equals(['warehouse']))
    ->assert('after the delete they draw neither', fn(CTGTestState $state) => array_values(array_intersect(['inventory:write', 'stock:write'], $state->getSubject()['after_delete'])), CTGTestPredicates::equals([]))
    ->assert('the group record is still what it was', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['warehouse']))
    ->assert('and neither cascade issued a write to group storage', fn(CTGTestState $state) => $state->getSubject()['groups']->calls('update'), CTGTestPredicates::equals(0))
    ;

return $pipelines;

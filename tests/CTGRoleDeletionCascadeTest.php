<?php
declare(strict_types=1);

// Conformance: Role Deletion Cascade.
//
// Design doc "Conformance Test Cases" -> "Role Deletion Cascade". The
// cascade closes a side door around the Subset Rule, so the cases are
// as much about what it costs (deletion is not reversible by
// re-creation) as about what it strips. Two of them are stated directly
// against the storage port and are asserted there.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$rdRegistry = static fn(): array => array_map(
    static fn(string $one): array => Fixture::permissionRecord($one),
    ['posts:read', 'posts:write', 'posts:publish']
);

// Three holders of `editor`, one non-holder, two conferring groups and
// one that confers something else
$rdWorld = static function (array $overrides = []) use ($rdRegistry): array {
    return Fixture::adminWorld(array_merge([
        'permissions' => $rdRegistry(),
        'roles'       => [
            Fixture::roleRecord('editor', ['posts:read', 'posts:write']),
            Fixture::roleRecord('author', ['posts:publish']),
        ],
        'groups'      => [
            Fixture::groupRecord('east', ['editor', 'author']),   // id 1
            Fixture::groupRecord('west', ['author', 'editor']),   // id 2
            Fixture::groupRecord('north', ['author']),            // id 3
        ],
        'users'       => [
            Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com', 'roles' => ['user', 'editor']]),
            Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com', 'roles' => ['editor', 'author']]),
            Fixture::userRecord(['id' => 'u3', 'email' => 'three@example.com', 'roles' => ['editor']]),
            Fixture::userRecord(['id' => 'u4', 'email' => 'four@example.com', 'roles' => ['author']]),
        ],
    ], $overrides));
};

// Every stored user record, without going through the ops layer
$rdEveryUser = static fn(array $world): array => $world['users']->list(100, 0);

$pipelines[] = CTGTest::init('deleteRole("editor") where three users hold editor — succeeds; the role record is gone and all three user records no longer contain "editor"; their other roles are untouched')
    ->stage('delete a role three users hold', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['result'] = $world['admin_ops']->deleteRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
            ]);
            return $world;
        })
    ->assert('the role record is gone', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor'), CTGTestPredicates::isNull())
    ->assert('the first holder kept its other role', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ->assert('the second holder kept its other role in order', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u2')['roles'], CTGTestPredicates::equals(['author']))
    ->assert('the third holder is left with nothing', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u3')['roles'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('deleteRole("editor") where two groups confer editor — both group records no longer contain "editor", and their other roles and their order are untouched')
    ->stage('delete a role two groups confer', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            return $world;
        })
    ->assert('the first conferring group kept its other role', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['author']))
    ->assert('so did the second, in its own order', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(2)['roles'], CTGTestPredicates::equals(['author']))
    ->assert('and the group conferring neither is untouched', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(3)['roles'], CTGTestPredicates::equals(['author']))
    ->assert('the non-conferring group was never written', fn(CTGTestState $state) => in_array(3, $state->getSubject()['groups']->modifiedIds(), true), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The cascade is one storage call per side: deleteRole invokes UserStorage.removeRoleFromAll exactly once and GroupStorage.removeRoleFromAll exactly once, whatever the number of holders and conferring groups')
    ->stage('delete a role with three holders and two conferring groups', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            return $world;
        })
    ->assert('the user-side cascade is one call', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeRoleFromAll'), CTGTestPredicates::equals(1))
    ->assert('the group-side cascade is one call', fn(CTGTestState $state) => $state->getSubject()['groups']->calls('removeRoleFromAll'), CTGTestPredicates::equals(1))
    ->assert('three holders and two groups did not produce five calls', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeRoleFromAll') + $state->getSubject()['groups']->calls('removeRoleFromAll'), CTGTestPredicates::equals(2))
    ->assert('and the cascade was not a scan', fn(CTGTestState $state) => $state->getSubject()['users']->calls('list'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('GroupStorage.removeRoleFromAll("editor") with two conferring groups returns 2; with a role no group confers it returns 0 and touches nothing')
    ->stage('call the group-side cascade directly, twice', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['conferring'] = $world['groups']->removeRoleFromAll('editor');
            $world['modified_after_first'] = $world['groups']->modifiedIds();
            $world['unconferred'] = $world['groups']->removeRoleFromAll('nobody-confers-this');
            return $world;
        })
    ->assert('two conferring groups report two', fn(CTGTestState $state) => $state->getSubject()['conferring'], CTGTestPredicates::equals(2))
    ->assert('a role no group confers reports zero', fn(CTGTestState $state) => $state->getSubject()['unconferred'], CTGTestPredicates::equals(0))
    ->assert('and the second call touched nothing beyond what the first did', fn(CTGTestState $state) => $state->getSubject()['groups']->modifiedIds() === $state->getSubject()['modified_after_first'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('After the cascade, no group record anywhere mentions the deleted name — asserted by scanning every stored group')
    ->stage('delete the role and scan every group', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['scan'] = array_values(array_filter(
                $world['groups']->list(),
                static fn(array $one): bool => in_array('editor', $one['roles'], true)
            ));
            return $world;
        })
    ->assert('three groups were scanned', fn(CTGTestState $state) => $state->getSubject()['groups']->list(), CTGTestPredicates::hasCount(3))
    ->assert('and not one of them mentions the deleted name', fn(CTGTestState $state) => $state->getSubject()['scan'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('A user whose only source of editor was a group loses it at their next token issue, exactly as a direct holder does')
    ->stage('resolve a group-only holder before and after the deletion', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld(['users' => [
                Fixture::userRecord(['id' => 'u5', 'email' => 'five@example.com', 'roles' => [], 'group_ids' => [1]]),
            ]]);
            $world['before'] = $world['permission_service']->effectiveRoles([], [1]);
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['after'] = $world['permission_service']->effectiveRoles([], [1]);
            return $world;
        })
    ->assert('the group conferred editor before', fn(CTGTestState $state) => in_array('editor', $state->getSubject()['before'], true), CTGTestPredicates::isTrue())
    ->assert('and confers it no longer', fn(CTGTestState $state) => in_array('editor', $state->getSubject()['after'], true), CTGTestPredicates::isFalse())
    ->assert('while the group other role survives', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals(['author']))
    ;

$pipelines[] = CTGTest::init('createRole("editor") again after deletion — no group confers it either; re-composition goes through updateGroup and therefore through the Subset Rule')
    ->stage('delete, re-create, and try to re-compose the name into a group as a weak caller', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]);
            $world['conferring'] = array_values(array_filter(
                $world['groups']->list(),
                static fn(array $one): bool => in_array('editor', $one['roles'], true)
            ));
            $world['recompose'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor'    => Fixture::actor(['permissions' => ['groups:read', 'groups:update']]),
                'group_id' => 1, 'roles' => ['editor'],
            ]));
            return $world;
        })
    ->assert('the re-created role exists', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:read']))
    ->assert('but no group confers it', fn(CTGTestState $state) => $state->getSubject()['conferring'], CTGTestPredicates::equals([]))
    ->assert('and re-composing it goes through the Subset Rule', fn(CTGTestState $state) => $state->getSubject()['recompose'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('so the group still does not confer it', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['author']))
    ;

$pipelines[] = CTGTest::init('removeRoleFromAll("editor") with three holders returns 3; with a role nobody holds it returns 0 and touches nothing')
    ->stage('call the user-side cascade directly, twice', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['held'] = $world['users']->removeRoleFromAll('editor');
            $world['modified_after_first'] = $world['users']->modifiedIds();
            $world['unheld'] = $world['users']->removeRoleFromAll('nobody-holds-this');
            return $world;
        })
    ->assert('three holders report three', fn(CTGTestState $state) => $state->getSubject()['held'], CTGTestPredicates::equals(3))
    ->assert('a role nobody holds reports zero', fn(CTGTestState $state) => $state->getSubject()['unheld'], CTGTestPredicates::equals(0))
    ->assert('and the second call wrote nothing', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds() === $state->getSubject()['modified_after_first'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('Users not holding the deleted name are not written at all — asserted with a storage double that records which user ids it modified')
    ->stage('delete the role and read back which ids were written', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            return $world;
        })
    ->assert('the non-holder was never written', fn(CTGTestState $state) => in_array('u4', $state->getSubject()['users']->modifiedIds(), true), CTGTestPredicates::isFalse())
    ->assert('and their roles are untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u4')['roles'], CTGTestPredicates::equals(['author']))
    ;

$pipelines[] = CTGTest::init('A user holding ["user", "editor"] after deleteRole("editor") holds exactly ["user"] and can still log in')
    ->stage('delete the role, then log the surviving holder in', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['login'] = Fixture::result(fn() => $world['auth']->login([
                'email' => 'one@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('exactly the reserved role remains', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ->assert('and the login completed', fn(CTGTestState $state) => $state->getSubject()['login']['mfa_required'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('After the cascade, no user record anywhere mentions the deleted name — asserted by scanning every stored user')
    ->stage('delete the role and scan every user', function (CTGTestState $state) use ($rdWorld, $rdEveryUser) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['scan'] = array_values(array_filter(
                $rdEveryUser($world),
                static fn(array $one): bool => in_array('editor', $one['roles'], true)
            ));
            return $world;
        })
    ->assert('four users were scanned', fn(CTGTestState $state) => $rdEveryUser($state->getSubject()), CTGTestPredicates::hasCount(4))
    ->assert('and not one of them mentions the deleted name', fn(CTGTestState $state) => $state->getSubject()['scan'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createRole("editor") again after deletion — the role exists with zero holders; none of the three former holders resolves any of its permissions')
    ->stage('delete, re-create, and resolve the former holders', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => ['posts:read', 'posts:write'], 'scoped' => false,
            ]);
            $world['resolved'] = [];
            foreach (['u1', 'u2', 'u3'] as $id) {
                $record = $world['users']->findById($id);
                $world['resolved'][$id] = $world['permission_service']->resolvePermissions(
                    $world['permission_service']->effectiveRoles($record['roles'], $record['group_ids'])
                );
            }
            return $world;
        })
    ->assert('the role exists again', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ->assert('no former holder resolves posts:write', fn(CTGTestState $state) => array_values(array_filter($state->getSubject()['resolved'], static fn(array $one): bool => in_array('posts:write', $one, true))), CTGTestPredicates::equals([]))
    ->assert('and none of them holds the name any more', fn(CTGTestState $state) => array_values(array_filter(['u1', 'u2', 'u3'], fn(string $id): bool => in_array('editor', $state->getSubject()['users']->findById($id)['roles'], true))), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Re-granting editor to a former holder goes through adminUpdateUser and is subject to the Subset Rule: a caller lacking the role permissions is rejected PERMISSION_DENIED')
    ->stage('delete, re-create, then try to re-grant as a caller who cannot move it', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => ['posts:read', 'posts:write'], 'scoped' => false,
            ]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor'   => Fixture::actor(['permissions' => ['users:read', 'users:update']]),
                'user_id' => 'u1', 'roles' => ['user', 'editor'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the former holder still does not hold it', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ;

$pipelines[] = CTGTest::init('Contrast case: updateRole({ name: "editor", permissions: [], scoped: false }) — the role survives, all three holders keep it, and all three resolve [] from it. This is the reversible way to strip a role authority.')
    ->stage('empty the role instead of deleting it', function (CTGTestState $state) use ($rdWorld) {
            $world = $rdWorld();
            $world['admin_ops']->updateRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => [], 'scoped' => false,
            ]);
            $world['resolved'] = [];
            foreach (['u1', 'u2', 'u3'] as $id) {
                $world['resolved'][$id] = $world['permission_service']->resolvePermissions(['editor']);
            }
            return $world;
        })
    ->assert('the role survives', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals([]))
    ->assert('all three holders keep it', fn(CTGTestState $state) => array_values(array_filter(['u1', 'u2', 'u3'], fn(string $id): bool => in_array('editor', $state->getSubject()['users']->findById($id)['roles'], true))), CTGTestPredicates::equals(['u1', 'u2', 'u3']))
    ->assert('and all three resolve nothing from it', fn(CTGTestState $state) => array_values(array_unique(array_map('json_encode', $state->getSubject()['resolved']))), CTGTestPredicates::equals(['[]']))
    ;

return $pipelines;

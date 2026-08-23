<?php
declare(strict_types=1);

// Conformance: Group Deletion Cascade.
//
// Design doc "Conformance Test Cases" -> "Group Deletion Cascade".
// deleteGroup is two ordered steps — strip the id from every member,
// then delete the record — and the cases are written against the count
// the first step reports, which is what the order buys.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$gdRegistry = static fn(): array => array_map(
    static fn(string $one): array => Fixture::permissionRecord($one),
    ['posts:read', 'posts:write']
);

// Group 1 confers editor and has four members; group 2 confers reader
// and shares two of them. u5 is in neither.
$gdWorld = static function (array $overrides = []) use ($gdRegistry): array {
    return Fixture::adminWorld(array_merge([
        'permissions' => $gdRegistry(),
        'roles'       => [
            Fixture::roleRecord('editor', ['posts:read', 'posts:write']),
            Fixture::roleRecord('reader', ['posts:read']),
        ],
        'groups'      => [
            Fixture::groupRecord('east', ['editor']),   // id 1
            Fixture::groupRecord('west', ['reader']),   // id 2
        ],
        'users'       => [
            Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com', 'group_ids' => [1]]),
            Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com', 'group_ids' => [1, 2]]),
            Fixture::userRecord(['id' => 'u3', 'email' => 'three@example.com', 'group_ids' => [1]]),
            Fixture::userRecord(['id' => 'u4', 'email' => 'four@example.com', 'group_ids' => [1, 2]]),
            Fixture::userRecord(['id' => 'u5', 'email' => 'five@example.com', 'group_ids' => [2]]),
        ],
    ], $overrides));
};

$gdGroupAdmin = static fn(): array => Fixture::actor([
    'sub'         => 'ga',
    'permissions' => ['groups:read', 'groups:create', 'groups:update', 'groups:delete',
                      'posts:read', 'posts:write'],
]);

$gdWeakGroupAdmin = static fn(): array => Fixture::actor([
    'sub'         => 'wga',
    'permissions' => ['groups:read', 'groups:create', 'groups:update', 'groups:delete',
                      'posts:read'],
]);

$pipelines[] = CTGTest::init('deleteGroup(group_id) where four users are members — succeeds; the group record is gone and none of the four user records contains that id; their other memberships are untouched')
    ->stage('delete a group with four members', function (CTGTestState $state) use ($gdWorld, $gdGroupAdmin) {
            $world = $gdWorld();
            $world['result'] = $world['admin_ops']->deleteGroup([
                'actor' => $gdGroupAdmin(), 'group_id' => 1,
            ]);
            return $world;
        })
    ->assert('the status came back', fn(CTGTestState $state) => $state->getSubject()['result']['status'], CTGTestPredicates::equals('deleted'))
    ->assert('the group record is gone', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1), CTGTestPredicates::isNull())
    ->assert('the member in only that group belongs to nothing', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ->assert('the member in two groups keeps the other', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u2')['group_ids'], CTGTestPredicates::equals([2]))
    ->assert('and so does the fourth member', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u4')['group_ids'], CTGTestPredicates::equals([2]))
    ;

$pipelines[] = CTGTest::init('The cascade is one storage call: deleteGroup invokes removeGroupFromAll exactly once, whatever the number of members')
    ->stage('delete a group with four members and count the calls', function (CTGTestState $state) use ($gdWorld, $gdGroupAdmin) {
            $world = $gdWorld();
            $world['admin_ops']->deleteGroup(['actor' => $gdGroupAdmin(), 'group_id' => 1]);
            return $world;
        })
    ->assert('exactly one membership cascade', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeGroupFromAll'), CTGTestPredicates::equals(1))
    ->assert('four members did not produce four calls', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeGroupFromAll'), CTGTestPredicates::lessThan(2))
    ->assert('and it was not a scan', fn(CTGTestState $state) => $state->getSubject()['users']->calls('list'), CTGTestPredicates::equals(0))
    ->assert('the group record was deleted exactly once', fn(CTGTestState $state) => $state->getSubject()['groups']->calls('delete'), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('removeGroupFromAll(id) with four members returns 4; with a group nobody belongs to it returns 0 and touches nothing')
    ->stage('call the cascade directly, twice', function (CTGTestState $state) use ($gdWorld) {
            $world = $gdWorld();
            $world['members'] = $world['users']->removeGroupFromAll(1);
            $world['modified_after_first'] = $world['users']->modifiedIds();
            $world['empty'] = $world['users']->removeGroupFromAll(404);
            return $world;
        })
    ->assert('four members report four', fn(CTGTestState $state) => $state->getSubject()['members'], CTGTestPredicates::equals(4))
    ->assert('a group nobody belongs to reports zero', fn(CTGTestState $state) => $state->getSubject()['empty'], CTGTestPredicates::equals(0))
    ->assert('and the second call wrote nothing', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds() === $state->getSubject()['modified_after_first'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('Users who were not members are not written at all — asserted with a storage double that records which user ids it modified')
    ->stage('delete the group and read back which ids were written', function (CTGTestState $state) use ($gdWorld, $gdGroupAdmin) {
            $world = $gdWorld();
            $world['admin_ops']->deleteGroup(['actor' => $gdGroupAdmin(), 'group_id' => 1]);
            return $world;
        })
    ->assert('the non-member was never written', fn(CTGTestState $state) => in_array('u5', $state->getSubject()['users']->modifiedIds(), true), CTGTestPredicates::isFalse())
    ->assert('and their membership is untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u5')['group_ids'], CTGTestPredicates::equals([2]))
    ;

$pipelines[] = CTGTest::init('After the cascade, no user record anywhere carries the deleted id — asserted by scanning every stored user')
    ->stage('delete the group and scan every user', function (CTGTestState $state) use ($gdWorld, $gdGroupAdmin) {
            $world = $gdWorld();
            $world['admin_ops']->deleteGroup(['actor' => $gdGroupAdmin(), 'group_id' => 1]);
            $world['scan'] = array_values(array_filter(
                $world['users']->list(100, 0),
                static fn(array $one): bool => in_array(1, $one['group_ids'], true)
            ));
            return $world;
        })
    ->assert('five users were scanned', fn(CTGTestState $state) => $state->getSubject()['users']->list(100, 0), CTGTestPredicates::hasCount(5))
    ->assert('and not one of them carries the deleted id', fn(CTGTestState $state) => $state->getSubject()['scan'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('A user who was in [1, 2] and had group 1 deleted holds exactly [2], in that order')
    ->stage('delete the first of two groups a user belongs to', function (CTGTestState $state) use ($gdWorld, $gdGroupAdmin) {
            $world = $gdWorld();
            $world['admin_ops']->deleteGroup(['actor' => $gdGroupAdmin(), 'group_id' => 1]);
            return $world;
        })
    ->assert('exactly the surviving id, in order', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u2')['group_ids'], CTGTestPredicates::equals([2]))
    ;

$pipelines[] = CTGTest::init('Deletion is subset-checked over current contents. weak_group_admin deletes a group conferring editor — rejected, PERMISSION_DENIED, and the group and its members are untouched')
    ->stage('delete a group conferring more than the caller can move', function (CTGTestState $state) use ($gdWorld, $gdWeakGroupAdmin) {
            $world = $gdWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->deleteGroup([
                'actor' => $gdWeakGroupAdmin(), 'group_id' => 1,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the group survives', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['editor']))
    ->assert('its members are untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([1]))
    ->assert('and no cascade ran', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeGroupFromAll'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('The same caller deletes a group conferring only reader — succeeds, and the cascade runs')
    ->stage('delete a group the caller can move', function (CTGTestState $state) use ($gdWorld, $gdWeakGroupAdmin) {
            $world = $gdWorld();
            $world['admin_ops']->deleteGroup(['actor' => $gdWeakGroupAdmin(), 'group_id' => 2]);
            return $world;
        })
    ->assert('the group record is gone', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(2), CTGTestPredicates::isNull())
    ->assert('the cascade ran exactly once', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeGroupFromAll'), CTGTestPredicates::equals(1))
    ->assert('and its members lost the id', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u5')['group_ids'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('deleteGroup for an unknown id, by a global holder — rejected, GROUP_NOT_FOUND; by a scoped-only holder — rejected, PERMISSION_DENIED')
    ->stage('delete a group that does not exist, in both forms of authority', function (CTGTestState $state) use ($gdWorld, $gdGroupAdmin) {
            $world = $gdWorld();
            $world['global'] = Fixture::type(fn() => $world['admin_ops']->deleteGroup([
                'actor' => $gdGroupAdmin(), 'group_id' => 404,
            ]));
            $world['scoped'] = Fixture::type(fn() => $world['admin_ops']->deleteGroup([
                'actor' => Fixture::actor([
                    'permissions' => [], 'scoped_permissions' => ['groups:delete'], 'group_ids' => [1],
                ]),
                'group_id' => 404,
            ]));
            return $world;
        })
    ->assert('the global holder gets the not-found', fn(CTGTestState $state) => $state->getSubject()['global'], CTGTestPredicates::equals('GROUP_NOT_FOUND'))
    ->assert('and the scoped-only holder gets the refusal', fn(CTGTestState $state) => $state->getSubject()['scoped'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('Contrast case: updateGroup(group_id, { roles: [] }) — the group survives, all four members keep their membership, and all four resolve nothing from it')
    ->stage('empty the group instead of deleting it', function (CTGTestState $state) use ($gdWorld, $gdGroupAdmin) {
            $world = $gdWorld();
            $world['admin_ops']->updateGroup([
                'actor' => $gdGroupAdmin(), 'group_id' => 1, 'roles' => [],
            ]);
            $world['memberships'] = array_map(
                fn(string $id): array => $world['users']->findById($id)['group_ids'],
                ['u1', 'u2', 'u3', 'u4']
            );
            $world['resolved'] = $world['permission_service']->effectiveRoles([], [1]);
            return $world;
        })
    ->assert('the group survives, conferring nothing', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals([]))
    ->assert('all four members keep their membership', fn(CTGTestState $state) => array_values(array_filter($state->getSubject()['memberships'], static fn(array $one): bool => !in_array(1, $one, true))), CTGTestPredicates::equals([]))
    ->assert('and the group confers nothing to any of them', fn(CTGTestState $state) => $state->getSubject()['resolved'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('A user whose only effective role came from the deleted group can no longer log in — rejected, ACCOUNT_LOCKED, per Zero Roles, with nothing written')
    ->stage('delete the only group a role-less user drew from, then log them in', function (CTGTestState $state) use ($gdWorld, $gdGroupAdmin) {
            $world = $gdWorld(['users' => [
                Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com', 'roles' => [], 'group_ids' => [1]]),
            ]]);
            $world['before'] = Fixture::type(fn() => $world['auth']->login([
                'email' => 'one@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['admin_ops']->deleteGroup(['actor' => $gdGroupAdmin(), 'group_id' => 1]);
            $writesBefore = count($world['users']->modifiedIds());
            $world['after'] = Fixture::type(fn() => $world['auth']->login([
                'email' => 'one@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['writes_during_login'] = count($world['users']->modifiedIds()) - $writesBefore;
            return $world;
        })
    ->assert('the login worked while the group conferred a role', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and is ACCOUNT_LOCKED afterwards', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('with nothing written on the rejected login path', fn(CTGTestState $state) => $state->getSubject()['writes_during_login'], CTGTestPredicates::equals(0))
    ->assert('and the stored membership emptied by the cascade', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ;

return $pipelines;

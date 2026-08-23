<?php
declare(strict_types=1);

// Conformance: Group CRUD.
//
// Design doc "Conformance Test Cases" -> "Group CRUD". A group is a
// named set of role names, so every definition operation carries a
// second gate beyond the permission check: composing a role into a
// group grants it to every member the group will ever have, and
// narrowing one strips it from every member at once.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$gcRegistry = static fn(): array => array_map(
    static fn(string $one): array => Fixture::permissionRecord($one),
    ['posts:read', 'posts:write']
);

$gcWorld = static function (array $groups = [], array $users = []) use ($gcRegistry): array {
    return Fixture::adminWorld([
        'permissions' => $gcRegistry(),
        'roles'       => [
            Fixture::roleRecord('editor', ['posts:read', 'posts:write']),
            Fixture::roleRecord('author', ['posts:read']),
            Fixture::roleRecord('reader', ['posts:read']),
        ],
        'groups'      => $groups,
        'users'       => $users,
    ]);
};

// group_admin holds the four groups:* permissions plus posts:read and
// posts:write globally
$gcGroupAdmin = static fn(array $parts = []): array => Fixture::actor(array_merge([
    'sub'         => 'ga',
    'permissions' => ['groups:read', 'groups:create', 'groups:update', 'groups:delete',
                      'posts:read', 'posts:write'],
], $parts));

// weak_group_admin holds the four groups:* permissions and posts:read only
$gcWeakGroupAdmin = static fn(array $parts = []): array => Fixture::actor(array_merge([
    'sub'         => 'wga',
    'permissions' => ['groups:read', 'groups:create', 'groups:update', 'groups:delete',
                      'posts:read'],
], $parts));

$pipelines[] = CTGTest::init('createGroup({ actor: group_admin, name: "east", roles: ["editor"] }) — returns { id, name, roles }; the id comes from storage and was not supplied by the caller')
    ->stage('create a group conferring one role', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld();
            $world['entry'] = $world['admin_ops']->createGroup([
                'actor' => $gcGroupAdmin(), 'name' => 'east', 'roles' => ['editor'],
            ]);
            return $world;
        })
    ->assert('the entry is the groupEntry shape', fn(CTGTestState $state) => array_keys($state->getSubject()['entry']), CTGTestPredicates::equals(['id', 'name', 'roles']))
    ->assert('the name is what was submitted', fn(CTGTestState $state) => $state->getSubject()['entry']['name'], CTGTestPredicates::equals('east'))
    ->assert('the roles are what were submitted', fn(CTGTestState $state) => $state->getSubject()['entry']['roles'], CTGTestPredicates::equals(['editor']))
    ->assert('the id is an integer storage assigned', fn(CTGTestState $state) => is_int($state->getSubject()['entry']['id']), CTGTestPredicates::isTrue())
    ->assert('and it resolves to the stored record', fn(CTGTestState $state) => $state->getSubject()['groups']->findById($state->getSubject()['entry']['id'])['name'], CTGTestPredicates::equals('east'))
    ;

$pipelines[] = CTGTest::init('createGroup({ actor, name: "east" }) with roles omitted — succeeds with roles: []; a group conferring nothing is legitimate')
    ->stage('create a group with no roles at all', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld();
            $world['entry'] = $world['admin_ops']->createGroup([
                'actor' => $gcGroupAdmin(), 'name' => 'east',
            ]);
            return $world;
        })
    ->assert('the entry confers nothing', fn(CTGTestState $state) => $state->getSubject()['entry']['roles'], CTGTestPredicates::equals([]))
    ->assert('and so does the stored record', fn(CTGTestState $state) => $state->getSubject()['groups']->findByName('east')['roles'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createGroup with a name that already exists — rejected, GROUP_ALREADY_EXISTS, and the existing group is unchanged')
    ->stage('create a group whose name is taken', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['author'])]);
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->createGroup([
                'actor' => $gcGroupAdmin(), 'name' => 'east', 'roles' => ['editor'],
            ]));
            return $world;
        })
    ->assert('rejected as GROUP_ALREADY_EXISTS', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('GROUP_ALREADY_EXISTS'))
    ->assert('the error carries no details', fn(CTGTestState $state) => $state->getSubject()['error']->data, CTGTestPredicates::isNull())
    ->assert('and the existing group is unchanged', fn(CTGTestState $state) => $state->getSubject()['groups']->findByName('east')['roles'], CTGTestPredicates::equals(['author']))
    ;

$pipelines[] = CTGTest::init('createGroup({ ..., name: "East" }) — rejected, INVALID_ARGUMENT (uppercase fails the group name rule, which is the role name rule)')
    ->stage('create a group with an uppercase name', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createGroup([
                'actor' => $gcGroupAdmin(), 'name' => 'East', 'roles' => [],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT — there is no group-name error type', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and nothing was stored', fn(CTGTestState $state) => $state->getSubject()['groups']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createGroup({ ..., name: "" }) — rejected, INVALID_ARGUMENT')
    ->stage('create a group with an empty name', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createGroup([
                'actor' => $gcGroupAdmin(), 'name' => '', 'roles' => [],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('createGroup({ ..., roles: ["ghost"] }) where ghost does not exist — rejected, ROLE_NOT_FOUND with details.name of "ghost", and no group is created')
    ->stage('compose a role name that resolves to nothing', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld();
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->createGroup([
                'actor' => $gcGroupAdmin(), 'name' => 'east', 'roles' => ['ghost'],
            ]));
            return $world;
        })
    ->assert('rejected as ROLE_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('ROLE_NOT_FOUND'))
    ->assert('the details name the role', fn(CTGTestState $state) => $state->getSubject()['error']->data['name'], CTGTestPredicates::equals('ghost'))
    ->assert('and no group was created', fn(CTGTestState $state) => $state->getSubject()['groups']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createGroup({ ..., roles: ["editor", "editor"] }) — stored deduplicated by first occurrence')
    ->stage('compose the same role twice', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld();
            $world['entry'] = $world['admin_ops']->createGroup([
                'actor' => $gcGroupAdmin(), 'name' => 'east', 'roles' => ['editor', 'editor'],
            ]);
            return $world;
        })
    ->assert('the stored list holds it once', fn(CTGTestState $state) => $state->getSubject()['groups']->findByName('east')['roles'], CTGTestPredicates::equals(['editor']))
    ->assert('and so does the entry', fn(CTGTestState $state) => $state->getSubject()['entry']['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('Composition is subset-checked. weak_group_admin creates a group conferring editor (which grants posts:write) — rejected, PERMISSION_DENIED, and no group record is created')
    ->stage('compose a role the caller cannot move', function (CTGTestState $state) use ($gcWorld, $gcWeakGroupAdmin) {
            $world = $gcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createGroup([
                'actor' => $gcWeakGroupAdmin(), 'name' => 'east', 'roles' => ['editor'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and no group record was created', fn(CTGTestState $state) => $state->getSubject()['groups']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('group_admin creates the same group — succeeds')
    ->stage('compose the same role as a caller who holds its permissions', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld();
            $world['entry'] = $world['admin_ops']->createGroup([
                'actor' => $gcGroupAdmin(), 'name' => 'east', 'roles' => ['editor'],
            ]);
            return $world;
        })
    ->assert('the group was created', fn(CTGTestState $state) => $state->getSubject()['groups']->findByName('east')['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('createGroup by a caller holding every permission except groups:create — rejected, PERMISSION_DENIED, and group storage is never read')
    ->stage('create a group without the permission to', function (CTGTestState $state) use ($gcWorld) {
            $world  = $gcWorld();
            $actor  = Fixture::actor(['permissions' => array_values(array_filter(
                array_merge(Fixture::ADMIN_PERMISSIONS, ['posts:read', 'posts:write']),
                static fn(string $one): bool => $one !== 'groups:create'
            ))]);
            $before = $world['groups']->calls('findByName') + $world['groups']->calls('list')
                + $world['groups']->calls('findById') + $world['groups']->calls('insert');
            $world['type']  = Fixture::type(fn() => $world['admin_ops']->createGroup([
                'actor' => $actor, 'name' => 'east', 'roles' => ['editor'],
            ]));
            $world['reads'] = $world['groups']->calls('findByName') + $world['groups']->calls('list')
                + $world['groups']->calls('findById') + $world['groups']->calls('insert') - $before;
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and group storage was never touched', fn(CTGTestState $state) => $state->getSubject()['reads'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('getGroup for an unknown id, by an actor holding groups:read globally — rejected, GROUP_NOT_FOUND, with no details')
    ->stage('read a group that does not exist, as a global holder', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->getGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 404,
            ]));
            return $world;
        })
    ->assert('rejected as GROUP_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('GROUP_NOT_FOUND'))
    ->assert('and it carries no details', fn(CTGTestState $state) => $state->getSubject()['error']->data, CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('The same call by an actor holding groups:read only in scoped form — rejected, PERMISSION_DENIED, per the Missing-Target Rule')
    ->stage('read a group that does not exist, as a scoped-only holder', function (CTGTestState $state) use ($gcWorld) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->getGroup([
                'actor' => Fixture::actor([
                    'permissions' => [], 'scoped_permissions' => ['groups:read'], 'group_ids' => [1],
                ]),
                'group_id' => 404,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED, not GROUP_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('getGroup by a caller lacking groups:read in both forms — rejected, PERMISSION_DENIED, and group storage is never read. The refusal precedes the read.')
    ->stage('read a group without the permission in either form', function (CTGTestState $state) use ($gcWorld) {
            $world  = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $before = $world['groups']->calls('findById');
            $world['type']  = Fixture::type(fn() => $world['admin_ops']->getGroup([
                'actor' => Fixture::actor(['permissions' => ['users:read']]), 'group_id' => 1,
            ]));
            $world['reads'] = $world['groups']->calls('findById') - $before;
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the group was never read, so ids cannot be probed', fn(CTGTestState $state) => $state->getSubject()['reads'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('listGroups with three groups and a global groups:read — returns all three ordered by name ascending')
    ->stage('list every group as a global holder', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([
                Fixture::groupRecord('west', ['author']),
                Fixture::groupRecord('east', ['editor']),
                Fixture::groupRecord('north', []),
            ]);
            $world['listing'] = $world['admin_ops']->listGroups(['actor' => $gcGroupAdmin()]);
            return $world;
        })
    ->assert('three entries', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::hasCount(3))
    ->assert('ordered by name ascending', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'name'), CTGTestPredicates::equals(['east', 'north', 'west']))
    ->assert('and each is the groupEntry shape', fn(CTGTestState $state) => array_keys($state->getSubject()['listing'][0]), CTGTestPredicates::equals(['id', 'name', 'roles']))
    ;

$pipelines[] = CTGTest::init('listGroups by a caller lacking groups:read in both forms — rejected, PERMISSION_DENIED')
    ->stage('list groups without the permission', function (CTGTestState $state) use ($gcWorld) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->listGroups([
                'actor' => Fixture::actor(['permissions' => ['users:read']]),
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('updateGroup({ actor, group_id, name: "east-1" }) — the name changes and roles is untouched')
    ->stage('rename a group', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['entry'] = $world['admin_ops']->updateGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 1, 'name' => 'east-1',
            ]);
            return $world;
        })
    ->assert('the name changed', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['name'], CTGTestPredicates::equals('east-1'))
    ->assert('and the roles did not', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('updateGroup({ actor, group_id, roles: ["author"] }) — replaces the role list; editor is gone, not merged')
    ->stage('replace a group role list', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['entry'] = $world['admin_ops']->updateGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 1, 'roles' => ['author'],
            ]);
            return $world;
        })
    ->assert('the stored list is exactly the submitted one', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['author']))
    ->assert('editor is gone rather than merged', fn(CTGTestState $state) => in_array('editor', $state->getSubject()['groups']->findById(1)['roles'], true), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('updateGroup({ actor, group_id, roles: [] }) — the group confers nothing, and every member resolves nothing from it at their next token issue')
    ->stage('empty a group role list and re-resolve a member', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld(
                [Fixture::groupRecord('east', ['editor'])],
                [Fixture::userRecord(['roles' => [], 'group_ids' => [1]])]
            );
            $world['before'] = $world['permission_service']->effectiveRoles([], [1]);
            $world['admin_ops']->updateGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 1, 'roles' => [],
            ]);
            $world['after'] = $world['permission_service']->effectiveRoles([], [1]);
            return $world;
        })
    ->assert('the member drew a role before', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals(['editor']))
    ->assert('the group now confers nothing', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals([]))
    ->assert('and the member resolves nothing from it', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals([]))
    ->assert('while the membership itself is untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('updateGroup renaming a group to a name another group holds — rejected, GROUP_ALREADY_EXISTS, and neither field is written')
    ->stage('rename a group onto a taken name while also changing its roles', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([
                Fixture::groupRecord('east', ['editor']),
                Fixture::groupRecord('west', ['author']),
            ]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 1, 'name' => 'west', 'roles' => ['author'],
            ]));
            return $world;
        })
    ->assert('rejected as GROUP_ALREADY_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('GROUP_ALREADY_EXISTS'))
    ->assert('the name was not written', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['name'], CTGTestPredicates::equals('east'))
    ->assert('and neither were the roles', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('updateGroup renaming a group to its own current name — succeeds and changes nothing')
    ->stage('rename a group to what it is already called', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 1, 'name' => 'east',
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('the name is what it was', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['name'], CTGTestPredicates::equals('east'))
    ->assert('and so are the roles', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('updateGroup for an unknown id, by a global holder — rejected, GROUP_NOT_FOUND; by a scoped-only holder — rejected, PERMISSION_DENIED')
    ->stage('update a group that does not exist, in both forms of authority', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['global'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 404, 'name' => 'west',
            ]));
            $world['scoped'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor' => Fixture::actor([
                    'permissions' => [], 'scoped_permissions' => ['groups:update'], 'group_ids' => [1],
                ]),
                'group_id' => 404, 'name' => 'west',
            ]));
            return $world;
        })
    ->assert('the global holder gets the not-found', fn(CTGTestState $state) => $state->getSubject()['global'], CTGTestPredicates::equals('GROUP_NOT_FOUND'))
    ->assert('and the scoped-only holder gets the refusal', fn(CTGTestState $state) => $state->getSubject()['scoped'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('updateGroup with an unknown role name — rejected, ROLE_NOT_FOUND, and the group is unchanged')
    ->stage('compose a role name that resolves to nothing', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->updateGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 1, 'roles' => ['ghost'],
            ]));
            return $world;
        })
    ->assert('rejected as ROLE_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('ROLE_NOT_FOUND'))
    ->assert('the details name the role', fn(CTGTestState $state) => $state->getSubject()['error']->data['name'], CTGTestPredicates::equals('ghost'))
    ->assert('and the group is unchanged', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('The union is checked, not the delta. A group confers ["editor"]; weak_group_admin submits roles: [] — rejected, PERMISSION_DENIED. Narrowing strips posts:write from every member at once.')
    ->stage('narrow a group beyond the caller reach', function (CTGTestState $state) use ($gcWorld, $gcWeakGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor' => $gcWeakGroupAdmin(), 'group_id' => 1, 'roles' => [],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the group is unchanged', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('group_admin submits that same narrowing — succeeds')
    ->stage('narrow a group the caller can move', function (CTGTestState $state) use ($gcWorld, $gcGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor' => $gcGroupAdmin(), 'group_id' => 1, 'roles' => [],
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the group confers nothing', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('weak_group_admin submits roles: ["reader"] on a group currently conferring ["editor"] — rejected; the removal half fails even though the addition half passes')
    ->stage('swap a strong role for a weak one, as a weak caller', function (CTGTestState $state) use ($gcWorld, $gcWeakGroupAdmin) {
            $world = $gcWorld([Fixture::groupRecord('east', ['editor'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor' => $gcWeakGroupAdmin(), 'group_id' => 1, 'roles' => ['reader'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the group is unchanged', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('A single submission that both adds a permitted role and removes a forbidden one — rejected, PERMISSION_DENIED, and neither change is applied')
    ->stage('submit one list that adds reader and removes editor, keeping author', function (CTGTestState $state) use ($gcWorld, $gcWeakGroupAdmin) {
            // author grants only posts:read, so it is delegable by the
            // weak caller and is neither added nor removed here; the
            // submission adds `reader` (permitted) and removes `editor`
            // (forbidden) in one call.
            $world = $gcWorld([Fixture::groupRecord('east', ['editor', 'author'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateGroup([
                'actor' => $gcWeakGroupAdmin(), 'group_id' => 1, 'roles' => ['author', 'reader'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the permitted addition was not applied either', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals(['editor', 'author']))
    ->assert('and the group was never written', fn(CTGTestState $state) => $state->getSubject()['groups']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

return $pipelines;

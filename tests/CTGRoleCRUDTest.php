<?php
declare(strict_types=1);

// Conformance: Role CRUD.
//
// Design doc "Conformance Test Cases" -> "Role CRUD", including the
// "Definition is subset-checked" cases the section ends with. Two
// things run through the whole section: `scoped` is required and never
// coerced, and a caller may only author authority they could move.
//
// Every application permission these cases compose is REGISTERED in the
// fixture's permission storage, because the registry check precedes the
// mayGrant check — an unregistered string would make every one of these
// fail as PERMISSION_NOT_FOUND and none of them would be about what it
// says it is.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// Every string these cases compose, registered
$rcRegistry = static fn(): array => array_map(
    static fn(string $one): array => Fixture::permissionRecord($one),
    ['posts:read', 'posts:write', 'posts:publish', 'a', 'b', 'c']
);

$rcWorld = static function (array $roles = []) use ($rcRegistry): array {
    return Fixture::adminWorld(['roles' => $roles, 'permissions' => $rcRegistry()]);
};

// A caller who may define roles and holds the named application
// permissions globally, and nothing else — notably no permissions:create
$rcAuthor = static fn(array $held = []): array => Fixture::actor([
    'permissions' => array_merge(['roles:read', 'roles:create', 'roles:update', 'roles:delete'], $held),
]);

// The same, holding the named application permissions only scopewise
$rcScopedAuthor = static fn(array $held = []): array => Fixture::actor([
    'permissions'        => ['roles:read', 'roles:create', 'roles:update', 'roles:delete'],
    'scoped_permissions' => $held,
    'group_ids'          => [1],
]);

$pipelines[] = CTGTest::init('scoped is required on createRole. createRole({ name: "editor", permissions: ["posts:read"] }) with the flag absent — rejected, INVALID_ARGUMENT, and no role record is created')
    ->stage('create a role without stating its scope', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor', 'permissions' => ['posts:read'],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and no role record was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('scoped is required on updateRole. updateRole({ name: "editor", permissions: ["posts:read"] }) with the flag absent — rejected, INVALID_ARGUMENT, and the role is unchanged. A missing field never turns a scoped role global.')
    ->stage('update a scoped role without stating its scope', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld([Fixture::roleRecord('editor', ['posts:write'], true)]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => Fixture::admin(), 'name' => 'editor', 'permissions' => ['posts:read'],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the permission list is unchanged', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:write']))
    ->assert('and the role is still scoped', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['scoped'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('createRole({ name: "editor", permissions: ["posts:read"], scoped: false }) — returns the entry with reserved: false and scoped: false; listRoles then contains it')
    ->stage('create an unscoped role', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]);
            $world['listing'] = $world['admin_ops']->listRoles(['actor' => Fixture::admin()]);
            return $world;
        })
    ->assert('the entry is the roleEntry shape', fn(CTGTestState $state) => array_keys($state->getSubject()['entry']), CTGTestPredicates::equals(['name', 'permissions', 'scoped', 'reserved']))
    ->assert('reserved is false', fn(CTGTestState $state) => $state->getSubject()['entry']['reserved'], CTGTestPredicates::isFalse())
    ->assert('scoped is false', fn(CTGTestState $state) => $state->getSubject()['entry']['scoped'], CTGTestPredicates::isFalse())
    ->assert('and listRoles contains it', fn(CTGTestState $state) => in_array('editor', array_column($state->getSubject()['listing'], 'name'), true), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('createRole({ name: "local", permissions: ["posts:read"], scoped: true }) by a caller holding posts:read globally — succeeds, and the stored entry has scoped: true')
    ->stage('create a scoped role from a globally held permission', function (CTGTestState $state) use ($rcWorld, $rcAuthor) {
            $world = $rcWorld();
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => $rcAuthor(['posts:read']), 'name' => 'local',
                'permissions' => ['posts:read'], 'scoped' => true,
            ]);
            return $world;
        })
    ->assert('the returned entry is scoped', fn(CTGTestState $state) => $state->getSubject()['entry']['scoped'], CTGTestPredicates::isTrue())
    ->assert('and so is the stored record', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('local')['scoped'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('createRole({ ..., scoped: "yes" }) — rejected, INVALID_ARGUMENT; the flag is a boolean and is not coerced. Repeat for scoped: null, scoped: 0, and scoped: "false".')
    ->stage('submit all four non-boolean scope values', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['types'] = [];
            foreach (['yes' => 'yes', 'null' => null, 'zero' => 0, 'false-string' => 'false'] as $label => $value) {
                $world['types'][$label] = Fixture::type(fn() => $world['admin_ops']->createRole([
                    'actor' => Fixture::admin(), 'name' => 'editor',
                    'permissions' => ['posts:read'], 'scoped' => $value,
                ]));
            }
            return $world;
        })
    ->assert('all four are INVALID_ARGUMENT', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()['types']))), CTGTestPredicates::equals(['INVALID_ARGUMENT']))
    ->assert('four submissions were made', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::hasCount(4))
    ->assert('and no role was created by any of them', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('updateRole({ name: "local", permissions: ["posts:read"], scoped: false }) on a role currently scoped: true, by an admin — succeeds and the role is now unscoped. The widening is stated, not inferred.')
    ->stage('widen a scoped role as an administrator', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld([Fixture::roleRecord('local', ['posts:read'], true)]);
            $world['entry'] = $world['admin_ops']->updateRole([
                'actor' => Fixture::admin(), 'name' => 'local',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the returned entry is unscoped', fn(CTGTestState $state) => $state->getSubject()['entry']['scoped'], CTGTestPredicates::isFalse())
    ->assert('and the stored record is unscoped', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('local')['scoped'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The same call by a caller holding posts:read only in scoped form — rejected, PERMISSION_DENIED')
    ->stage('try the same widening as a scoped-only holder', function (CTGTestState $state) use ($rcWorld, $rcScopedAuthor) {
            $world = $rcWorld([Fixture::roleRecord('local', ['posts:read'], true)]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => $rcScopedAuthor(['posts:read']), 'name' => 'local',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the role is still scoped', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('local')['scoped'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('createRole where editor already exists — rejected, ROLE_ALREADY_EXISTS, and the existing role is unchanged')
    ->stage('create a role whose name is taken', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld([Fixture::roleRecord('editor', ['posts:publish'], true)]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as ROLE_ALREADY_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ROLE_ALREADY_EXISTS'))
    ->assert('the existing permissions are unchanged', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:publish']))
    ->assert('and so is its scope flag', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['scoped'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('createRole({ name: "Editor", ... }) — rejected, INVALID_ARGUMENT (uppercase fails the role name rule)')
    ->stage('create a role with an uppercase name', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'Editor',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and nothing was stored', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createRole({ name: "", permissions: [], scoped: false }) — rejected, INVALID_ARGUMENT')
    ->stage('create a role with an empty name', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => '', 'permissions' => [], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('createRole({ name: "editor", permissions: [], scoped: false }) — accepted; a role granting nothing is legitimate')
    ->stage('create a role that grants nothing', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor', 'permissions' => [], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the entry grants nothing', fn(CTGTestState $state) => $state->getSubject()['entry']['permissions'], CTGTestPredicates::equals([]))
    ->assert('and it really was stored', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createRole({ ..., permissions: ["posts read"] }) — rejected, INVALID_ARGUMENT; a permission string carrying a space fails the permission string rule')
    ->stage('compose a permission string containing a space', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => ['posts read'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT — not PERMISSION_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and nothing was stored', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createRole({ ..., permissions: [<129 characters>] }) — rejected, INVALID_ARGUMENT')
    ->stage('compose a permission string one character over the limit', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => [str_repeat('p', 129)], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and nothing was stored', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createRole({ ..., permissions: ["posts:read", "posts:read"] }) — stored deduplicated by first occurrence')
    ->stage('compose the same permission twice', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => ['posts:read', 'posts:read'], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the stored list holds it once', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:read']))
    ->assert('and so does the returned entry', fn(CTGTestState $state) => $state->getSubject()['entry']['permissions'], CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGTest::init('updateRole({ name: "editor", permissions: ["posts:publish"], scoped: false }) — replaces the list; posts:read is gone, not merged')
    ->stage('replace a role permission list', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld([Fixture::roleRecord('editor', ['posts:read'])]);
            $world['entry'] = $world['admin_ops']->updateRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => ['posts:publish'], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the stored list is exactly the submitted one', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:publish']))
    ->assert('posts:read is gone rather than merged', fn(CTGTestState $state) => in_array('posts:read', $state->getSubject()['roles']->findByName('editor')['permissions'], true), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('updateRole({ name: "editor", permissions: [], scoped: false }) — the role now grants nothing, and holders resolve to []')
    ->stage('empty a role permission list', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld([Fixture::roleRecord('editor', ['posts:read', 'posts:write'])]);
            $world['admin_ops']->updateRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
                'permissions' => [], 'scoped' => false,
            ]);
            $world['resolved'] = $world['permission_service']->resolvePermissions(['editor']);
            return $world;
        })
    ->assert('the role grants nothing', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals([]))
    ->assert('and a holder resolves nothing from it', fn(CTGTestState $state) => $state->getSubject()['resolved'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('updateRole({ name: "ghost", permissions: [], scoped: false }) for an unknown name — rejected, ROLE_NOT_FOUND with details.name equal to that name')
    ->stage('update a role that does not exist', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['error'] = Fixture::error(fn() => $world['admin_ops']->updateRole([
                'actor' => Fixture::admin(), 'name' => 'ghost', 'permissions' => [], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as ROLE_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['error']->type, CTGTestPredicates::equals('ROLE_NOT_FOUND'))
    ->assert('and the details name the role', fn(CTGTestState $state) => $state->getSubject()['error']->data['name'], CTGTestPredicates::equals('ghost'))
    ;

$pipelines[] = CTGTest::init('deleteRole for an unknown name — rejected, ROLE_NOT_FOUND')
    ->stage('delete a role that does not exist', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->deleteRole([
                'actor' => Fixture::admin(), 'name' => 'ghost',
            ]));
            return $world;
        })
    ->assert('rejected as ROLE_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ROLE_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('listRoles with two stored roles — four entries: admin then user, both reserved and unscoped, then the two stored roles by name ascending with reserved: false and each with its stored scope flag')
    ->stage('list roles over two stored ones', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld([
                Fixture::roleRecord('zebra', ['posts:read'], true),
                Fixture::roleRecord('alpha', ['posts:write']),
            ]);
            $world['listing'] = $world['admin_ops']->listRoles(['actor' => Fixture::admin()]);
            return $world;
        })
    ->assert('four entries', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::hasCount(4))
    ->assert('the reserved two come first, in their fixed order, then the stored two by name ascending', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'name'), CTGTestPredicates::equals(['admin', 'user', 'alpha', 'zebra']))
    ->assert('the reserved flags follow the same order', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'reserved'), CTGTestPredicates::equals([true, true, false, false]))
    ->assert('both reserved entries are unscoped, and each stored role carries its own flag', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'scoped'), CTGTestPredicates::equals([false, false, false, true]))
    ->assert('and the reserved admin entry carries its sixteen permissions', fn(CTGTestState $state) => $state->getSubject()['listing'][0]['permissions'], CTGTestPredicates::equals(Fixture::ADMIN_PERMISSIONS))
    ;

$pipelines[] = CTGTest::init('createRole({ name: "admin", permissions: [], scoped: true }) — rejected, ROLE_RESERVED; the reserved roles cannot be made scoped by any route')
    ->stage('try to define a scoped admin', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'admin', 'permissions' => [], 'scoped' => true,
            ]));
            return $world;
        })
    ->assert('rejected as ROLE_RESERVED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ROLE_RESERVED'))
    ->assert('and no row was written', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('listRoles with empty storage — returns exactly two entries, the reserved admin and user')
    ->stage('list roles on a fresh deployment', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['listing'] = $world['admin_ops']->listRoles(['actor' => Fixture::admin()]);
            return $world;
        })
    ->assert('exactly two entries', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::hasCount(2))
    ->assert('admin then user', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'name'), CTGTestPredicates::equals(['admin', 'user']))
    ->assert('both reserved', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'reserved'), CTGTestPredicates::equals([true, true]))
    ;

/* Definition is subset-checked */

$pipelines[] = CTGTest::init('Definition is subset-checked. createRole({ ..., permissions: ["posts:write"] }) by a caller holding roles:create but not posts:write, and not permissions:create — rejected, PERMISSION_DENIED, and no role record is created')
    ->stage('author authority the caller cannot move', function (CTGTestState $state) use ($rcWorld, $rcAuthor) {
            $world = $rcWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => $rcAuthor(['posts:read']), 'name' => 'editor',
                'permissions' => ['posts:write'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and no role record was created', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The same call by a caller who holds every permission in the submitted list — succeeds')
    ->stage('author authority the caller does hold', function (CTGTestState $state) use ($rcWorld, $rcAuthor) {
            $world = $rcWorld();
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => $rcAuthor(['posts:read', 'posts:write']), 'name' => 'editor',
                'permissions' => ['posts:write'], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the role was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:write']))
    ->assert('and the entry came back', fn(CTGTestState $state) => $state->getSubject()['entry']['name'], CTGTestPredicates::equals('editor'))
    ;

$pipelines[] = CTGTest::init('createRole({ name: "hollow", permissions: [], scoped: false }) by a caller holding only roles:create — succeeds; an empty list is trivially spanned')
    ->stage('author a role that grants nothing, holding nothing', function (CTGTestState $state) use ($rcWorld) {
            $world = $rcWorld();
            $world['entry'] = $world['admin_ops']->createRole([
                'actor' => Fixture::actor(['permissions' => ['roles:create']]), 'name' => 'hollow',
                'permissions' => [], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the role was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('hollow')['permissions'], CTGTestPredicates::equals([]))
    ->assert('and the entry came back', fn(CTGTestState $state) => $state->getSubject()['entry']['name'], CTGTestPredicates::equals('hollow'))
    ;

$pipelines[] = CTGTest::init('updateRole cannot inflate. A caller holding posts:read and roles:update submits ["posts:read", "posts:write"] on a role conferring ["posts:read"] — rejected, PERMISSION_DENIED, and the role is unchanged')
    ->stage('try to inflate a role beyond the caller reach', function (CTGTestState $state) use ($rcWorld, $rcAuthor) {
            $world = $rcWorld([Fixture::roleRecord('reader', ['posts:read'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => $rcAuthor(['posts:read']), 'name' => 'reader',
                'permissions' => ['posts:read', 'posts:write'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the role is unchanged', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('reader')['permissions'], CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGTest::init('updateRole cannot narrow beyond the caller reach either. The same caller submits ["posts:read"] on a role conferring ["posts:read", "posts:write"] — rejected, PERMISSION_DENIED. The check covers the union of current and submitted.')
    ->stage('try to narrow a role the caller cannot fully move', function (CTGTestState $state) use ($rcWorld, $rcAuthor) {
            $world = $rcWorld([Fixture::roleRecord('editor', ['posts:read', 'posts:write'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => $rcAuthor(['posts:read']), 'name' => 'editor',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the role is unchanged', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ;

$pipelines[] = CTGTest::init('A caller holding both posts:read and posts:write performs that same narrowing — succeeds')
    ->stage('narrow a role the caller can fully move', function (CTGTestState $state) use ($rcWorld, $rcAuthor) {
            $world = $rcWorld([Fixture::roleRecord('editor', ['posts:read', 'posts:write'])]);
            $world['entry'] = $world['admin_ops']->updateRole([
                'actor' => $rcAuthor(['posts:read', 'posts:write']), 'name' => 'editor',
                'permissions' => ['posts:read'], 'scoped' => false,
            ]);
            return $world;
        })
    ->assert('the role was narrowed', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGTest::init('The union is what is checked, not the delta and not the submitted list. With a role conferring ["a", "b"] and a caller holding only a: removing b is rejected, resubmitting ["a","b"] is rejected, and ["a","b","c"] where the caller holds c is rejected.')
    ->stage('submit all three edits against the same role', function (CTGTestState $state) use ($rcWorld, $rcAuthor) {
            $world = $rcWorld([Fixture::roleRecord('ab', ['a', 'b'])]);
            $actor = $rcAuthor(['a', 'c']);
            $world['types'] = [
                'removes-b'   => Fixture::type(fn() => $world['admin_ops']->updateRole([
                    'actor' => $actor, 'name' => 'ab', 'permissions' => ['a'], 'scoped' => false,
                ])),
                'still-covers-b' => Fixture::type(fn() => $world['admin_ops']->updateRole([
                    'actor' => $actor, 'name' => 'ab', 'permissions' => ['a', 'b'], 'scoped' => false,
                ])),
                'adds-c'      => Fixture::type(fn() => $world['admin_ops']->updateRole([
                    'actor' => $actor, 'name' => 'ab', 'permissions' => ['a', 'b', 'c'], 'scoped' => false,
                ])),
            ];
            return $world;
        })
    ->assert('all three are PERMISSION_DENIED', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()['types']))), CTGTestPredicates::equals(['PERMISSION_DENIED']))
    ->assert('three submissions were made', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::hasCount(3))
    ->assert('and the role is untouched', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('ab')['permissions'], CTGTestPredicates::equals(['a', 'b']))
    ;

$pipelines[] = CTGTest::init('An administrator performs each of those three edits — all succeed, because holding permissions:create makes mayGrant true over any list. No role is ever uneditable by an admin.')
    ->stage('run the same three edits as an administrator', function (CTGTestState $state) use ($rcWorld) {
            $world  = $rcWorld([Fixture::roleRecord('ab', ['a', 'b'])]);
            $actor  = Fixture::admin();
            $world['results'] = [];
            foreach ([['a'], ['a', 'b'], ['a', 'b', 'c']] as $index => $submitted) {
                $world['results'][$index] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                    'actor' => $actor, 'name' => 'ab', 'permissions' => $submitted, 'scoped' => false,
                ]));
            }
            return $world;
        })
    ->assert('none of the three threw', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()['results']))), CTGTestPredicates::equals(['NO_THROW']))
    ->assert('and the last edit is what the role now confers', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('ab')['permissions'], CTGTestPredicates::equals(['a', 'b', 'c']))
    ;

$pipelines[] = CTGTest::init('deleteRole is guarded the same way. A caller holding roles:delete and posts:read deletes a role conferring ["posts:read", "posts:write"] — rejected, PERMISSION_DENIED, and the role and its holders are untouched')
    ->stage('try to delete a role beyond the caller reach', function (CTGTestState $state) use ($rcRegistry) {
            $world = Fixture::adminWorld([
                'roles'       => [Fixture::roleRecord('editor', ['posts:read', 'posts:write'])],
                'permissions' => $rcRegistry(),
                'users'       => [Fixture::userRecord(['roles' => ['user', 'editor']])],
            ]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->deleteRole([
                'actor' => Fixture::actor(['permissions' => ['roles:delete', 'posts:read']]),
                'name'  => 'editor',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the role record survives', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ->assert('the holder still holds it', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user', 'editor']))
    ->assert('and no cascade ran', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeRoleFromAll'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('The same caller deletes a role conferring only ["posts:read"] — succeeds, and the cascade runs')
    ->stage('delete a role the caller can move', function (CTGTestState $state) use ($rcRegistry) {
            $world = Fixture::adminWorld([
                'roles'       => [Fixture::roleRecord('reader', ['posts:read'])],
                'permissions' => $rcRegistry(),
                'users'       => [Fixture::userRecord(['roles' => ['user', 'reader']])],
            ]);
            $world['result'] = $world['admin_ops']->deleteRole([
                'actor' => Fixture::actor(['permissions' => ['roles:delete', 'posts:read']]),
                'name'  => 'reader',
            ]);
            return $world;
        })
    ->assert('the role record is gone', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('reader'), CTGTestPredicates::isNull())
    ->assert('the user-side cascade ran exactly once', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeRoleFromAll'), CTGTestPredicates::equals(1))
    ->assert('the group-side cascade ran exactly once', fn(CTGTestState $state) => $state->getSubject()['groups']->calls('removeRoleFromAll'), CTGTestPredicates::equals(1))
    ->assert('and the holder no longer holds it', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ;

$pipelines[] = CTGTest::init('An admin deletes any role — succeeds')
    ->stage('delete a role holding permissions the admin does not hold', function (CTGTestState $state) use ($rcRegistry) {
            $world = Fixture::adminWorld([
                'roles'       => [Fixture::roleRecord('editor', ['posts:read', 'posts:write'], true)],
                'permissions' => $rcRegistry(),
            ]);
            $world['result'] = $world['admin_ops']->deleteRole([
                'actor' => Fixture::admin(), 'name' => 'editor',
            ]);
            return $world;
        })
    ->assert('the status came back', fn(CTGTestState $state) => $state->getSubject()['result']['status'], CTGTestPredicates::equals('deleted'))
    ->assert('and the role record is gone', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor'), CTGTestPredicates::isNull())
    ;

return $pipelines;

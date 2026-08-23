<?php
declare(strict_types=1);

// Conformance: Permission Registry.
//
// Design doc "Conformance Test Cases" -> "Permission Registry". The
// registry governs EXISTENCE, not meaning: registering a string makes it
// composable into roles and grants it to nobody.
//
// NOTE: "listPermissions with permission storage configured to throw —
//       the reserved entries still resolve" is bound literally: the
//       registry double is armed on `list` and the call is expected to
//       return the twenty-two reserved entries. Neither the doc nor the
//       PHP spec gives listPermissions a catch, so this case is the one
//       place the two documents may disagree; it is flagged in
//       DECISIONS "## Tests" rather than softened here.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$prWorld = static fn(array $permissions = [], array $roles = []): array => Fixture::adminWorld([
    'permissions' => $permissions, 'roles' => $roles,
]);

// The twenty-two reserved permission strings, admin's sixteen then user's six
$prReserved = static fn(): array => array_merge(Fixture::ADMIN_PERMISSIONS, Fixture::USER_PERMISSIONS);

$pipelines[] = CTGTest::init('listPermissions with an empty registry — returns exactly twenty-two entries, all reserved: true: admin sixteen in order, then user six in order')
    ->stage('list permissions on a fresh deployment', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['listing'] = $world['admin_ops']->listPermissions(['actor' => Fixture::admin()]);
            return $world;
        })
    ->assert('twenty-two entries', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::hasCount(22))
    ->assert('the sixteen then the six, in order', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'name'), CTGTestPredicates::equals($prReserved()))
    ->assert('every one reserved', fn(CTGTestState $state) => array_values(array_unique(array_column($state->getSubject()['listing'], 'reserved'))), CTGTestPredicates::equals([true]))
    ->assert('and each is the permissionEntry shape', fn(CTGTestState $state) => array_keys($state->getSubject()['listing'][0]), CTGTestPredicates::equals(['id', 'name', 'reserved']))
    ;

$pipelines[] = CTGTest::init('listPermissions with two registered permissions — returns twenty-four entries, the twenty-two reserved first, then the two by name ascending with reserved: false')
    ->stage('list permissions over two registered ones', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld([
                Fixture::permissionRecord('stock:write'),
                Fixture::permissionRecord('inventory:write'),
            ]);
            $world['listing'] = $world['admin_ops']->listPermissions(['actor' => Fixture::admin()]);
            return $world;
        })
    ->assert('twenty-four entries', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::hasCount(24))
    ->assert('the reserved twenty-two come first, in order', fn(CTGTestState $state) => array_slice(array_column($state->getSubject()['listing'], 'name'), 0, 22), CTGTestPredicates::equals($prReserved()))
    ->assert('then the registered two by name ascending', fn(CTGTestState $state) => array_slice(array_column($state->getSubject()['listing'], 'name'), 22), CTGTestPredicates::equals(['inventory:write', 'stock:write']))
    ->assert('and the registered two are not reserved', fn(CTGTestState $state) => array_slice(array_column($state->getSubject()['listing'], 'reserved'), 22), CTGTestPredicates::equals([false, false]))
    ;

$pipelines[] = CTGTest::init('listPermissions with permission storage configured to throw — the reserved entries still resolve')
    ->stage('list permissions with the registry armed to throw', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['permissions']->throwOn('list');
            $world['listing'] = Fixture::result(fn() => $world['admin_ops']->listPermissions([
                'actor' => Fixture::admin(),
            ]));
            return $world;
        })
    ->assert('the twenty-two reserved entries came back', fn(CTGTestState $state) => array_column($state->getSubject()['listing'] ?? [], 'name'), CTGTestPredicates::equals($prReserved()))
    ;

$pipelines[] = CTGTest::init('listPermissions by a caller holding every permission except permissions:read — rejected, PERMISSION_DENIED')
    ->stage('list permissions without the one permission that gates it', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->listPermissions([
                'actor' => Fixture::actor(['permissions' => array_values(array_filter(
                    Fixture::ADMIN_PERMISSIONS,
                    static fn(string $one): bool => $one !== 'permissions:read'
                ))]),
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('createPermission({ actor, name: "inventory:write" }) — succeeds, returns an entry with reserved: false and a fresh id; the permission is now registered and held by nobody')
    ->stage('register a new capability', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld([], [Fixture::roleRecord('editor', [])]);
            $world['entry'] = $world['admin_ops']->createPermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]);
            return $world;
        })
    ->assert('the entry is the permissionEntry shape', fn(CTGTestState $state) => array_keys($state->getSubject()['entry']), CTGTestPredicates::equals(['id', 'name', 'reserved']))
    ->assert('it is not reserved', fn(CTGTestState $state) => $state->getSubject()['entry']['reserved'], CTGTestPredicates::isFalse())
    ->assert('it carries an id', fn(CTGTestState $state) => $state->getSubject()['entry']['id'], CTGTestPredicates::isNotNull())
    ->assert('the registry now holds it', fn(CTGTestState $state) => $state->getSubject()['permissions']->findByName('inventory:write')['name'], CTGTestPredicates::equals('inventory:write'))
    ->assert('and no role holds it — registering grants it to nobody', fn(CTGTestState $state) => array_values(array_filter($state->getSubject()['roles']->list(), static fn(array $one): bool => in_array('inventory:write', $one['permissions'], true))), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createPermission for a name already registered — rejected, PERMISSION_ALREADY_EXISTS')
    ->stage('register a string the registry already holds', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld([Fixture::permissionRecord('inventory:write')]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createPermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_ALREADY_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_ALREADY_EXISTS'))
    ;

$pipelines[] = CTGTest::init('createPermission({ actor, name: "users:read" }) — rejected, PERMISSION_ALREADY_EXISTS; reserved names are already registered')
    ->stage('register a reserved string', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createPermission([
                'actor' => Fixture::admin(), 'name' => 'users:read',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_ALREADY_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_ALREADY_EXISTS'))
    ->assert('and no row was written for it', fn(CTGTestState $state) => $state->getSubject()['permissions']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('createPermission with a name containing a space — rejected, INVALID_ARGUMENT')
    ->stage('register a string carrying a space', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createPermission([
                'actor' => Fixture::admin(), 'name' => 'inventory write',
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and nothing was registered', fn(CTGTestState $state) => $state->getSubject()['permissions']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('updatePermission({ actor, name: "users:read", new_name: "x" }) — rejected, PERMISSION_RESERVED')
    ->stage('rename a reserved permission', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'users:read', 'new_name' => 'x',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_RESERVED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_RESERVED'))
    ;

$pipelines[] = CTGTest::init('deletePermission({ actor, name: "permissions:create" }) — rejected, PERMISSION_RESERVED. The permission that mints capabilities cannot be unmade.')
    ->stage('delete the permission that mints capabilities', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->deletePermission([
                'actor' => Fixture::admin(), 'name' => 'permissions:create',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_RESERVED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_RESERVED'))
    ->assert('and it still resolves as a reserved admin permission', fn(CTGTestState $state) => in_array('permissions:create', $state->getSubject()['permission_service']->resolvePermissions(['admin']), true), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('updatePermission for an unregistered name — rejected, PERMISSION_NOT_FOUND')
    ->stage('rename a string the registry does not hold', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('updatePermission({ name: "bad name", new_name: "stock:write" }) — rejected, INVALID_ARGUMENT, not PERMISSION_NOT_FOUND: a malformed name fails the permission string rule before any lookup, and the registry is never read')
    ->stage('rename from a malformed name', function (CTGTestState $state) use ($prWorld) {
            $world  = $prWorld();
            $before = $world['permissions']->calls('findByName');
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'bad name', 'new_name' => 'stock:write',
            ]));
            $world['reads'] = $world['permissions']->calls('findByName') - $before;
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and the registry was never read', fn(CTGTestState $state) => $state->getSubject()['reads'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('deletePermission for an unregistered name — rejected, PERMISSION_NOT_FOUND')
    ->stage('delete a string the registry does not hold', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->deletePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('updatePermission whose new_name is already registered — rejected, PERMISSION_ALREADY_EXISTS')
    ->stage('rename onto a string the registry already holds', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld([
                Fixture::permissionRecord('inventory:write'),
                Fixture::permissionRecord('stock:write'),
            ]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_ALREADY_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_ALREADY_EXISTS'))
    ->assert('and the original name is unchanged', fn(CTGTestState $state) => $state->getSubject()['permissions']->findByName('inventory:write')['name'], CTGTestPredicates::equals('inventory:write'))
    ;

$pipelines[] = CTGTest::init('updatePermission keeps the record id and changes only its name')
    ->stage('rename a registered permission and compare the ids', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld([Fixture::permissionRecord('inventory:write')]);
            $world['before_id'] = $world['permissions']->findByName('inventory:write')['id'];
            $world['entry'] = $world['admin_ops']->updatePermission([
                'actor' => Fixture::admin(), 'name' => 'inventory:write', 'new_name' => 'stock:write',
            ]);
            return $world;
        })
    ->assert('the entry carries the new name', fn(CTGTestState $state) => $state->getSubject()['entry']['name'], CTGTestPredicates::equals('stock:write'))
    ->assert('the id is the one the record already had', fn(CTGTestState $state) => $state->getSubject()['entry']['id'] === $state->getSubject()['before_id'], CTGTestPredicates::isTrue())
    ->assert('the old name resolves to nothing', fn(CTGTestState $state) => $state->getSubject()['permissions']->findByName('inventory:write'), CTGTestPredicates::isNull())
    ->assert('and the stored record kept its id', fn(CTGTestState $state) => $state->getSubject()['permissions']->findByName('stock:write')['id'] === $state->getSubject()['before_id'], CTGTestPredicates::isTrue())
    ;

return $pipelines;

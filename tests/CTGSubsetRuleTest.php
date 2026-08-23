<?php
declare(strict_types=1);

// Conformance: The Subset Rule.
//
// Design doc "Conformance Test Cases" -> "The Subset Rule". One rule at
// the point authority moves onto a user: every ADDED and every REMOVED
// role must be delegable by the caller. Removal is guarded exactly as
// tightly as addition, and the two operations outside the rule
// (bootstrapAdmin, register) are outside it by construction.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$srRegistry = static fn(): array => array_map(
    static fn(string $one): array => Fixture::permissionRecord($one),
    ['posts:read', 'posts:write']
);

$srWorld = static function (array $users = [], array $config = []) use ($srRegistry): array {
    return Fixture::adminWorld([
        'permissions' => $srRegistry(),
        'roles'       => [
            Fixture::roleRecord('editor', ['posts:read', 'posts:write']),
            Fixture::roleRecord('reader', ['posts:read']),
            Fixture::roleRecord('nothing_role', []),
        ],
        'users'       => $users !== [] ? $users : [Fixture::userRecord()],
        'config'      => $config,
    ]);
};

// full_admin holds all sixteen administration permissions, the
// permissions:* family included
$srFullAdmin = static fn(string $sub = 'a1'): array => Fixture::admin(['sub' => $sub]);

// weak_admin holds users:read and users:update only — notably no permissions:*
$srWeakAdmin = static fn(): array => Fixture::actor([
    'sub' => 'a2', 'permissions' => ['users:read', 'users:update'],
]);

// A caller holding exactly the named application permissions, plus the
// two user permissions an assignment needs
$srCaller = static fn(array $held): array => Fixture::actor([
    'sub' => 'a3', 'permissions' => array_merge(['users:read', 'users:update', 'users:create'], $held),
]);

$pipelines[] = CTGTest::init('full_admin assigns admin to a user — allowed. Admins mint admins.')
    ->stage('assign the reserved admin role as a full administrator', function (CTGTestState $state) use ($srWorld, $srFullAdmin) {
            $world = $srWorld();
            $world['profile'] = Fixture::result(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srFullAdmin(), 'user_id' => 'u1', 'roles' => ['user', 'admin'],
            ]));
            return $world;
        })
    ->assert('the assignment was applied', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user', 'admin']))
    ->assert('and the profile reports it', fn(CTGTestState $state) => $state->getSubject()['profile']['roles'], CTGTestPredicates::equals(['user', 'admin']))
    ;

$pipelines[] = CTGTest::init('weak_admin assigns admin to a user — rejected, PERMISSION_DENIED, and nothing is written')
    ->stage('assign admin as a caller who holds no permissions:*', function (CTGTestState $state) use ($srWorld, $srWeakAdmin) {
            $world = $srWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srWeakAdmin(), 'user_id' => 'u1', 'roles' => ['user', 'admin'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the roles are unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('A caller holding exactly editor permissions assigns editor — allowed (equal)')
    ->stage('assign a role whose permissions equal the caller own', function (CTGTestState $state) use ($srWorld, $srCaller) {
            $world = $srWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srCaller(['posts:read', 'posts:write']), 'user_id' => 'u1',
                'roles' => ['user', 'editor'],
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the role was assigned', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user', 'editor']))
    ;

$pipelines[] = CTGTest::init('The same caller assigns reader — allowed (weaker: a strict subset)')
    ->stage('assign a strictly weaker role', function (CTGTestState $state) use ($srWorld, $srCaller) {
            $world = $srWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srCaller(['posts:read', 'posts:write']), 'user_id' => 'u1',
                'roles' => ['user', 'reader'],
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the role was assigned', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user', 'reader']))
    ;

$pipelines[] = CTGTest::init('A caller holding exactly reader permissions assigns editor — rejected, PERMISSION_DENIED (stronger)')
    ->stage('assign a strictly stronger role', function (CTGTestState $state) use ($srWorld, $srCaller) {
            $world = $srWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srCaller(['posts:read']), 'user_id' => 'u1',
                'roles' => ['user', 'editor'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Any caller with users:update assigns nothing_role — allowed; an empty permission set is trivially a subset')
    ->stage('assign a role that confers nothing, holding nothing', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::actor(['sub' => 'a4', 'permissions' => ['users:update']]),
                'user_id' => 'u1', 'roles' => ['user', 'nothing_role'],
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the role was assigned', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user', 'nothing_role']))
    ;

$pipelines[] = CTGTest::init('Removal is guarded: weak_admin submits a role list that removes admin from a user who holds it — rejected, PERMISSION_DENIED, and the target still holds admin')
    ->stage('strip admin from a holder as a weak caller', function (CTGTestState $state) use ($srWorld, $srWeakAdmin) {
            $world = $srWorld([Fixture::userRecord(['roles' => ['user', 'admin']])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srWeakAdmin(), 'user_id' => 'u1', 'roles' => ['user'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the target still holds admin', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user', 'admin']))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('full_admin removes admin from another user — allowed')
    ->stage('strip admin from a holder as a full administrator', function (CTGTestState $state) use ($srWorld, $srFullAdmin) {
            $world = $srWorld([Fixture::userRecord(['roles' => ['user', 'admin']])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srFullAdmin(), 'user_id' => 'u1', 'roles' => ['user'],
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the role is gone', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ;

$pipelines[] = CTGTest::init('Self-demotion: full_admin removes admin from their own user record — allowed, since the role permissions are by definition a subset of their own')
    ->stage('an administrator demotes themselves', function (CTGTestState $state) use ($srWorld, $srFullAdmin) {
            $world = $srWorld([Fixture::userRecord(['id' => 'a1', 'roles' => ['user', 'admin']])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srFullAdmin('a1'), 'user_id' => 'a1', 'roles' => ['user'],
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and they no longer hold admin', fn(CTGTestState $state) => $state->getSubject()['users']->findById('a1')['roles'], CTGTestPredicates::equals(['user']))
    ;

$pipelines[] = CTGTest::init('Unchanged roles are not checked: weak_admin submits a role list identical to a user current ["admin"] — allowed, because added and removed are both empty')
    ->stage('resubmit a user existing roles unchanged as a weak caller', function (CTGTestState $state) use ($srWorld, $srWeakAdmin) {
            $world = $srWorld([Fixture::userRecord(['roles' => ['admin']])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srWeakAdmin(), 'user_id' => 'u1', 'roles' => ['admin'],
            ]));
            return $world;
        })
    ->assert('nothing was thrown — nothing was delegated, so nothing was checked', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the roles are what they were', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['admin']))
    ;

$pipelines[] = CTGTest::init('weak_admin updates only name on a user holding admin, omitting roles entirely — allowed')
    ->stage('rename a strong user as a weak caller', function (CTGTestState $state) use ($srWorld, $srWeakAdmin) {
            $world = $srWorld([Fixture::userRecord(['roles' => ['admin'], 'name' => 'Original'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srWeakAdmin(), 'user_id' => 'u1', 'name' => 'Renamed',
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('the name changed', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['name'], CTGTestPredicates::equals('Renamed'))
    ->assert('and the roles did not', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['admin']))
    ;

$pipelines[] = CTGTest::init('A single submission that both adds a permitted role and removes a forbidden one — rejected, PERMISSION_DENIED, and neither change is applied')
    ->stage('submit one list that adds reader and removes admin', function (CTGTestState $state) use ($srWorld, $srCaller) {
            $world = $srWorld([Fixture::userRecord(['roles' => ['admin']])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $srCaller(['posts:read', 'posts:write']), 'user_id' => 'u1',
                'roles' => ['reader'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the permitted addition was not applied either', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['admin']))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('adminCreateUser with a role the caller may not delegate — rejected, PERMISSION_DENIED, and no user record is created')
    ->stage('create a user carrying a role the caller cannot move', function (CTGTestState $state) use ($srWorld, $srCaller) {
            $world = $srWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminCreateUser([
                'actor' => $srCaller(['posts:read']), 'email' => 'new@example.com',
                'password' => Fixture::PASSWORD, 'roles' => ['editor'],
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and no user record was created', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin grants admin with no actor at all — allowed; it is outside the rule by construction')
    ->stage('bootstrap the first administrator on an empty system', function (CTGTestState $state) {
            $world = Fixture::adminWorld([
                'users'  => [],
                'config' => ['bootstrap_secret_hash' => Fixture::bootstrapSecretHash()],
            ]);
            $world['profile'] = Fixture::result(fn() => $world['admin_ops']->bootstrapAdmin([
                'secret' => Fixture::BOOTSTRAP_SECRET, 'email' => 'root@example.com',
                'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the profile carries the reserved admin role', fn(CTGTestState $state) => $state->getSubject()['profile']['roles'], CTGTestPredicates::equals(['admin']))
    ->assert('and the stored record does too, with no actor having been supplied', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('root@example.com')['roles'], CTGTestPredicates::equals(['admin']))
    ;

$pipelines[] = CTGTest::init('register assigns the reserved user role with no actor — allowed; also outside the rule, and not configurable')
    ->stage('register with no actor at all', function (CTGTestState $state) {
            $world = Fixture::world(['users' => []]);
            $world['result'] = $world['auth']->register([
                'email' => 'joined@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            return $world;
        })
    ->assert('the registered user holds exactly the reserved user role', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('joined@example.com')['roles'], CTGTestPredicates::equals(['user']))
    ->assert('and the verification mail went out, so the flow really ran', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION), CTGTestPredicates::hasCount(1))
    ;

return $pipelines;

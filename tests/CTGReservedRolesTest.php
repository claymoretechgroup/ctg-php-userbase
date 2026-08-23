<?php
declare(strict_types=1);

// Conformance: Reserved Roles.
//
// Design doc "Conformance Test Cases" -> "Reserved Roles". `admin` and
// `user` are fixed in code: they are never rows in role storage, they
// resolve with role storage empty or failing, and all three definition
// operations refuse them.
//
// NOTE: the section's last case is "a fresh deployment with empty role
//       storage: register a user, then login, then GET /me — succeeds".
//       Two bindings had to be chosen. `register` produces a `pending`
//       account, which `login` refuses, so the pipeline verifies the
//       address through the token the mailer recorded — the case is
//       about role configuration, not about the pending gate. And
//       "GET /me" is bound as `getProfile` with the actor built from the
//       access token the login returned, which is exactly what the
//       endpoint layer does with it. See DECISIONS "## Tests".
//
// All-fakes: CTGUserbaseFixture::permissionWorld, ::adminWorld, ::world.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// The six refusals the section asks for, run against one admin world
$rrSixRefusals = static function (array $world): array {
    $ops   = $world['admin_ops'];
    $actor = Fixture::admin();
    $types = [];
    foreach (['admin', 'user'] as $name) {
        $types['create:' . $name] = Fixture::type(fn() => $ops->createRole([
            'actor' => $actor, 'name' => $name, 'permissions' => [], 'scoped' => false,
        ]));
        $types['update:' . $name] = Fixture::type(fn() => $ops->updateRole([
            'actor' => $actor, 'name' => $name, 'permissions' => [], 'scoped' => false,
        ]));
        $types['delete:' . $name] = Fixture::type(fn() => $ops->deleteRole([
            'actor' => $actor, 'name' => $name,
        ]));
    }
    return $types;
};

$pipelines[] = CTGTest::init('reservedPermissions("admin") — exactly the sixteen administration permissions, in that order')
    ->stage('ask for the reserved admin permissions', function (CTGTestState $state) {
            $world = Fixture::permissionWorld();
            $world['result'] = $world['service']->reservedPermissions('admin');
            return $world;
        })
    ->assert('exactly the sixteen, in the stated order', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([
            'users:read', 'users:create', 'users:update', 'users:delete',
            'roles:read', 'roles:create', 'roles:update', 'roles:delete',
            'permissions:read', 'permissions:create', 'permissions:update', 'permissions:delete',
            'groups:read', 'groups:create', 'groups:update', 'groups:delete',
        ]))
    ->assert('sixteen entries', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(16))
    ;

$pipelines[] = CTGTest::init('reservedPermissions("user") — exactly the six self-service permissions, in that order')
    ->stage('ask for the reserved user permissions', function (CTGTestState $state) {
            $world = Fixture::permissionWorld();
            $world['result'] = $world['service']->reservedPermissions('user');
            return $world;
        })
    ->assert('exactly the six, in the stated order', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([
            'profile:read', 'profile:update', 'password:change',
            'email:change', 'mfa:manage', 'sessions:manage',
        ]))
    ->assert('six entries', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(6))
    ;

$pipelines[] = CTGTest::init('reservedPermissions("editor") — returns null, even when a stored role named editor exists')
    ->stage('ask for a name that is stored but not reserved', function (CTGTestState $state) {
            $world = Fixture::permissionWorld([
                'roles' => [Fixture::roleRecord('editor', ['posts:read'])],
            ]);
            $world['result'] = $world['service']->reservedPermissions('editor');
            return $world;
        })
    ->assert('null — a stored role is not a reserved one', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isNull())
    ->assert('and the stored role really was there', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor')['permissions'], CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGTest::init('Mutating either returned list does not change what a subsequent call returns')
    ->stage('take both lists, mutate them, and take them again', function (CTGTestState $state) {
            $world = Fixture::permissionWorld();
            $admin = $world['service']->reservedPermissions('admin');
            $user  = $world['service']->reservedPermissions('user');
            $admin[] = 'injected:permission';
            $user[0] = 'tampered';
            $world['admin_again'] = $world['service']->reservedPermissions('admin');
            $world['user_again']  = $world['service']->reservedPermissions('user');
            return $world;
        })
    ->assert('the admin list is unchanged', fn(CTGTestState $state) => $state->getSubject()['admin_again'], CTGTestPredicates::equals(Fixture::ADMIN_PERMISSIONS))
    ->assert('and the user list is unchanged', fn(CTGTestState $state) => $state->getSubject()['user_again'], CTGTestPredicates::equals(Fixture::USER_PERMISSIONS))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["admin"]) and resolvePermissions(["user"]) both work with role storage empty, and with role storage configured to throw on findByName — reserved roles are never looked up')
    ->stage('resolve both reserved roles against empty role storage', function (CTGTestState $state) {
            $world = Fixture::permissionWorld();
            $world['empty_admin'] = $world['service']->resolvePermissions(['admin']);
            $world['empty_user']  = $world['service']->resolvePermissions(['user']);
            return $world;
        })
    ->assert('admin resolves against empty storage', fn(CTGTestState $state) => $state->getSubject()['empty_admin'], CTGTestPredicates::equals(Fixture::ADMIN_PERMISSIONS))
    ->assert('user resolves against empty storage', fn(CTGTestState $state) => $state->getSubject()['empty_user'], CTGTestPredicates::equals(Fixture::USER_PERMISSIONS))
    ->stage('resolve both again with findByName armed to throw', function (CTGTestState $state) {
            $world = Fixture::permissionWorld();
            $world['roles']->throwOn('findByName');
            $world['threw'] = false;
            try {
                $world['armed_admin'] = $world['service']->resolvePermissions(['admin']);
                $world['armed_user']  = $world['service']->resolvePermissions(['user']);
            } catch (\Throwable $error) {
                $world['threw'] = true;
            }
            return $world;
        })
    ->assert('findByName was never reached', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('admin still resolves', fn(CTGTestState $state) => $state->getSubject()['armed_admin'], CTGTestPredicates::equals(Fixture::ADMIN_PERMISSIONS))
    ->assert('and user still resolves', fn(CTGTestState $state) => $state->getSubject()['armed_user'], CTGTestPredicates::equals(Fixture::USER_PERMISSIONS))
    ;

$pipelines[] = CTGTest::init('createRole, updateRole and deleteRole for name "admin" and for name "user" — each rejected, ROLE_RESERVED. Six cases, each with a well-formed body.')
    ->stage('run all six definition calls against the reserved names', function (CTGTestState $state) use ($rrSixRefusals) {
            $world = Fixture::adminWorld();
            $world['types'] = $rrSixRefusals($world);
            return $world;
        })
    ->assert('all six are ROLE_RESERVED', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()['types']))), CTGTestPredicates::equals(['ROLE_RESERVED']))
    ->assert('six calls were made', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::hasCount(6))
    ->assert('and no role record was created by any of them', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('After all six rejections, resolvePermissions(["admin", "user"]) still returns all twenty-two permissions')
    ->stage('run the six refusals, then resolve both reserved roles', function (CTGTestState $state) use ($rrSixRefusals) {
            $world = Fixture::adminWorld();
            $world['types']  = $rrSixRefusals($world);
            $world['result'] = $world['permission_service']->resolvePermissions(['admin', 'user']);
            return $world;
        })
    ->assert('the sixteen then the six, in order', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(array_merge(Fixture::ADMIN_PERMISSIONS, Fixture::USER_PERMISSIONS)))
    ->assert('twenty-two entries', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(22))
    ;

$pipelines[] = CTGTest::init('A fresh deployment with empty role storage: register a user, then login, then GET /me — succeeds. Zero role configuration is required for a working system.')
    ->stage('register on a deployment with no roles configured', function (CTGTestState $state) {
            $world = Fixture::world();
            $world['registration'] = $world['auth']->register([
                'email' => 'fresh@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            return $world;
        })
    ->assert('role storage is still empty', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ->stage('verify the address the mail carried, then log in', function (CTGTestState $state) {
            $world = $state->getSubject();
            $sent  = Fixture::events($world['mailer'], Mailer::EMAIL_VERIFICATION);
            $world['auth']->verifyEmail(['token' => $sent[0]['data']['token']]);
            $world['login'] = $world['auth']->login([
                'email' => 'fresh@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            return $world;
        })
    ->assert('login completed rather than challenging', fn(CTGTestState $state) => $state->getSubject()['login']['mfa_required'], CTGTestPredicates::isFalse())
    ->stage('read the profile with the actor the access token carries', function (CTGTestState $state) {
            $world  = $state->getSubject();
            $claims = $world['jwt']->verify($world['login']['state']['access_token']);
            $world['profile'] = $world['auth']->getProfile(['actor' => $claims]);
            return $world;
        })
    ->assert('the profile came back for the registered address', fn(CTGTestState $state) => $state->getSubject()['profile']['email'], CTGTestPredicates::equals('fresh@example.com'))
    ->assert('and the whole thing ran with role storage still empty', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

return $pipelines;

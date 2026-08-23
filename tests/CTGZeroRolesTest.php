<?php
declare(strict_types=1);

// Conformance: Zero Roles.
//
// Design doc "Conformance Test Cases" -> "Zero Roles". A user whose
// EFFECTIVE role set is empty cannot authenticate — and the rule
// evaluates the effective set, so an empty direct list is not by itself
// a lock and an empty membership is not either. Nothing is ever written
// on the rejected path, and every state that reaches the lock was
// reached by a deliberate administrative act.
//
// All-fakes: CTGUserbaseFixture::adminWorld and ::world.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$zrRegistry = static fn(): array => [Fixture::permissionRecord('posts:read')];

$zrWorld = static fn(array $overrides = []): array => Fixture::adminWorld(array_merge([
    'permissions' => $zrRegistry(),
    'roles'       => [Fixture::roleRecord('editor', ['posts:read'])],
    'groups'      => [Fixture::groupRecord('east', ['editor'])],   // id 1
    'users'       => [Fixture::userRecord()],
], $overrides));

$zrWrites = static fn(array $world): int => count($world['users']->modifiedIds());

$pipelines[] = CTGTest::init('adminUpdateUser({ actor: full_admin, user_id, roles: [] }) — succeeds (an admin may strip roles they can delegate)')
    ->stage('strip a user of every role', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => [],
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the stored roles are empty', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('That user then attempting login with the CORRECT password — rejected, ACCOUNT_LOCKED, identical in type and message to a locked account')
    ->stage('strip the roles, then log in, and compare with a locked account', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld(['users' => [
                Fixture::userRecord(['id' => 'u1', 'email' => 'stripped@example.com']),
                Fixture::userRecord(['id' => 'u2', 'email' => 'locked@example.com', 'status' => 'locked']),
            ]]);
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => [],
            ]);
            $world['stripped'] = Fixture::error(fn() => $world['auth']->login([
                'email' => 'stripped@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['locked'] = Fixture::error(fn() => $world['auth']->login([
                'email' => 'locked@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the stripped user is ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['stripped']->type, CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('so is the locked one', fn(CTGTestState $state) => $state->getSubject()['locked']->type, CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and the two messages are identical', fn(CTGTestState $state) => $state->getSubject()['stripped']->msg === $state->getSubject()['locked']->msg, CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('The stored roles list is still exactly [] after the rejection — no write occurred')
    ->stage('strip the roles, then count the writes across the rejected login', function (CTGTestState $state) use ($zrWorld, $zrWrites) {
            $world = $zrWorld();
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => [],
            ]);
            $before = $zrWrites($world);
            $world['type'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['writes'] = $zrWrites($world) - $before;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the stored roles are still exactly []', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals([]))
    ->assert('and update was never called during the login', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ ..., roles: ["user"] }) on that user, then login — succeeds. The behavior reverts with no repair step.')
    ->stage('strip, fail, restore, and log in', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld();
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => [],
            ]);
            $world['before'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => ['user'],
            ]);
            $world['after'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the login was refused while the set was empty', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and succeeds once a role is restored', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('refresh for a user whose roles were emptied mid-session — rejected, ACCOUNT_LOCKED, and the freshly minted successor is revoked')
    ->stage('log in, empty the roles, then refresh', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld();
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => [],
            ]);
            $revoked = $world['refresh_tokens']->calls('revoke');
            $world['type'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $login['state']['refresh_token'], 'ip' => null,
            ]));
            $world['revokes'] = $world['refresh_tokens']->calls('revoke') - $revoked;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and the freshly minted successor was revoked', fn(CTGTestState $state) => $state->getSubject()['revokes'], CTGTestPredicates::greaterThan(0))
    ;

$pipelines[] = CTGTest::init('verifyMFA for a user whose roles were emptied between login and the code submission — rejected, ACCOUNT_LOCKED')
    ->stage('challenge, empty the roles, then submit the correct code', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld(['users' => [Fixture::mfaUserRecord()]]);
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => [],
            ]);
            $world['type'] = Fixture::type(fn() => $world['auth']->verifyMFA([
                'mfa_token' => $login['mfa_token'], 'code' => Fixture::codeAt(), 'ip' => null,
            ]));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ;

$pipelines[] = CTGTest::init('A user holding ["user"] is unaffected by deleteRole of any other role — the reserved role cannot be deleted, so cascade cannot empty them')
    ->stage('delete another role and log the reserved-role holder in', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld(['users' => [Fixture::userRecord(['roles' => ['user', 'editor']])]]);
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['reserved_delete'] = Fixture::type(fn() => $world['admin_ops']->deleteRole([
                'actor' => Fixture::admin(), 'name' => 'user',
            ]));
            $world['login'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the reserved role cannot be deleted', fn(CTGTestState $state) => $state->getSubject()['reserved_delete'], CTGTestPredicates::equals('ROLE_RESERVED'))
    ->assert('the user still holds it', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ->assert('and can still log in', fn(CTGTestState $state) => $state->getSubject()['login'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('A user holding only ["editor"] (an admin having removed user) after deleteRole("editor") — holds [] and can no longer log in. Every step to this state was a deliberate administrative act.')
    ->stage('remove the reserved role, delete the other, then log in', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld(['users' => [Fixture::userRecord(['roles' => ['user', 'editor']])]]);
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'roles' => ['editor'],
            ]);
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'editor']);
            $world['type'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the user holds nothing', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals([]))
    ->assert('and cannot log in', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ;

$pipelines[] = CTGTest::init('A user with roles: [] and group_ids: [1], where group 1 confers editor, logs in with the correct password — succeeds. Their token carries editor permissions and group_ids: [1].')
    ->stage('log in a user who draws every role from a group', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld(['users' => [Fixture::userRecord(['roles' => [], 'group_ids' => [1]])]]);
            $world['login'] = Fixture::result(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['claims'] = $world['jwt']->verify($world['login']['state']['access_token']);
            return $world;
        })
    ->assert('the login completed', fn(CTGTestState $state) => $state->getSubject()['login']['mfa_required'], CTGTestPredicates::isFalse())
    ->assert('the token carries the group-conferred permission', fn(CTGTestState $state) => in_array('posts:read', $state->getSubject()['claims']['permissions'], true), CTGTestPredicates::isTrue())
    ->assert('and the membership', fn(CTGTestState $state) => $state->getSubject()['claims']['group_ids'], CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('That same user after removeGroupMember — rejected, ACCOUNT_LOCKED, with nothing written on the login path')
    ->stage('unenrol the group-only holder, then log in', function (CTGTestState $state) use ($zrWorld, $zrWrites) {
            $world = $zrWorld(['users' => [Fixture::userRecord(['roles' => [], 'group_ids' => [1]])]]);
            $world['admin_ops']->removeGroupMember([
                'actor' => Fixture::admin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            $before = $zrWrites($world);
            $world['type'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['writes'] = $zrWrites($world) - $before;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and update was never called during the login', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('That same user after deleteGroup instead — rejected, ACCOUNT_LOCKED; the cascade emptied their memberships')
    ->stage('delete the only group the holder drew from, then log in', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld(['users' => [Fixture::userRecord(['roles' => [], 'group_ids' => [1]])]]);
            $world['admin_ops']->deleteGroup(['actor' => Fixture::admin(), 'group_id' => 1]);
            $world['type'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and the cascade emptied their memberships', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Re-adding them to any group conferring a role makes the same login succeed, with no repair step')
    ->stage('unenrol, fail, re-enrol, and log in', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld(['users' => [Fixture::userRecord(['roles' => [], 'group_ids' => [1]])]]);
            $world['admin_ops']->removeGroupMember([
                'actor' => Fixture::admin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            $world['before'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['admin_ops']->addGroupMember([
                'actor' => Fixture::admin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            $world['after'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the login was refused while they belonged to nothing', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and succeeds once they are re-enrolled', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('A user with roles: [] and group_ids: [99], where no group 99 exists — rejected, ACCOUNT_LOCKED. An unresolvable membership contributes nothing; nothing is written and the stored group_ids is still exactly [99].')
    ->stage('log in a user whose only membership names no group', function (CTGTestState $state) use ($zrWorld, $zrWrites) {
            $world  = $zrWorld(['users' => [Fixture::userRecord(['roles' => [], 'group_ids' => [99]])]]);
            $before = $zrWrites($world);
            $world['type'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['writes'] = $zrWrites($world) - $before;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('nothing was written', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ->assert('and the dangling membership is still exactly what it was', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([99]))
    ;

$pipelines[] = CTGTest::init('A user with roles: ["user"] and group_ids: [] — unaffected; belonging to no group is not a lock')
    ->stage('log in a user who belongs to nothing but holds a role', function (CTGTestState $state) use ($zrWorld) {
            $world = $zrWorld(['users' => [Fixture::userRecord(['roles' => ['user'], 'group_ids' => []])]]);
            $world['login'] = Fixture::result(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the login completed', fn(CTGTestState $state) => $state->getSubject()['login']['mfa_required'], CTGTestPredicates::isFalse())
    ->assert('and the profile carries an empty membership', fn(CTGTestState $state) => $state->getSubject()['login']['user']['group_ids'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('refresh and verifyMFA for a user whose last group-conferred role disappeared mid-session — both rejected, ACCOUNT_LOCKED, and refresh revokes the freshly minted successor')
    ->stage('refresh after the group is emptied, and verifyMFA after the same', function (CTGTestState $state) use ($zrWorld) {
            $refreshWorld = $zrWorld(['users' => [Fixture::userRecord(['roles' => [], 'group_ids' => [1]])]]);
            $login = $refreshWorld['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $refreshWorld['admin_ops']->updateGroup([
                'actor' => Fixture::admin(), 'group_id' => 1, 'roles' => [],
            ]);
            $revoked = $refreshWorld['refresh_tokens']->calls('revoke');
            $refreshType = Fixture::type(fn() => $refreshWorld['auth']->refresh([
                'refresh_token' => $login['state']['refresh_token'], 'ip' => null,
            ]));
            $revokes = $refreshWorld['refresh_tokens']->calls('revoke') - $revoked;

            $mfaWorld = $zrWorld(['users' => [Fixture::mfaUserRecord(['roles' => [], 'group_ids' => [1]])]]);
            $mfaLogin = $mfaWorld['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $mfaWorld['admin_ops']->updateGroup([
                'actor' => Fixture::admin(), 'group_id' => 1, 'roles' => [],
            ]);
            $mfaType = Fixture::type(fn() => $mfaWorld['auth']->verifyMFA([
                'mfa_token' => $mfaLogin['mfa_token'], 'code' => Fixture::codeAt(), 'ip' => null,
            ]));

            return [
                'refresh_type' => $refreshType, 'revokes' => $revokes, 'mfa_type' => $mfaType,
            ];
        })
    ->assert('refresh is ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['refresh_type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and it revoked the freshly minted successor', fn(CTGTestState $state) => $state->getSubject()['revokes'], CTGTestPredicates::greaterThan(0))
    ->assert('verifyMFA is ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['mfa_type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ;

return $pipelines;

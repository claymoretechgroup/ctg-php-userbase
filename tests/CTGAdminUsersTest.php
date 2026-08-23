<?php
declare(strict_types=1);

// Conformance: Administration — Users.
//
// Design doc "Conformance Test Cases" -> "Administration — Users". The
// administration surface over user records: paging with clamps, a
// creation path that vouches for the account, an update path that
// refuses everything the flows own, and a delete whose cascade runs
// BEFORE the record goes.
//
// NOTE: the two clamp cases are only observable against a population
//       larger than the clamp, so the paging pipelines seed 201 users.
//       See DECISIONS "## Tests".
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// Five users, created in a fixed order
$auFive = static fn(): array => array_map(
    static fn(int $index): array => Fixture::userRecord([
        'id'         => 'u' . $index,
        'email'      => 'user' . $index . '@example.com',
        'created_at' => 100 * $index,
    ]),
    [1, 2, 3, 4, 5]
);

// 201 users, so the limit clamp of 200 is observable
$auMany = static fn(): array => array_map(
    static fn(int $index): array => Fixture::userRecord([
        'id'         => 'u' . $index,
        'email'      => 'user' . $index . '@example.com',
        'created_at' => 100 * $index,
    ]),
    range(1, 201)
);

$auWorld = static fn(array $users, array $overrides = []): array => Fixture::adminWorld(array_merge([
    'users'  => $users,
    'groups' => [Fixture::groupRecord('east', [])],   // id 1
], $overrides));

$pipelines[] = CTGTest::init('adminListUsers({}) with five users — returns five profiles ordered by created_at ascending')
    ->stage('list every user', function (CTGTestState $state) use ($auWorld, $auFive) {
            $world = $auWorld($auFive());
            $world['listing'] = $world['admin_ops']->adminListUsers(['actor' => Fixture::admin()]);
            return $world;
        })
    ->assert('five profiles', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::hasCount(5))
    ->assert('in created_at order', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'id'), CTGTestPredicates::equals(['u1', 'u2', 'u3', 'u4', 'u5']))
    ;

$pipelines[] = CTGTest::init('adminListUsers({ limit: 2, offset: 2 }) — returns the third and fourth')
    ->stage('take one page', function (CTGTestState $state) use ($auWorld, $auFive) {
            $world = $auWorld($auFive());
            $world['listing'] = $world['admin_ops']->adminListUsers([
                'actor' => Fixture::admin(), 'limit' => 2, 'offset' => 2,
            ]);
            return $world;
        })
    ->assert('two profiles', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::hasCount(2))
    ->assert('the third and the fourth', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'id'), CTGTestPredicates::equals(['u3', 'u4']))
    ;

$pipelines[] = CTGTest::init('adminListUsers({ limit: 5000 }) — clamped to 200; adminListUsers({ offset: -3 }) — clamped to 0')
    ->stage('ask for more than the ceiling, and for a negative offset', function (CTGTestState $state) use ($auWorld, $auMany) {
            $world = $auWorld($auMany());
            $world['over_limit'] = $world['admin_ops']->adminListUsers([
                'actor' => Fixture::admin(), 'limit' => 5000,
            ]);
            $world['negative_offset'] = $world['admin_ops']->adminListUsers([
                'actor' => Fixture::admin(), 'limit' => 3, 'offset' => -3,
            ]);
            return $world;
        })
    ->assert('the oversized limit yields exactly the ceiling', fn(CTGTestState $state) => $state->getSubject()['over_limit'], CTGTestPredicates::hasCount(200))
    ->assert('and starts at the first record', fn(CTGTestState $state) => $state->getSubject()['over_limit'][0]['id'], CTGTestPredicates::equals('u1'))
    ->assert('the negative offset starts at the first record too', fn(CTGTestState $state) => array_column($state->getSubject()['negative_offset'], 'id'), CTGTestPredicates::equals(['u1', 'u2', 'u3']))
    ;

$pipelines[] = CTGTest::init('Every returned profile omits password_hash, totp_secret_enc and pending_email, and carries roles and group_ids')
    ->stage('list users carrying every secret a record can carry', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([
                Fixture::mfaUserRecord(['id' => 'u1', 'email' => 'one@example.com', 'pending_email' => 'staged@example.com', 'group_ids' => [1]]),
                Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com', 'created_at' => 1000]),
            ]);
            $world['listing'] = $world['admin_ops']->adminListUsers(['actor' => Fixture::admin()]);
            return $world;
        })
    ->assert('each profile carries exactly the seven profile keys', fn(CTGTestState $state) => array_values(array_unique(array_map(static fn(array $one): string => implode(',', array_keys($one)), $state->getSubject()['listing']))), CTGTestPredicates::equals(['id,email,name,roles,group_ids,totp_enabled,email_verified']))
    ->assert('and no secret material leaked into any value', fn(CTGTestState $state) => str_contains(json_encode($state->getSubject()['listing']), Fixture::TOTP_SECRET) || str_contains(json_encode($state->getSubject()['listing']), 'staged@example.com'), CTGTestPredicates::isFalse())
    ->assert('the membership is carried', fn(CTGTestState $state) => $state->getSubject()['listing'][0]['group_ids'], CTGTestPredicates::equals([1]))
    ->assert('and so are the roles', fn(CTGTestState $state) => $state->getSubject()['listing'][0]['roles'], CTGTestPredicates::equals(['user']))
    ;

$pipelines[] = CTGTest::init('adminCreateUser with defaults — the created user group_ids is []')
    ->stage('create a user with nothing but an address and a password', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([]);
            $world['profile'] = $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'new@example.com', 'password' => Fixture::PASSWORD,
            ]);
            return $world;
        })
    ->assert('the profile belongs to no group', fn(CTGTestState $state) => $state->getSubject()['profile']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('and neither does the record', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com')['group_ids'], CTGTestPredicates::equals([]))
    ->assert('the default role is the reserved user role', fn(CTGTestState $state) => $state->getSubject()['profile']['roles'], CTGTestPredicates::equals(['user']))
    ;

$pipelines[] = CTGTest::init('adminCreateUser({ ..., group_ids: [1] }) — rejected, INVALID_ARGUMENT, and no user is created')
    ->stage('try to create a user already in a group', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'new@example.com',
                'password' => Fixture::PASSWORD, 'group_ids' => [1],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and no user was created', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ actor, user_id, group_ids: [1] }) — rejected, INVALID_ARGUMENT, and the stored memberships are unchanged. Membership moves only through the membership operations.')
    ->stage('try to edit a membership from the user side', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord(['group_ids' => []])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'group_ids' => [1],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and the memberships are unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('adminGetUser for an unknown id — rejected, USER_NOT_FOUND, by a holder of the global form')
    ->stage('read a user who does not exist, as a global holder', function (CTGTestState $state) use ($auWorld, $auFive) {
            $world = $auWorld($auFive());
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminGetUser([
                'actor' => Fixture::admin(), 'user_id' => 'nobody',
            ]));
            return $world;
        })
    ->assert('rejected as USER_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('USER_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('adminCreateUser with defaults — the user status is active and email_verified_at is set; contrast register, which produces pending')
    ->stage('create a user as an administrator, and register another', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([]);
            $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'created@example.com', 'password' => Fixture::PASSWORD,
            ]);
            $world['auth']->register([
                'email' => 'registered@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            return $world;
        })
    ->assert('the administrator-created account is active', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('created@example.com')['status'], CTGTestPredicates::equals('active'))
    ->assert('with its address already verified', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('created@example.com')['email_verified_at'], CTGTestPredicates::equals(Fixture::NOW))
    ->assert('while the registered account is pending', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('registered@example.com')['status'], CTGTestPredicates::equals('pending'))
    ->assert('with its address unverified', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('registered@example.com')['email_verified_at'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('adminCreateUser({ ..., status: "pending", email_verified: false }) — honored')
    ->stage('create a user the administrator does not vouch for', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([]);
            $world['profile'] = $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'new@example.com', 'password' => Fixture::PASSWORD,
                'status' => 'pending', 'email_verified' => false,
            ]);
            return $world;
        })
    ->assert('the stored status is pending', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com')['status'], CTGTestPredicates::equals('pending'))
    ->assert('email_verified_at is null', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com')['email_verified_at'], CTGTestPredicates::isNull())
    ->assert('and the profile reports the address unverified', fn(CTGTestState $state) => $state->getSubject()['profile']['email_verified'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('adminCreateUser({ ..., status: "banished" }) — rejected, INVALID_ARGUMENT')
    ->stage('create a user with a status the library does not know', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'new@example.com',
                'password' => Fixture::PASSWORD, 'status' => 'banished',
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and no user was created', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('adminCreateUser for an address already in use — rejected, EMAIL_ALREADY_IN_USE. Unlike register, this operation DOES report existence.')
    ->stage('create a user on a taken address', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord(['email' => 'taken@example.com'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'taken@example.com', 'password' => Fixture::PASSWORD,
            ]));
            return $world;
        })
    ->assert('rejected as EMAIL_ALREADY_IN_USE', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('EMAIL_ALREADY_IN_USE'))
    ;

$pipelines[] = CTGTest::init('adminCreateUser dispatches no mail')
    ->stage('create a user and read the mailer', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([]);
            $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'new@example.com', 'password' => Fixture::PASSWORD,
            ]);
            return $world;
        })
    ->assert('the mailer recorded nothing', fn(CTGTestState $state) => Fixture::eventNames($state->getSubject()['mailer']), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ actor, user_id, status: "locked" }) — status updated AND every refresh token for that user revoked; a subsequent refresh with a previously-valid token is rejected')
    ->stage('log a user in, then lock them', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord()]);
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['refresh_token'] = $login['state']['refresh_token'];
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'status' => 'locked',
            ]);
            $world['refresh_type'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $world['refresh_token'], 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the status was written', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('locked'))
    ->assert('the sessions were revoked', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('revokeAllForUser'), CTGTestPredicates::equals(1))
    ->assert('and the previously-valid refresh token no longer renews', fn(CTGTestState $state) => $state->getSubject()['refresh_type'], CTGTestPredicates::notEquals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ actor, user_id, status: "active" }) on a locked user — sessions are not restored (they were revoked) but new logins succeed')
    ->stage('lock, then unlock, then try the old token and a fresh login', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord()]);
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'status' => 'locked',
            ]);
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'status' => 'active',
            ]);
            $world['old_session'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $login['state']['refresh_token'], 'ip' => null,
            ]));
            $world['new_login'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the status is active again', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('active'))
    ->assert('the revoked session is not restored', fn(CTGTestState $state) => $state->getSubject()['old_session'], CTGTestPredicates::notEquals('NO_THROW'))
    ->assert('and a new login succeeds', fn(CTGTestState $state) => $state->getSubject()['new_login'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ actor, user_id, email: "x@y.com" }) — rejected, INVALID_ARGUMENT')
    ->stage('try to change an address from the administration surface', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord()]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'email' => 'x@y.com',
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and the stored address is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email'], CTGTestPredicates::equals(Fixture::EMAIL))
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ actor, user_id, totp_enabled: false }) — rejected, INVALID_ARGUMENT')
    ->stage('try to disable MFA from the administration surface', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::mfaUserRecord()]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'totp_enabled' => false,
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and MFA is still enabled', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_enabled'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('adminUpdateUser for an unknown id — rejected, USER_NOT_FOUND, by a holder of the global form')
    ->stage('update a user who does not exist', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord()]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'nobody', 'name' => 'x',
            ]));
            return $world;
        })
    ->assert('rejected as USER_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('USER_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('adminDeleteUser — afterwards the user is absent, every refresh token is revoked, every one-time token across all four purposes is invalidated, every recovery code is deleted, and a refresh with their previously-valid token is rejected')
    ->stage('stage every credential artifact, then delete the account', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord()]);
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['refresh_token'] = $login['state']['refresh_token'];
            $world['one_time'] = [];
            foreach (['email_verify', 'password_reset', 'email_change', 'email_change_revert'] as $purpose) {
                $world['one_time'][$purpose] = $world['token_lifecycle']->issueOneTimeToken('u1', $purpose);
            }
            $world['recovery_codes']->replaceAllForUser('u1', [hash('sha256', 'code-one')]);
            $world['result'] = $world['admin_ops']->adminDeleteUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1',
            ]);
            $world['unused_codes'] = $world['recovery_codes']->countUnused('u1');
            $world['live_one_time'] = array_values(array_filter(
                array_keys($world['one_time']),
                fn(string $purpose): bool => ($world['one_time_tokens']->findByHash(
                    $purpose, $world['one_time'][$purpose]['record']['token_hash']
                )['used_at'] ?? null) === null
            ));
            $world['refresh_type'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $world['refresh_token'], 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the status came back', fn(CTGTestState $state) => $state->getSubject()['result']['status'], CTGTestPredicates::equals('deleted'))
    ->assert('the user record is gone', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1'), CTGTestPredicates::isNull())
    ->assert('the refresh chains were revoked', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('revokeAllForUser'), CTGTestPredicates::equals(1))
    ->assert('all four one-time purposes were invalidated', fn(CTGTestState $state) => $state->getSubject()['one_time_tokens']->calls('invalidateAllForUser'), CTGTestPredicates::equals(4))
    ->assert('and none of the four tokens is live', fn(CTGTestState $state) => $state->getSubject()['live_one_time'], CTGTestPredicates::equals([]))
    ->assert('the recovery codes are gone', fn(CTGTestState $state) => $state->getSubject()['unused_codes'], CTGTestPredicates::equals(0))
    ->assert('and the previously-valid refresh token no longer renews', fn(CTGTestState $state) => $state->getSubject()['refresh_type'], CTGTestPredicates::notEquals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('The cascade runs BEFORE the delete. With the recovery code storage double configured to throw on deleteAllForUser, the call fails — and afterwards the user record still exists, their refresh tokens are revoked, and their one-time tokens are invalidated.')
    ->stage('arm the recovery-code storage and delete the account', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord()]);
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['refresh_token'] = $login['state']['refresh_token'];
            $world['recovery_codes']->throwOn('deleteAllForUser');
            $world['threw'] = false;
            try {
                $world['admin_ops']->adminDeleteUser(['actor' => Fixture::admin(), 'user_id' => 'u1']);
            } catch (\Throwable $error) {
                $world['threw'] = true;
            }
            return $world;
        })
    ->assert('the call failed', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isTrue())
    ->assert('the user record still exists', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['id'], CTGTestPredicates::equals('u1'))
    ->assert('their refresh tokens were revoked first', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('revokeAllForUser'), CTGTestPredicates::equals(1))
    ->assert('their one-time tokens were invalidated first', fn(CTGTestState $state) => $state->getSubject()['one_time_tokens']->calls('invalidateAllForUser'), CTGTestPredicates::equals(4))
    ->assert('and the record was never deleted', fn(CTGTestState $state) => $state->getSubject()['users']->calls('delete'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('adminDeleteUser for an unknown id — rejected, USER_NOT_FOUND, by a holder of the global form')
    ->stage('delete a user who does not exist', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord()]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminDeleteUser([
                'actor' => Fixture::admin(), 'user_id' => 'nobody',
            ]));
            return $world;
        })
    ->assert('rejected as USER_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('USER_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('getProfile for a deleted user id — rejected, USER_NOT_FOUND')
    ->stage('delete an account, then read its profile with its own actor', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld([Fixture::userRecord()]);
            $world['admin_ops']->adminDeleteUser(['actor' => Fixture::admin(), 'user_id' => 'u1']);
            $world['type'] = Fixture::type(fn() => $world['auth']->getProfile([
                'actor' => Fixture::actor(['sub' => 'u1']),
            ]));
            return $world;
        })
    ->assert('rejected as USER_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('USER_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('adminCreateUser and adminUpdateUser enforce the identical 255-character name limit — 256 is INVALID_ARGUMENT from both and no over-long name reaches storage, while 255 is stored whole')
    ->stage('submit 256 and then 255 characters of name through both admin writers', function (CTGTestState $state) use ($auWorld, $auFive) {
            $world = $auWorld($auFive());
            $world['createError'] = Fixture::error(fn() => $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'new@example.com',
                'password' => Fixture::PASSWORD, 'name' => str_repeat('n', 256),
            ]));
            $world['updateError'] = Fixture::error(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'name' => str_repeat('n', 256),
            ]));
            $world['afterFail'] = $world['users']->findById('u1')['name'];
            $world['created'] = $world['admin_ops']->adminCreateUser([
                'actor' => Fixture::admin(), 'email' => 'ok@example.com',
                'password' => Fixture::PASSWORD, 'name' => str_repeat('n', 255),
            ]);
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'name' => str_repeat('n', 255),
            ]);
            return $world;
        })
    ->assert('adminCreateUser rejected it as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['createError']?->type, CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('naming the field', fn(CTGTestState $state) => str_contains((string) $state->getSubject()['createError']?->msg, 'name'), CTGTestPredicates::isTrue())
    ->assert('and created nothing', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com'), CTGTestPredicates::isNull())
    ->assert('adminUpdateUser rejected it as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['updateError']?->type, CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('naming the field too', fn(CTGTestState $state) => str_contains((string) $state->getSubject()['updateError']?->msg, 'name'), CTGTestPredicates::isTrue())
    ->assert('and wrote nothing — the record still carries the name it had', fn(CTGTestState $state) => $state->getSubject()['afterFail'], CTGTestPredicates::isNull())
    ->assert('exactly 255 is accepted by adminCreateUser', fn(CTGTestState $state) => mb_strlen((string) $state->getSubject()['created']['name'], 'UTF-8'), CTGTestPredicates::equals(255))
    ->assert('and by adminUpdateUser', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['name'], CTGTestPredicates::equals(str_repeat('n', 255)))
    ;

return $pipelines;

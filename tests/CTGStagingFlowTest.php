<?php
declare(strict_types=1);

// Staging: end-to-end flows through the REAL storages.
//
// The nine per-storage files assert each contract method in isolation.
// This one runs a handful of whole flows over the same real tables, with
// the fake clock, the scripted random and the recording mailer — which
// is what catches the failures that only appear when several storages
// share one database: a rotation chain that spans three inserts and two
// revocations, a cascade that has to be visible through two tables at
// once, and a membership that has to reach a token's group_ids claim
// through the junction rather than through a column.
//
// Nothing here re-asserts an operation-layer rule the all-fakes suite
// already pins. Each case is about a fact that has to survive the trip
// through MySQL.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$sfDevice = ['ip' => '203.0.113.7', 'user_agent' => 'staging-agent'];

// register -> read the verification token out of the dispatched mail
$sfRegister = static function (array $world, string $email) use ($sfDevice): string {
    $world['auth']->register(['email' => $email, 'password' => Staging::PASSWORD, 'ip' => $sfDevice['ip']]);
    return Fixture::events($world['mailer'], Mailer::EMAIL_VERIFICATION)[0]['data']['token'];
};

/* ── the authentication lifecycle, end to end ─────────────────────── */

$pipelines[] = CTGStagingTest::init('register -> verify -> login, through the real users, one_time_tokens, login_attempts and refresh_tokens tables: the account lands active, the verification token is spent, and the session\'s refresh token is a real row')
    ->stage('run the whole lifecycle once', function (CTGTestState $state) use ($sfRegister, $sfDevice) {
            $world = Staging::world();
            $token = $sfRegister($world, Staging::EMAIL);
            $world['token']      = $token;
            $world['registered'] = $world['users']->findByEmail(Staging::EMAIL);
            $world['profile']    = $world['auth']->verifyEmail(['token' => $token]);
            $world['verified']   = $world['users']->findByEmail(Staging::EMAIL);
            $world['spent']      = $world['one_time_tokens']->findByHash('email_verify', hash('sha256', $token));
            $world['session']    = $world['auth']->login(array_merge([
                'email' => Staging::EMAIL, 'password' => Staging::PASSWORD,
            ], $sfDevice));
            $world['stored'] = $world['refresh_tokens']->findByHash(hash('sha256', $world['session']['state']['refresh_token']));
            return $world;
        })
    ->assert('registration stored a real user row under a hex id', fn(CTGTestState $state) => $state->getSubject()['registered']['id'], Staging::isHexId())
    ->assert('who starts pending', fn(CTGTestState $state) => $state->getSubject()['registered']['status'], CTGTestPredicates::equals('pending'))
    ->assert('holding the reserved user role', fn(CTGTestState $state) => $state->getSubject()['registered']['roles'], CTGTestPredicates::equals(['user']))
    ->assert('and no groups', fn(CTGTestState $state) => $state->getSubject()['registered']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('verification moved the stored status to active', fn(CTGTestState $state) => $state->getSubject()['verified']['status'], CTGTestPredicates::equals('active'))
    ->assert('and stamped email_verified_at', fn(CTGTestState $state) => $state->getSubject()['verified']['email_verified_at'], CTGTestPredicates::isNotNull())
    ->assert('the one-time token row is spent rather than deleted', fn(CTGTestState $state) => $state->getSubject()['spent']['used_at'], CTGTestPredicates::isNotNull())
    ->assert('login returned the completed branch', fn(CTGTestState $state) => $state->getSubject()['session']['mfa_required'], CTGTestPredicates::isFalse())
    ->assert('the returned refresh token hashes to a stored row', fn(CTGTestState $state) => $state->getSubject()['stored'], CTGTestPredicates::isNotNull())
    ->assert('belonging to the registered user', fn(CTGTestState $state) => $state->getSubject()['stored']['user_id'] === $state->getSubject()['registered']['id'], CTGTestPredicates::isTrue())
    ->assert('carrying the device columns', fn(CTGTestState $state) => [$state->getSubject()['stored']['ip'], $state->getSubject()['stored']['user_agent']], CTGTestPredicates::equals(['203.0.113.7', 'staging-agent']))
    ->assert('and the successful attempt is in the ledger', fn(CTGTestState $state) => (int) Staging::scalar('SELECT COUNT(*) FROM login_attempts WHERE success = 1'), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('refresh rotates: the presented token is revoked and points at its successor, the successor names it as parent, and the user is left with exactly one live row')
    ->stage('log in and refresh once', function (CTGTestState $state) use ($sfRegister, $sfDevice) {
            $world = Staging::world();
            $world['auth']->verifyEmail(['token' => $sfRegister($world, Staging::EMAIL)]);
            $world['user'] = $world['users']->findByEmail(Staging::EMAIL);
            $session = $world['auth']->login(array_merge([
                'email' => Staging::EMAIL, 'password' => Staging::PASSWORD,
            ], $sfDevice));
            $world['first'] = $session['state']['refresh_token'];
            $world['spent'] = $world['refresh_tokens']->findByHash(hash('sha256', $world['first']));
            $world['result'] = $world['auth']->refresh(array_merge(['refresh_token' => $world['first']], $sfDevice));
            $world['successor'] = $world['refresh_tokens']->findByHash(hash('sha256', $world['result']['state']['refresh_token']));
            $world['revoked']   = $world['refresh_tokens']->findById($world['spent']['id']);
            $world['live']      = $world['refresh_tokens']->listActiveByUser($world['user']['id'], Staging::NOW);
            return $world;
        })
    ->assert('the result is the Authenticated shape', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['user', 'state']))
    ->assert('the successor is a different row', fn(CTGTestState $state) => $state->getSubject()['successor']['id'] !== $state->getSubject()['spent']['id'], CTGTestPredicates::isTrue())
    ->assert('naming the spent row as its parent', fn(CTGTestState $state) => $state->getSubject()['successor']['parent_id'] === $state->getSubject()['spent']['id'], CTGTestPredicates::isTrue())
    ->assert('the spent row is revoked', fn(CTGTestState $state) => $state->getSubject()['revoked']['revoked_at'], CTGTestPredicates::isNotNull())
    ->assert('and points back at its successor', fn(CTGTestState $state) => $state->getSubject()['revoked']['replaced_by_id'] === $state->getSubject()['successor']['id'], CTGTestPredicates::isTrue())
    ->assert('exactly one row is live', fn(CTGTestState $state) => $state->getSubject()['live'], CTGTestPredicates::hasCount(1))
    ->assert('and it is the successor', fn(CTGTestState $state) => $state->getSubject()['live'][0]['id'] === $state->getSubject()['successor']['id'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGStagingTest::init('replaying a spent refresh token is REFRESH_TOKEN_REUSED: revokeChain ends the one link that was still live, revoked_count reports that number, and nothing in the chain survives in the table')
    ->stage('rotate twice, then replay the first token', function (CTGTestState $state) use ($sfRegister, $sfDevice) {
            $world = Staging::world();
            $world['auth']->verifyEmail(['token' => $sfRegister($world, Staging::EMAIL)]);
            $world['user'] = $world['users']->findByEmail(Staging::EMAIL);
            $session = $world['auth']->login(array_merge([
                'email' => Staging::EMAIL, 'password' => Staging::PASSWORD,
            ], $sfDevice));
            $first  = $session['state']['refresh_token'];
            $second = $world['auth']->refresh(array_merge(['refresh_token' => $first], $sfDevice))['state']['refresh_token'];
            $world['auth']->refresh(array_merge(['refresh_token' => $second], $sfDevice));
            $world['error'] = Fixture::error(fn() => $world['auth']->refresh(array_merge(['refresh_token' => $first], $sfDevice)));
            $world['live']  = $world['refresh_tokens']->listActiveByUser($world['user']['id'], Staging::NOW);
            $world['rows']  = (int) Staging::scalar('SELECT COUNT(*) FROM refresh_tokens');
            $world['unrevoked'] = (int) Staging::scalar('SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL');
            $world['events'] = Fixture::events($world['mailer'], Mailer::REFRESH_REUSE_DETECTED);
            return $world;
        })
    ->assert('rejected as REFRESH_TOKEN_REUSED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('three rows were written across the two rotations', fn(CTGTestState $state) => $state->getSubject()['rows'], CTGTestPredicates::equals(3))
    ->assert('revoked_count is the ONE link this detection ended — the other two were already revoked by their own rotations', fn(CTGTestState $state) => $state->getSubject()['error']?->data['revoked_count'], CTGTestPredicates::equals(1))
    ->assert('the details name the owner', fn(CTGTestState $state) => $state->getSubject()['error']?->data['user_id'] === $state->getSubject()['user']['id'], CTGTestPredicates::isTrue())
    ->assert('nothing in the chain is unrevoked in the table', fn(CTGTestState $state) => $state->getSubject()['unrevoked'], CTGTestPredicates::equals(0))
    ->assert('so the user has no live session', fn(CTGTestState $state) => $state->getSubject()['live'], CTGTestPredicates::equals([]))
    ->assert('one reuse notice was dispatched', fn(CTGTestState $state) => $state->getSubject()['events'], CTGTestPredicates::hasCount(1))
    ->assert('to the account address', fn(CTGTestState $state) => $state->getSubject()['events'][0]['recipient'], CTGTestPredicates::equals(Staging::EMAIL))
    ->assert('and it reports the same count the error carried', fn(CTGTestState $state) => $state->getSubject()['events'][0]['data']['revoked_count'] === $state->getSubject()['error']?->data['revoked_count'], CTGTestPredicates::isTrue())
    ;

/* ── administration, end to end ───────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('bootstrapAdmin -> createRole -> createGroup -> addGroupMember, through the real tables: the membership is a junction row, and the member\'s resolved grants carry the group\'s role and the group id')
    ->stage('bootstrap an admin, define a role and a group, and put a user in it', function (CTGTestState $state) use ($sfRegister, $sfDevice) {
            $world = Staging::world();
            $world['boot'] = $world['admin_ops']->bootstrapAdmin([
                'secret'   => Staging::BOOTSTRAP_SECRET,
                'email'    => 'admin@example.com',
                'password' => Staging::PASSWORD,
                'ip'       => $sfDevice['ip'],
            ]);
            $admin = Staging::admin(['sub' => $world['boot']['id']]);
            $world['admin_ops']->createPermission(['actor' => $admin, 'name' => 'posts:read']);
            $world['role']  = $world['admin_ops']->createRole([
                'actor' => $admin, 'name' => 'editor', 'permissions' => ['posts:read'], 'scoped' => false,
            ]);
            $world['group'] = $world['admin_ops']->createGroup([
                'actor' => $admin, 'name' => 'engineering', 'roles' => ['editor'],
            ]);
            $world['auth']->verifyEmail(['token' => $sfRegister($world, Staging::EMAIL)]);
            $world['member'] = $world['users']->findByEmail(Staging::EMAIL);
            $world['admin_ops']->addGroupMember([
                'actor' => $admin, 'group_id' => $world['group']['id'], 'user_id' => $world['member']['id'],
            ]);
            $world['after']  = $world['users']->findById($world['member']['id']);
            $world['rows']   = (int) Staging::scalar(
                'SELECT COUNT(*) FROM user_group_members WHERE user_id = ? AND group_id = ?',
                [$world['member']['id'], $world['group']['id']]
            );
            $world['grants'] = $world['permission_service']->resolveGrants($world['after']['roles'], $world['after']['group_ids']);
            return $world;
        })
    ->assert('the bootstrapped admin is a real user row', fn(CTGTestState $state) => $state->getSubject()['boot']['id'], Staging::isHexId())
    ->assert('holding the reserved admin role', fn(CTGTestState $state) => $state->getSubject()['boot']['roles'], CTGTestPredicates::equals(['admin']))
    ->assert('the group id is an int assigned by the table', fn(CTGTestState $state) => $state->getSubject()['group']['id'], CTGTestPredicates::isType('integer'))
    ->assert('the membership is one junction row', fn(CTGTestState $state) => $state->getSubject()['rows'], CTGTestPredicates::equals(1))
    ->assert('the member\'s group_ids is assembled from it', fn(CTGTestState $state) => $state->getSubject()['after']['group_ids'] === [$state->getSubject()['group']['id']], CTGTestPredicates::isTrue())
    ->assert('their stored roles are unchanged — membership is not a role write', fn(CTGTestState $state) => $state->getSubject()['after']['roles'], CTGTestPredicates::equals(['user']))
    ->assert('the resolved grants are the three-key GRANTS shape', fn(CTGTestState $state) => array_keys($state->getSubject()['grants']), CTGTestPredicates::equals(['permissions', 'scoped_permissions', 'group_ids']))
    ->assert('carrying the group id', fn(CTGTestState $state) => $state->getSubject()['grants']['group_ids'] === [$state->getSubject()['group']['id']], CTGTestPredicates::isTrue())
    ->assert('and the permission the group\'s role confers', fn(CTGTestState $state) => in_array('posts:read', $state->getSubject()['grants']['permissions'], true), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGStagingTest::init('the group\'s roles reach the member\'s ACCESS TOKEN: logging in after the membership is written issues claims carrying the conferred permission and the group id')
    ->stage('put a user in a role-conferring group, then log them in', function (CTGTestState $state) use ($sfRegister, $sfDevice) {
            $world = Staging::world();
            $world['boot'] = $world['admin_ops']->bootstrapAdmin([
                'secret'   => Staging::BOOTSTRAP_SECRET,
                'email'    => 'admin@example.com',
                'password' => Staging::PASSWORD,
                'ip'       => $sfDevice['ip'],
            ]);
            $admin = Staging::admin(['sub' => $world['boot']['id']]);
            $world['admin_ops']->createPermission(['actor' => $admin, 'name' => 'posts:read']);
            $world['admin_ops']->createRole(['actor' => $admin, 'name' => 'editor', 'permissions' => ['posts:read'], 'scoped' => false]);
            $world['group'] = $world['admin_ops']->createGroup(['actor' => $admin, 'name' => 'engineering', 'roles' => ['editor']]);
            $world['auth']->verifyEmail(['token' => $sfRegister($world, Staging::EMAIL)]);
            $world['member'] = $world['users']->findByEmail(Staging::EMAIL);
            $world['admin_ops']->addGroupMember([
                'actor' => $admin, 'group_id' => $world['group']['id'], 'user_id' => $world['member']['id'],
            ]);
            $session = $world['auth']->login(array_merge([
                'email' => Staging::EMAIL, 'password' => Staging::PASSWORD,
            ], $sfDevice));
            $world['claims'] = $world['jwt']->verify($session['state']['access_token']);
            return $world;
        })
    ->assert('the claims carry the conferred permission', fn(CTGTestState $state) => in_array('posts:read', $state->getSubject()['claims']['permissions'], true), CTGTestPredicates::isTrue())
    ->assert('the group_ids claim is the membership, as ints', fn(CTGTestState $state) => $state->getSubject()['claims']['group_ids'] === [$state->getSubject()['group']['id']], CTGTestPredicates::isTrue())
    ->assert('the subject is the member', fn(CTGTestState $state) => $state->getSubject()['claims']['sub'] === $state->getSubject()['member']['id'], CTGTestPredicates::isTrue())
    ->assert('and scoped_permissions is present and empty rather than absent', fn(CTGTestState $state) => $state->getSubject()['claims']['scoped_permissions'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGStagingTest::init('deleteRole cascades on BOTH sides in the real tables: the name is gone from every user\'s roles column and from every group\'s, and a role whose name only looks like it survives')
    ->stage('define ops_role and opsxrole, spread them around, then delete ops_role', function (CTGTestState $state) use ($sfDevice) {
            $world = Staging::world();
            $world['boot'] = $world['admin_ops']->bootstrapAdmin([
                'secret'   => Staging::BOOTSTRAP_SECRET,
                'email'    => 'admin@example.com',
                'password' => Staging::PASSWORD,
                'ip'       => $sfDevice['ip'],
            ]);
            $admin = Staging::admin(['sub' => $world['boot']['id']]);
            $world['admin_ops']->createPermission(['actor' => $admin, 'name' => 'posts:read']);
            foreach (['ops_role', 'opsxrole'] as $name) {
                $world['admin_ops']->createRole([
                    'actor' => $admin, 'name' => $name, 'permissions' => ['posts:read'], 'scoped' => false,
                ]);
            }
            $world['holder'] = $world['admin_ops']->adminCreateUser([
                'actor' => $admin, 'email' => 'holder@example.com', 'password' => Staging::PASSWORD,
                'roles' => ['user', 'ops_role'],
            ]);
            $world['lookalike'] = $world['admin_ops']->adminCreateUser([
                'actor' => $admin, 'email' => 'lookalike@example.com', 'password' => Staging::PASSWORD,
                'roles' => ['user', 'opsxrole'],
            ]);
            $world['confers'] = $world['admin_ops']->createGroup([
                'actor' => $admin, 'name' => 'ops', 'roles' => ['ops_role', 'opsxrole'],
            ]);
            $world['other'] = $world['admin_ops']->createGroup([
                'actor' => $admin, 'name' => 'lookalikes', 'roles' => ['opsxrole'],
            ]);
            $world['admin_ops']->deleteRole(['actor' => $admin, 'name' => 'ops_role']);
            $world['holder_after']    = $world['users']->findById($world['holder']['id'])['roles'];
            $world['lookalike_after'] = $world['users']->findById($world['lookalike']['id'])['roles'];
            $world['confers_after']   = $world['groups']->findById($world['confers']['id'])['roles'];
            $world['other_after']     = $world['groups']->findById($world['other']['id'])['roles'];
            $world['definition']      = $world['roles']->findByName('ops_role');
            $world['survivor']        = $world['roles']->findByName('opsxrole');
            return $world;
        })
    ->assert('the role definition is gone', fn(CTGTestState $state) => $state->getSubject()['definition'], CTGTestPredicates::isNull())
    ->assert('the holder lost it and kept their other role', fn(CTGTestState $state) => $state->getSubject()['holder_after'], CTGTestPredicates::equals(['user']))
    ->assert('the user holding only the lookalike name is untouched', fn(CTGTestState $state) => $state->getSubject()['lookalike_after'], CTGTestPredicates::equals(['user', 'opsxrole']))
    ->assert('the group conferring both keeps the lookalike', fn(CTGTestState $state) => $state->getSubject()['confers_after'], CTGTestPredicates::equals(['opsxrole']))
    ->assert('the group conferring only the lookalike is untouched', fn(CTGTestState $state) => $state->getSubject()['other_after'], CTGTestPredicates::equals(['opsxrole']))
    ->assert('and the lookalike role definition still stands', fn(CTGTestState $state) => $state->getSubject()['survivor'], CTGTestPredicates::isNotNull())
    ;

$pipelines[] = CTGStagingTest::init('deleteGroup cascades through the junction: the members\' group_ids empty out, the junction rows are gone, and the users themselves survive')
    ->stage('put two users in a group and delete it', function (CTGTestState $state) use ($sfDevice) {
            $world = Staging::world();
            $world['boot'] = $world['admin_ops']->bootstrapAdmin([
                'secret'   => Staging::BOOTSTRAP_SECRET,
                'email'    => 'admin@example.com',
                'password' => Staging::PASSWORD,
                'ip'       => $sfDevice['ip'],
            ]);
            $admin = Staging::admin(['sub' => $world['boot']['id']]);
            $world['group'] = $world['admin_ops']->createGroup(['actor' => $admin, 'name' => 'engineering']);
            $world['keep']  = $world['admin_ops']->createGroup(['actor' => $admin, 'name' => 'platform']);
            $members = [];
            foreach (['a@example.com', 'b@example.com'] as $email) {
                $created = $world['admin_ops']->adminCreateUser([
                    'actor' => $admin, 'email' => $email, 'password' => Staging::PASSWORD,
                ]);
                $world['admin_ops']->addGroupMember([
                    'actor' => $admin, 'group_id' => $world['group']['id'], 'user_id' => $created['id'],
                ]);
                $members[] = $created['id'];
            }
            $world['admin_ops']->addGroupMember([
                'actor' => $admin, 'group_id' => $world['keep']['id'], 'user_id' => $members[0],
            ]);
            $world['members'] = $members;
            $world['before']  = (int) Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE group_id = ?', [$world['group']['id']]);
            $world['admin_ops']->deleteGroup(['actor' => $admin, 'group_id' => $world['group']['id']]);
            $world['first']  = $world['users']->findById($members[0]);
            $world['second'] = $world['users']->findById($members[1]);
            $world['rows']   = (int) Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE group_id = ?', [$world['group']['id']]);
            $world['gone']   = $world['groups']->findById($world['group']['id']);
            return $world;
        })
    ->assert('both memberships existed before the delete', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals(2))
    ->assert('the group is gone', fn(CTGTestState $state) => $state->getSubject()['gone'], CTGTestPredicates::isNull())
    ->assert('and so are its junction rows', fn(CTGTestState $state) => $state->getSubject()['rows'], CTGTestPredicates::equals(0))
    ->assert('the member of two groups keeps the other one', fn(CTGTestState $state) => $state->getSubject()['first']['group_ids'] === [$state->getSubject()['keep']['id']], CTGTestPredicates::isTrue())
    ->assert('the member of only that group is left with []', fn(CTGTestState $state) => $state->getSubject()['second']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('and both users still exist', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::isNotNull())
    ;

$pipelines[] = CTGStagingTest::init('deleting a user takes their sessions\' owner row with them but not their refresh rows — refresh_tokens carries no foreign key, so the sessions are ended by the operation and not by the schema')
    ->stage('log a user in, then delete them', function (CTGTestState $state) use ($sfRegister, $sfDevice) {
            $world = Staging::world();
            $world['boot'] = $world['admin_ops']->bootstrapAdmin([
                'secret'   => Staging::BOOTSTRAP_SECRET,
                'email'    => 'admin@example.com',
                'password' => Staging::PASSWORD,
                'ip'       => $sfDevice['ip'],
            ]);
            $admin = Staging::admin(['sub' => $world['boot']['id']]);
            $world['auth']->verifyEmail(['token' => $sfRegister($world, Staging::EMAIL)]);
            $world['member'] = $world['users']->findByEmail(Staging::EMAIL);
            $world['auth']->login(array_merge(['email' => Staging::EMAIL, 'password' => Staging::PASSWORD], $sfDevice));
            $world['admin_ops']->adminDeleteUser(['actor' => $admin, 'user_id' => $world['member']['id']]);
            $world['record'] = $world['users']->findById($world['member']['id']);
            $world['live']   = $world['refresh_tokens']->listActiveByUser($world['member']['id'], Staging::NOW);
            return $world;
        })
    ->assert('the user row is gone', fn(CTGTestState $state) => $state->getSubject()['record'], CTGTestPredicates::isNull())
    ->assert('and no session of theirs is live', fn(CTGTestState $state) => $state->getSubject()['live'], CTGTestPredicates::equals([]))
    ;

return $pipelines;

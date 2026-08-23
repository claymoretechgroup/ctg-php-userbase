<?php
declare(strict_types=1);

// Conformance: Scoped Authority — Targets, Delegation, and Listings.
//
// Design doc "Conformance Test Cases" -> "Scoped Authority — Targets,
// Delegation, and Listings". Three rules run through it: stage one
// precedes every read, absent and foreign are the same observation to a
// scoped actor, and a scoped permission satisfies no targetless check
// at all — including the self-service family.
//
// NOTE: "the two responses are identical in type, message, and status"
//       is bound as type + msg + data. Status is the endpoint layer's
//       mapping of the type, and every pair here carries the same type,
//       so the HTTP half follows. See DECISIONS "## Tests".
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$saRegistry = static fn(): array => array_map(
    static fn(string $one): array => Fixture::permissionRecord($one),
    ['posts:read', 'posts:write']
);

// alice is in group 1, bob is in group 2, carol is in no group
$saWorld = static function (array $overrides = []) use ($saRegistry): array {
    return Fixture::adminWorld(array_merge([
        'permissions' => $saRegistry(),
        'roles'       => [
            Fixture::roleRecord('editor', ['posts:read', 'posts:write']),
            Fixture::roleRecord('local', ['posts:read', 'posts:write'], true),
            Fixture::roleRecord('reader', ['posts:read']),
        ],
        'groups'      => [
            Fixture::groupRecord('east', []),    // id 1
            Fixture::groupRecord('west', []),    // id 2
        ],
        'users'       => [
            Fixture::userRecord(['id' => 'alice', 'email' => 'alice@example.com', 'group_ids' => [1], 'created_at' => 100]),
            Fixture::userRecord(['id' => 'bob', 'email' => 'bob@example.com', 'group_ids' => [2], 'created_at' => 200]),
            Fixture::userRecord(['id' => 'carol', 'email' => 'carol@example.com', 'group_ids' => [], 'created_at' => 300]),
        ],
    ], $overrides));
};

$saGlobal = static fn(array $permissions = ['users:read', 'users:update']): array => Fixture::actor([
    'sub' => 'gua', 'permissions' => $permissions, 'group_ids' => [1],
]);

$saScoped = static fn(array $permissions = ['users:read', 'users:update'], array $groupIds = [1]): array => Fixture::actor([
    'sub' => 'sua', 'permissions' => [], 'scoped_permissions' => $permissions, 'group_ids' => $groupIds,
]);

// The type, message and details of a refusal, for the pair comparisons
$saShape = static function (?\CTG\Userbase\CTGUserbaseError $error): array {
    return $error === null
        ? ['type' => 'NO_THROW', 'msg' => null, 'data' => null]
        : ['type' => $error->type, 'msg' => $error->msg, 'data' => $error->data];
};

$pipelines[] = CTGTest::init('adminGetUser({ actor: scoped_ua, user_id: alice }) — succeeds; membership overlaps')
    ->stage('read a user sharing a group with the actor', function (CTGTestState $state) use ($saWorld, $saScoped) {
            $world = $saWorld();
            $world['profile'] = Fixture::result(fn() => $world['admin_ops']->adminGetUser([
                'actor' => $saScoped(), 'user_id' => 'alice',
            ]));
            return $world;
        })
    ->assert('the profile came back', fn(CTGTestState $state) => $state->getSubject()['profile']['id'], CTGTestPredicates::equals('alice'))
    ;

$pipelines[] = CTGTest::init('adminGetUser({ actor: scoped_ua, user_id: bob }) — rejected, PERMISSION_DENIED, not USER_NOT_FOUND. The user exists and the answer is no.')
    ->stage('read a user in a group the actor is not in', function (CTGTestState $state) use ($saWorld, $saScoped) {
            $world = $saWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminGetUser([
                'actor' => $saScoped(), 'user_id' => 'bob',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('adminGetUser({ actor: scoped_ua, user_id: carol }) — rejected, PERMISSION_DENIED. A user in no group is reachable only by global authority.')
    ->stage('read a user who belongs to nothing', function (CTGTestState $state) use ($saWorld, $saScoped) {
            $world = $saWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminGetUser([
                'actor' => $saScoped(), 'user_id' => 'carol',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('adminGetUser({ actor: global_ua, user_id: <any of the three> }) — all three succeed')
    ->stage('read all three users as a global holder', function (CTGTestState $state) use ($saWorld, $saGlobal) {
            $world = $saWorld();
            $world['ids'] = [];
            foreach (['alice', 'bob', 'carol'] as $id) {
                $profile = Fixture::result(fn() => $world['admin_ops']->adminGetUser([
                    'actor' => $saGlobal(), 'user_id' => $id,
                ]));
                $world['ids'][] = $profile === null ? 'REFUSED' : $profile['id'];
            }
            return $world;
        })
    ->assert('all three came back', fn(CTGTestState $state) => $state->getSubject()['ids'], CTGTestPredicates::equals(['alice', 'bob', 'carol']))
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ actor: scoped_ua, user_id: bob, name: "x" }) — rejected, PERMISSION_DENIED, and nothing is written')
    ->stage('rename a user outside the actor groups', function (CTGTestState $state) use ($saWorld, $saScoped) {
            $world = $saWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $saScoped(), 'user_id' => 'bob', 'name' => 'x',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ actor: scoped_ua, user_id: alice, name: "x" }) — succeeds')
    ->stage('rename a user sharing a group with the actor', function (CTGTestState $state) use ($saWorld, $saScoped) {
            $world = $saWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $saScoped(), 'user_id' => 'alice', 'name' => 'x',
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the name was written', fn(CTGTestState $state) => $state->getSubject()['users']->findById('alice')['name'], CTGTestPredicates::equals('x'))
    ;

$pipelines[] = CTGTest::init('The first stage precedes every read. An actor holding neither form calls each target-ful operation with every storage double set to throw on any method — PERMISSION_DENIED, and no storage method was called.')
    ->stage('run every target-ful operation against armed storage, holding nothing', function (CTGTestState $state) use ($saWorld) {
            $world = Fixture::armAll($saWorld());
            $actor = Fixture::actor(['permissions' => ['profile:read']]);
            $ops   = $world['admin_ops'];
            $world['types'] = [
                'adminGetUser'      => Fixture::type(fn() => $ops->adminGetUser(['actor' => $actor, 'user_id' => 'alice'])),
                'adminUpdateUser'   => Fixture::type(fn() => $ops->adminUpdateUser(['actor' => $actor, 'user_id' => 'alice', 'name' => 'x'])),
                'adminDeleteUser'   => Fixture::type(fn() => $ops->adminDeleteUser(['actor' => $actor, 'user_id' => 'alice'])),
                'getGroup'          => Fixture::type(fn() => $ops->getGroup(['actor' => $actor, 'group_id' => 1])),
                'updateGroup'       => Fixture::type(fn() => $ops->updateGroup(['actor' => $actor, 'group_id' => 1, 'name' => 'x'])),
                'deleteGroup'       => Fixture::type(fn() => $ops->deleteGroup(['actor' => $actor, 'group_id' => 1])),
                'addGroupMember'    => Fixture::type(fn() => $ops->addGroupMember(['actor' => $actor, 'group_id' => 1, 'user_id' => 'alice'])),
                'removeGroupMember' => Fixture::type(fn() => $ops->removeGroupMember(['actor' => $actor, 'group_id' => 1, 'user_id' => 'alice'])),
            ];
            $world['storage_calls'] = 0;
            foreach (['users', 'groups', 'roles', 'permissions'] as $binding) {
                foreach (Fixture::STORAGE_METHODS[$binding] as $method) {
                    $world['storage_calls'] += $world[$binding]->calls($method);
                }
            }
            return $world;
        })
    ->assert('every one of the eight is PERMISSION_DENIED', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()['types']))), CTGTestPredicates::equals(['PERMISSION_DENIED']))
    ->assert('eight operations were tried', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::hasCount(8))
    ->assert('and no storage method was called at all', fn(CTGTestState $state) => $state->getSubject()['storage_calls'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('The second stage runs after the load, and a missing target follows the actor form. scoped_ua calls adminGetUser for an id that does not exist — rejected, PERMISSION_DENIED, not USER_NOT_FOUND.')
    ->stage('read a user id that resolves to nothing, as a scoped-only holder', function (CTGTestState $state) use ($saWorld, $saScoped) {
            $world = $saWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminGetUser([
                'actor' => $saScoped(), 'user_id' => 'nobody',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('global_ua calls adminGetUser for that same non-existent id — rejected, USER_NOT_FOUND. The two branches of the Missing-Target Rule, asserted as a pair.')
    ->stage('read the same non-existent id in both forms of authority', function (CTGTestState $state) use ($saWorld, $saScoped, $saGlobal) {
            $world = $saWorld();
            $world['scoped'] = Fixture::type(fn() => $world['admin_ops']->adminGetUser([
                'actor' => $saScoped(), 'user_id' => 'nobody',
            ]));
            $world['global'] = Fixture::type(fn() => $world['admin_ops']->adminGetUser([
                'actor' => $saGlobal(), 'user_id' => 'nobody',
            ]));
            return $world;
        })
    ->assert('the global holder gets the not-found', fn(CTGTestState $state) => $state->getSubject()['global'], CTGTestPredicates::equals('USER_NOT_FOUND'))
    ->assert('and the scoped-only holder gets the refusal', fn(CTGTestState $state) => $state->getSubject()['scoped'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('Absent and foreign are indistinguishable to a scoped actor. The same pair for adminGetUser, adminUpdateUser, adminDeleteUser, getGroup, updateGroup and deleteGroup.')
    ->stage('take the foreign and the absent refusal for all six operations', function (CTGTestState $state) use ($saWorld, $saShape) {
            $world = $saWorld();
            $ops   = $world['admin_ops'];
            $user  = fn(string $permission): array => Fixture::actor([
                'sub' => 'sua', 'permissions' => [],
                'scoped_permissions' => [$permission], 'group_ids' => [1],
            ]);
            $world['pairs'] = [
                'adminGetUser' => [
                    $saShape(Fixture::error(fn() => $ops->adminGetUser(['actor' => $user('users:read'), 'user_id' => 'bob']))),
                    $saShape(Fixture::error(fn() => $ops->adminGetUser(['actor' => $user('users:read'), 'user_id' => 'nobody']))),
                ],
                'adminUpdateUser' => [
                    $saShape(Fixture::error(fn() => $ops->adminUpdateUser(['actor' => $user('users:update'), 'user_id' => 'bob', 'name' => 'x']))),
                    $saShape(Fixture::error(fn() => $ops->adminUpdateUser(['actor' => $user('users:update'), 'user_id' => 'nobody', 'name' => 'x']))),
                ],
                'adminDeleteUser' => [
                    $saShape(Fixture::error(fn() => $ops->adminDeleteUser(['actor' => $user('users:delete'), 'user_id' => 'bob']))),
                    $saShape(Fixture::error(fn() => $ops->adminDeleteUser(['actor' => $user('users:delete'), 'user_id' => 'nobody']))),
                ],
                'getGroup' => [
                    $saShape(Fixture::error(fn() => $ops->getGroup(['actor' => $user('groups:read'), 'group_id' => 2]))),
                    $saShape(Fixture::error(fn() => $ops->getGroup(['actor' => $user('groups:read'), 'group_id' => 404]))),
                ],
                'updateGroup' => [
                    $saShape(Fixture::error(fn() => $ops->updateGroup(['actor' => $user('groups:update'), 'group_id' => 2, 'name' => 'x']))),
                    $saShape(Fixture::error(fn() => $ops->updateGroup(['actor' => $user('groups:update'), 'group_id' => 404, 'name' => 'x']))),
                ],
                'deleteGroup' => [
                    $saShape(Fixture::error(fn() => $ops->deleteGroup(['actor' => $user('groups:delete'), 'group_id' => 2]))),
                    $saShape(Fixture::error(fn() => $ops->deleteGroup(['actor' => $user('groups:delete'), 'group_id' => 404]))),
                ],
            ];
            $world['mismatched'] = array_keys(array_filter(
                $world['pairs'],
                static fn(array $pair): bool => json_encode($pair[0]) !== json_encode($pair[1])
            ));
            return $world;
        })
    ->assert('six operations were paired', fn(CTGTestState $state) => $state->getSubject()['pairs'], CTGTestPredicates::hasCount(6))
    ->assert('every refusal is PERMISSION_DENIED', fn(CTGTestState $state) => array_values(array_unique(array_merge(...array_map(static fn(array $pair): array => [$pair[0]['type'], $pair[1]['type']], array_values($state->getSubject()['pairs']))))), CTGTestPredicates::equals(['PERMISSION_DENIED']))
    ->assert('and in no operation do the two responses differ in type, message or details', fn(CTGTestState $state) => $state->getSubject()['mismatched'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('A scoped-only holder of groups:delete calls deleteGroup for a non-existent group id — PERMISSION_DENIED; a global holder calls it for the same id — GROUP_NOT_FOUND')
    ->stage('delete a group that does not exist, in both forms', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $world['scoped'] = Fixture::type(fn() => $world['admin_ops']->deleteGroup([
                'actor' => Fixture::actor([
                    'permissions' => [], 'scoped_permissions' => ['groups:delete'], 'group_ids' => [1],
                ]),
                'group_id' => 404,
            ]));
            $world['global'] = Fixture::type(fn() => $world['admin_ops']->deleteGroup([
                'actor' => Fixture::actor(['permissions' => ['groups:delete'], 'group_ids' => [1]]),
                'group_id' => 404,
            ]));
            return $world;
        })
    ->assert('the scoped-only holder gets the refusal', fn(CTGTestState $state) => $state->getSubject()['scoped'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the global holder gets the not-found', fn(CTGTestState $state) => $state->getSubject()['global'], CTGTestPredicates::equals('GROUP_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('Membership follows the group, not the user. A scoped-only holder of groups:update calls addGroupMember with a non-existent group_id — PERMISSION_DENIED. The same actor, with a group they belong to and a non-existent user_id — USER_NOT_FOUND.')
    ->stage('enrol into a missing group, then into their own group naming a missing user', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $actor = Fixture::actor([
                'permissions' => [], 'scoped_permissions' => ['groups:update'], 'group_ids' => [1],
            ]);
            $world['missing_group'] = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => $actor, 'group_id' => 404, 'user_id' => 'alice',
            ]));
            $world['missing_user'] = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => $actor, 'group_id' => 1, 'user_id' => 'nobody',
            ]));
            return $world;
        })
    ->assert('the missing group is the authorization target, so the answer is the refusal', fn(CTGTestState $state) => $state->getSubject()['missing_group'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the missing user is not a target, so the answer is the not-found', fn(CTGTestState $state) => $state->getSubject()['missing_user'], CTGTestPredicates::equals('USER_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('A scoped permission fails a targetless check. An actor whose scoped_permissions contains roles:create and whose permissions is empty calls createRole — rejected, PERMISSION_DENIED, and no role record is created. Repeat for permissions:create, listRoles, and listPermissions.')
    ->stage('run all four targetless installation operations from scoped-only authority', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $ops   = $world['admin_ops'];
            $actor = fn(string $permission): array => Fixture::actor([
                'permissions' => [], 'scoped_permissions' => [$permission], 'group_ids' => [1],
            ]);
            $world['types'] = [
                'createRole'       => Fixture::type(fn() => $ops->createRole([
                    'actor' => $actor('roles:create'), 'name' => 'editor2',
                    'permissions' => [], 'scoped' => false,
                ])),
                'createPermission' => Fixture::type(fn() => $ops->createPermission([
                    'actor' => $actor('permissions:create'), 'name' => 'stock:write',
                ])),
                'listRoles'        => Fixture::type(fn() => $ops->listRoles(['actor' => $actor('roles:read')])),
                'listPermissions'  => Fixture::type(fn() => $ops->listPermissions(['actor' => $actor('permissions:read')])),
            ];
            return $world;
        })
    ->assert('all four are PERMISSION_DENIED', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()['types']))), CTGTestPredicates::equals(['PERMISSION_DENIED']))
    ->assert('four operations were tried', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::hasCount(4))
    ->assert('no role record was created', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('editor2'), CTGTestPredicates::isNull())
    ->assert('and no permission was registered', fn(CTGTestState $state) => $state->getSubject()['permissions']->findByName('stock:write'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('A self-service permission held scopewise confers nothing. A user whose only profile:read arrives through a scoped role calls getProfile — rejected, PERMISSION_DENIED, and the user storage is never read. Repeat for updateProfile, changePassword, requestEmailChange, setupMFA and listSessions.')
    ->stage('run all six self-service operations from scoped-only authority', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $auth  = $world['auth'];
            $actor = fn(string $permission): array => Fixture::actor([
                'sub' => 'alice', 'permissions' => [],
                'scoped_permissions' => [$permission], 'group_ids' => [1],
            ]);
            $before = $world['users']->calls('findById');
            $world['types'] = [
                'getProfile'         => Fixture::type(fn() => $auth->getProfile(['actor' => $actor('profile:read')])),
                'updateProfile'      => Fixture::type(fn() => $auth->updateProfile(['actor' => $actor('profile:update'), 'name' => 'x'])),
                'changePassword'     => Fixture::type(fn() => $auth->changePassword([
                    'actor' => $actor('password:change'),
                    'current_password' => Fixture::PASSWORD, 'new_password' => Fixture::NEW_PASSWORD,
                ])),
                'requestEmailChange' => Fixture::type(fn() => $auth->requestEmailChange([
                    'actor' => $actor('email:change'),
                    'new_email' => 'other@example.com', 'password' => Fixture::PASSWORD,
                ])),
                'setupMFA'           => Fixture::type(fn() => $auth->setupMFA(['actor' => $actor('mfa:manage')])),
                'listSessions'       => Fixture::type(fn() => $auth->listSessions(['actor' => $actor('sessions:manage')])),
            ];
            $world['user_reads'] = $world['users']->calls('findById') - $before;
            return $world;
        })
    ->assert('all six are PERMISSION_DENIED', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()['types']))), CTGTestPredicates::equals(['PERMISSION_DENIED']))
    ->assert('six operations were tried', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::hasCount(6))
    ->assert('and the user storage was never read', fn(CTGTestState $state) => $state->getSubject()['user_reads'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('A scoped-only actor cannot create groups. An actor whose scoped_permissions contains groups:create calls createGroup — rejected, PERMISSION_DENIED, and no group is created and nobody is enrolled in anything.')
    ->stage('create a group from scoped-only authority', function (CTGTestState $state) use ($saWorld) {
            $world  = $saWorld();
            $before = count($world['groups']->list());
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->createGroup([
                'actor' => Fixture::actor([
                    'permissions' => [], 'scoped_permissions' => ['groups:create'], 'group_ids' => [1],
                ]),
                'name' => 'south', 'roles' => [],
            ]));
            $world['group_count_before'] = $before;
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('no group was created', fn(CTGTestState $state) => count($state->getSubject()['groups']->list()) === $state->getSubject()['group_count_before'], CTGTestPredicates::isTrue())
    ->assert('and nobody was enrolled in anything', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Nobody widens their own scope. scoped_ua, holding groups:update scopewise and group_ids: [1], calls addGroupMember({ group_id: 2, user_id: <themselves> }) — rejected, PERMISSION_DENIED. The check target is group 2, which they are not in.')
    ->stage('enrol themselves into a group they do not belong to', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => Fixture::actor([
                    'sub' => 'alice', 'permissions' => [],
                    'scoped_permissions' => ['groups:update'], 'group_ids' => [1],
                ]),
                'group_id' => 2, 'user_id' => 'alice',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and their membership is what it was', fn(CTGTestState $state) => $state->getSubject()['users']->findById('alice')['group_ids'], CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('The same actor calls addGroupMember({ group_id: 1, user_id: <anyone> }) — permitted, the group roles being delegable by them. Enrolling into a group they are already in adds no reach.')
    ->stage('enrol somebody else into the group the actor belongs to', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => Fixture::actor([
                    'sub' => 'alice', 'permissions' => [],
                    'scoped_permissions' => ['groups:update'], 'group_ids' => [1],
                ]),
                'group_id' => 1, 'user_id' => 'carol',
            ]));
            return $world;
        })
    ->assert('nothing was thrown — group 1 confers no roles, so it is delegable', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the enrolment took effect', fn(CTGTestState $state) => $state->getSubject()['users']->findById('carol')['group_ids'], CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('Assigning an unscoped role requires global authority. An actor holding posts:read and posts:write only scopewise, plus users:update globally, assigns the unscoped role editor — rejected. The same actor assigns a scoped role conferring exactly those two — succeeds.')
    ->stage('assign the unscoped role, then the scoped one', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $actor = Fixture::actor([
                'sub' => 'sua', 'permissions' => ['users:read', 'users:update'],
                'scoped_permissions' => ['posts:read', 'posts:write'], 'group_ids' => [1],
            ]);
            $world['unscoped'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $actor, 'user_id' => 'alice', 'roles' => ['user', 'editor'],
            ]));
            $world['scoped'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => $actor, 'user_id' => 'alice', 'roles' => ['user', 'local'],
            ]));
            return $world;
        })
    ->assert('the unscoped assignment is refused', fn(CTGTestState $state) => $state->getSubject()['unscoped'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the scoped assignment succeeds', fn(CTGTestState $state) => $state->getSubject()['scoped'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and it is the scoped role the user ends up holding', fn(CTGTestState $state) => $state->getSubject()['users']->findById('alice')['roles'], CTGTestPredicates::equals(['user', 'local']))
    ;

$pipelines[] = CTGTest::init('The scoped-to-unscoped flip is denied without global authority. That same actor calls updateRole({ name: "local", permissions: ["posts:read"], scoped: false }) on a scoped role — rejected. An actor holding posts:read globally makes the identical call — succeeds.')
    ->stage('flip a scoped role global, from each form of authority', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld(['roles' => [Fixture::roleRecord('local', ['posts:read'], true)]]);
            $world['scoped_actor'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => Fixture::actor([
                    'permissions' => ['roles:update'],
                    'scoped_permissions' => ['posts:read'], 'group_ids' => [1],
                ]),
                'name' => 'local', 'permissions' => ['posts:read'], 'scoped' => false,
            ]));
            $world['still_scoped'] = $world['roles']->findByName('local')['scoped'];
            $world['global_actor'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => Fixture::actor(['permissions' => ['roles:update', 'posts:read']]),
                'name' => 'local', 'permissions' => ['posts:read'], 'scoped' => false,
            ]));
            return $world;
        })
    ->assert('the scoped-only holder is refused', fn(CTGTestState $state) => $state->getSubject()['scoped_actor'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the role was still scoped afterwards', fn(CTGTestState $state) => $state->getSubject()['still_scoped'], CTGTestPredicates::isTrue())
    ->assert('the global holder succeeds', fn(CTGTestState $state) => $state->getSubject()['global_actor'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the role is now unscoped', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('local')['scoped'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The unscoped-to-scoped flip is guarded like a removal. An actor holding posts:read only scopewise calls updateRole({ name: "reader", permissions: ["posts:read"], scoped: true }) on an unscoped role — rejected; the current half is checked in global form. An actor holding posts:read globally makes the identical call — succeeds.')
    ->stage('flip an unscoped role scoped, from each form of authority', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $world['scoped_actor'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => Fixture::actor([
                    'permissions' => ['roles:update'],
                    'scoped_permissions' => ['posts:read'], 'group_ids' => [1],
                ]),
                'name' => 'reader', 'permissions' => ['posts:read'], 'scoped' => true,
            ]));
            $world['still_unscoped'] = $world['roles']->findByName('reader')['scoped'];
            $world['global_actor'] = Fixture::type(fn() => $world['admin_ops']->updateRole([
                'actor' => Fixture::actor(['permissions' => ['roles:update', 'posts:read']]),
                'name' => 'reader', 'permissions' => ['posts:read'], 'scoped' => true,
            ]));
            return $world;
        })
    ->assert('the scoped-only holder is refused', fn(CTGTestState $state) => $state->getSubject()['scoped_actor'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the role was still unscoped afterwards', fn(CTGTestState $state) => $state->getSubject()['still_unscoped'], CTGTestPredicates::isFalse())
    ->assert('the global holder succeeds', fn(CTGTestState $state) => $state->getSubject()['global_actor'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the role is now scoped', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('reader')['scoped'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('Listings filter under scoped-only authority. With five users, two of them sharing group 1 with scoped_ua: adminListUsers({ actor: scoped_ua }) returns exactly those two, in created_at order; adminListUsers({ actor: global_ua }) returns all five.')
    ->stage('list users from each form of authority', function (CTGTestState $state) use ($saWorld, $saScoped, $saGlobal) {
            $world = $saWorld(['users' => [
                Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com', 'group_ids' => [1], 'created_at' => 100]),
                Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com', 'group_ids' => [2], 'created_at' => 200]),
                Fixture::userRecord(['id' => 'u3', 'email' => 'three@example.com', 'group_ids' => [1], 'created_at' => 300]),
                Fixture::userRecord(['id' => 'u4', 'email' => 'four@example.com', 'group_ids' => [], 'created_at' => 400]),
                Fixture::userRecord(['id' => 'u5', 'email' => 'five@example.com', 'group_ids' => [2], 'created_at' => 500]),
            ]]);
            $world['scoped_listing'] = $world['admin_ops']->adminListUsers(['actor' => $saScoped()]);
            $world['global_listing'] = $world['admin_ops']->adminListUsers(['actor' => $saGlobal()]);
            return $world;
        })
    ->assert('the scoped listing is exactly the two who share a group, in created_at order', fn(CTGTestState $state) => array_column($state->getSubject()['scoped_listing'], 'id'), CTGTestPredicates::equals(['u1', 'u3']))
    ->assert('the global listing is all five', fn(CTGTestState $state) => array_column($state->getSubject()['global_listing'], 'id'), CTGTestPredicates::equals(['u1', 'u2', 'u3', 'u4', 'u5']))
    ->assert('and the filtering happened in storage', fn(CTGTestState $state) => $state->getSubject()['users']->calls('listByGroups'), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('adminListUsers by an actor holding users:read only scopewise and belonging to NO group — returns an empty list, not an error')
    ->stage('list users as a scoped holder who belongs to nothing', function (CTGTestState $state) use ($saWorld, $saScoped) {
            $world = $saWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminListUsers([
                'actor' => $saScoped(['users:read'], []),
            ]));
            $world['listing'] = Fixture::result(fn() => $world['admin_ops']->adminListUsers([
                'actor' => $saScoped(['users:read'], []),
            ]));
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the listing is empty', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('listGroups({ actor: scoped_ua }) — returns only the groups scoped_ua belongs to; with a global groups:read the same call returns every group')
    ->stage('list groups from each form of authority', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $world['scoped_listing'] = $world['admin_ops']->listGroups([
                'actor' => Fixture::actor([
                    'permissions' => [], 'scoped_permissions' => ['groups:read'], 'group_ids' => [1],
                ]),
            ]);
            $world['global_listing'] = $world['admin_ops']->listGroups([
                'actor' => Fixture::actor(['permissions' => ['groups:read'], 'group_ids' => [1]]),
            ]);
            return $world;
        })
    ->assert('the scoped listing is only the actor own group', fn(CTGTestState $state) => array_column($state->getSubject()['scoped_listing'], 'name'), CTGTestPredicates::equals(['east']))
    ->assert('the global listing is every group, name ascending', fn(CTGTestState $state) => array_column($state->getSubject()['global_listing'], 'name'), CTGTestPredicates::equals(['east', 'west']))
    ->assert('and the filtering happened in storage', fn(CTGTestState $state) => $state->getSubject()['groups']->calls('listByIds'), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('listRoles and listPermissions do NOT filter — they are targetless, so a scoped-only holder of roles:read is refused with PERMISSION_DENIED rather than receiving a narrowed list')
    ->stage('list roles and permissions from scoped-only authority, then from global', function (CTGTestState $state) use ($saWorld) {
            $world = $saWorld();
            $world['scoped_roles'] = Fixture::type(fn() => $world['admin_ops']->listRoles([
                'actor' => Fixture::actor([
                    'permissions' => [], 'scoped_permissions' => ['roles:read'], 'group_ids' => [1],
                ]),
            ]));
            $world['scoped_permissions'] = Fixture::type(fn() => $world['admin_ops']->listPermissions([
                'actor' => Fixture::actor([
                    'permissions' => [], 'scoped_permissions' => ['permissions:read'], 'group_ids' => [1],
                ]),
            ]));
            $world['global_roles'] = Fixture::result(fn() => $world['admin_ops']->listRoles([
                'actor' => Fixture::actor(['permissions' => ['roles:read']]),
            ]));
            return $world;
        })
    ->assert('listRoles refuses rather than narrowing', fn(CTGTestState $state) => $state->getSubject()['scoped_roles'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('listPermissions refuses rather than narrowing', fn(CTGTestState $state) => $state->getSubject()['scoped_permissions'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and a global holder gets the whole listing', fn(CTGTestState $state) => array_column($state->getSubject()['global_roles'], 'name'), CTGTestPredicates::equals(['admin', 'user', 'editor', 'local', 'reader']))
    ;

return $pipelines;

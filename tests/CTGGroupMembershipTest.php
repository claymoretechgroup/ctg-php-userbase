<?php
declare(strict_types=1);

// Conformance: Group Membership.
//
// Design doc "Conformance Test Cases" -> "Group Membership". Both
// operations authorize against the GROUP and never the user, both are
// idempotent without writing, and the membership list they produce is a
// set rendered ascending by id wherever it appears.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$gmRegistry = static fn(): array => array_map(
    static fn(string $one): array => Fixture::permissionRecord($one),
    ['posts:read', 'posts:write']
);

// Five groups so that ids 1 through 5 all resolve. Group 1 confers
// editor; group 5 confers reader.
$gmWorld = static function (array $users = []) use ($gmRegistry): array {
    return Fixture::adminWorld([
        'permissions' => $gmRegistry(),
        'roles'       => [
            Fixture::roleRecord('editor', ['posts:read', 'posts:write']),
            Fixture::roleRecord('reader', ['posts:read']),
        ],
        'groups'      => [
            Fixture::groupRecord('g-one', ['editor']),   // id 1
            Fixture::groupRecord('g-two', []),           // id 2
            Fixture::groupRecord('g-three', []),         // id 3
            Fixture::groupRecord('g-four', []),          // id 4
            Fixture::groupRecord('g-five', ['reader']),  // id 5
        ],
        'users'       => $users !== [] ? $users : [Fixture::userRecord()],
    ]);
};

$gmGroupAdmin = static fn(): array => Fixture::actor([
    'sub'         => 'ga',
    'permissions' => ['groups:read', 'groups:update', 'posts:read', 'posts:write'],
]);

$gmWeakGroupAdmin = static fn(): array => Fixture::actor([
    'sub'         => 'wga',
    'permissions' => ['groups:read', 'groups:update', 'posts:read'],
]);

$pipelines[] = CTGTest::init('addGroupMember({ actor: group_admin, group_id: 1, user_id }) — returns { status: "member_added" }, and the user group_ids contains 1')
    ->stage('add a user to a group', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world = $gmWorld();
            $world['result'] = $world['admin_ops']->addGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            return $world;
        })
    ->assert('the status is member_added', fn(CTGTestState $state) => $state->getSubject()['result']['status'], CTGTestPredicates::equals('member_added'))
    ->assert('and the membership was written', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('That user next token carries 1 in group_ids and the permissions the group roles confer; the token issued BEFORE the call is unchanged and stays valid until it expires')
    ->stage('log in, then enrol, then log in again', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world = $gmWorld();
            $first = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['first_token'] = $first['state']['access_token'];
            $world['before'] = $world['jwt']->verify($world['first_token']);
            $world['admin_ops']->addGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            $second = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['after'] = $world['jwt']->verify($second['state']['access_token']);
            $world['first_again'] = $world['jwt']->verify($world['first_token']);
            return $world;
        })
    ->assert('the new token carries the membership', fn(CTGTestState $state) => $state->getSubject()['after']['group_ids'], CTGTestPredicates::equals([1]))
    ->assert('and the permissions the group role confers', fn(CTGTestState $state) => array_values(array_intersect(['posts:read', 'posts:write'], $state->getSubject()['after']['permissions'])), CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ->assert('the earlier token carried no membership', fn(CTGTestState $state) => $state->getSubject()['before']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('it is unchanged when read again', fn(CTGTestState $state) => json_encode($state->getSubject()['first_again']) === json_encode($state->getSubject()['before']), CTGTestPredicates::isTrue())
    ->assert('and it still verifies', fn(CTGTestState $state) => $state->getSubject()['first_again']['scope'], CTGTestPredicates::equals('full'))
    ;

$pipelines[] = CTGTest::init('addGroupMember for a user ALREADY in the group — returns { status: "member_added" }, no error, and no write occurs')
    ->stage('add a user who is already a member', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world = $gmWorld([Fixture::userRecord(['group_ids' => [1]])]);
            $before = $world['users']->calls('update');
            $world['result'] = $world['admin_ops']->addGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            $world['writes'] = $world['users']->calls('update') - $before;
            return $world;
        })
    ->assert('the status is member_added all the same', fn(CTGTestState $state) => $state->getSubject()['result']['status'], CTGTestPredicates::equals('member_added'))
    ->assert('update was never called', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ->assert('and the membership is what it was', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('removeGroupMember for a member — returns { status: "member_removed" }, and the id is gone while the user other memberships remain')
    ->stage('remove a user from one of two groups', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world = $gmWorld([Fixture::userRecord(['group_ids' => [1, 5]])]);
            $world['result'] = $world['admin_ops']->removeGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            return $world;
        })
    ->assert('the status is member_removed', fn(CTGTestState $state) => $state->getSubject()['result']['status'], CTGTestPredicates::equals('member_removed'))
    ->assert('and the other membership remains', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([5]))
    ;

$pipelines[] = CTGTest::init('Rendering order is ascending by id: a user in group 5 is added to group 1 — group_ids reads [1, 5] in the record, in the profile, and in the next token; enrolment order is not preserved')
    ->stage('enrol a member of group 5 into group 1, then read the record, the profile and a token', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world = $gmWorld([Fixture::userRecord(['group_ids' => [5]])]);
            $world['admin_ops']->addGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            $world['record']  = $world['users']->findById('u1')['group_ids'];
            $world['profile'] = $world['auth']->getProfile(['actor' => Fixture::actor()])['group_ids'];
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['token'] = $world['jwt']->verify($login['state']['access_token'])['group_ids'];
            return $world;
        })
    ->assert('the record reads ascending', fn(CTGTestState $state) => $state->getSubject()['record'], CTGTestPredicates::equals([1, 5]))
    ->assert('the profile reads ascending', fn(CTGTestState $state) => $state->getSubject()['profile'], CTGTestPredicates::equals([1, 5]))
    ->assert('and so does the token claim', fn(CTGTestState $state) => $state->getSubject()['token'], CTGTestPredicates::equals([1, 5]))
    ;

$pipelines[] = CTGTest::init('removeGroupMember for a user NOT in the group — returns { status: "member_removed" }, no error, and no write occurs')
    ->stage('remove a user who is not a member', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world = $gmWorld([Fixture::userRecord(['group_ids' => [5]])]);
            $before = $world['users']->calls('update');
            $world['result'] = $world['admin_ops']->removeGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            $world['writes'] = $world['users']->calls('update') - $before;
            return $world;
        })
    ->assert('the status is member_removed all the same', fn(CTGTestState $state) => $state->getSubject()['result']['status'], CTGTestPredicates::equals('member_removed'))
    ->assert('update was never called', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ->assert('and the membership is what it was', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([5]))
    ;

$pipelines[] = CTGTest::init('Both operations for an unknown group_id, by a global holder of groups:update — rejected, GROUP_NOT_FOUND, and the user is never read; by a scoped-only holder — rejected, PERMISSION_DENIED, and the user is never read')
    ->stage('run both operations against a group that does not exist, in both forms', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world  = $gmWorld();
            $scoped = Fixture::actor([
                'permissions' => [], 'scoped_permissions' => ['groups:update'], 'group_ids' => [1],
            ]);
            $before = $world['users']->calls('findById');
            $world['global_add']    = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 404, 'user_id' => 'u1',
            ]));
            $world['global_remove'] = Fixture::type(fn() => $world['admin_ops']->removeGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 404, 'user_id' => 'u1',
            ]));
            $world['scoped_add']    = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => $scoped, 'group_id' => 404, 'user_id' => 'u1',
            ]));
            $world['scoped_remove'] = Fixture::type(fn() => $world['admin_ops']->removeGroupMember([
                'actor' => $scoped, 'group_id' => 404, 'user_id' => 'u1',
            ]));
            $world['user_reads'] = $world['users']->calls('findById') - $before;
            return $world;
        })
    ->assert('the global holder gets GROUP_NOT_FOUND from add', fn(CTGTestState $state) => $state->getSubject()['global_add'], CTGTestPredicates::equals('GROUP_NOT_FOUND'))
    ->assert('and GROUP_NOT_FOUND from remove', fn(CTGTestState $state) => $state->getSubject()['global_remove'], CTGTestPredicates::equals('GROUP_NOT_FOUND'))
    ->assert('the scoped-only holder gets PERMISSION_DENIED from add', fn(CTGTestState $state) => $state->getSubject()['scoped_add'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and PERMISSION_DENIED from remove', fn(CTGTestState $state) => $state->getSubject()['scoped_remove'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the user was never read in any of the four', fn(CTGTestState $state) => $state->getSubject()['user_reads'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('Both operations for an unknown user_id — rejected, USER_NOT_FOUND, whatever form the actor holds groups:update in. The user is not the authorization target.')
    ->stage('run both operations naming a user who does not exist, in both forms', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world  = $gmWorld();
            // The scoped actor belongs to group 2, so they pass the
            // group check and reach step 5 with a name nobody holds.
            // Group 2 confers no roles, which is what keeps the
            // mayDelegateGroup gate at step 4 out of this case — a
            // group conferring `editor` would refuse the scoped actor
            // before the user was ever looked up.
            $scoped = Fixture::actor([
                'permissions' => [], 'scoped_permissions' => ['groups:update'],
                'group_ids' => [2],
            ]);
            $world['types'] = [
                'global_add'    => Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                    'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u404',
                ])),
                'global_remove' => Fixture::type(fn() => $world['admin_ops']->removeGroupMember([
                    'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u404',
                ])),
                'scoped_add'    => Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                    'actor' => $scoped, 'group_id' => 2, 'user_id' => 'u404',
                ])),
                'scoped_remove' => Fixture::type(fn() => $world['admin_ops']->removeGroupMember([
                    'actor' => $scoped, 'group_id' => 2, 'user_id' => 'u404',
                ])),
            ];
            return $world;
        })
    ->assert('all four are USER_NOT_FOUND', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()['types']))), CTGTestPredicates::equals(['USER_NOT_FOUND']))
    ->assert('four calls were made', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::hasCount(4))
    ;

$pipelines[] = CTGTest::init('Both operations by a caller holding no groups:update in either form — rejected, PERMISSION_DENIED, and NEITHER storage is read')
    ->stage('run both operations without the permission', function (CTGTestState $state) use ($gmWorld) {
            $world  = $gmWorld();
            $actor  = Fixture::actor(['permissions' => ['users:read', 'users:update', 'groups:read']]);
            $groupReads = $world['groups']->calls('findById');
            $userReads  = $world['users']->calls('findById');
            $world['add']    = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => $actor, 'group_id' => 1, 'user_id' => 'u1',
            ]));
            $world['remove'] = Fixture::type(fn() => $world['admin_ops']->removeGroupMember([
                'actor' => $actor, 'group_id' => 1, 'user_id' => 'u1',
            ]));
            $world['group_reads'] = $world['groups']->calls('findById') - $groupReads;
            $world['user_reads']  = $world['users']->calls('findById') - $userReads;
            return $world;
        })
    ->assert('add is refused', fn(CTGTestState $state) => $state->getSubject()['add'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('remove is refused', fn(CTGTestState $state) => $state->getSubject()['remove'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('group storage was never read', fn(CTGTestState $state) => $state->getSubject()['group_reads'], CTGTestPredicates::equals(0))
    ->assert('and neither was user storage', fn(CTGTestState $state) => $state->getSubject()['user_reads'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('Membership is subset-checked. weak_group_admin adds a user to a group conferring editor — rejected, PERMISSION_DENIED, and nothing is written. Adding a member grants them the group whole union.')
    ->stage('enrol into a group conferring more than the caller can move', function (CTGTestState $state) use ($gmWorld, $gmWeakGroupAdmin) {
            $world = $gmWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => $gmWeakGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The same caller REMOVES a user from that group — also rejected, PERMISSION_DENIED. Removal is guarded identically.')
    ->stage('unenrol from a group conferring more than the caller can move', function (CTGTestState $state) use ($gmWorld, $gmWeakGroupAdmin) {
            $world = $gmWorld([Fixture::userRecord(['group_ids' => [1]])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->removeGroupMember([
                'actor' => $gmWeakGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the membership survives', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([1]))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('group_admin performs both — both succeed')
    ->stage('enrol and unenrol as a caller who can move the group union', function (CTGTestState $state) use ($gmWorld, $gmGroupAdmin) {
            $world = $gmWorld();
            $world['added'] = $world['admin_ops']->addGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            $world['after_add'] = $world['users']->findById('u1')['group_ids'];
            $world['removed'] = $world['admin_ops']->removeGroupMember([
                'actor' => $gmGroupAdmin(), 'group_id' => 1, 'user_id' => 'u1',
            ]);
            return $world;
        })
    ->assert('the add reported member_added', fn(CTGTestState $state) => $state->getSubject()['added']['status'], CTGTestPredicates::equals('member_added'))
    ->assert('and the add took effect', fn(CTGTestState $state) => $state->getSubject()['after_add'], CTGTestPredicates::equals([1]))
    ->assert('the remove reported member_removed', fn(CTGTestState $state) => $state->getSubject()['removed']['status'], CTGTestPredicates::equals('member_removed'))
    ->assert('and the remove took effect', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Neither operation requires users:update: a caller holding groups:update and no users:* at all performs both successfully')
    ->stage('enrol and unenrol holding no users:* permission whatever', function (CTGTestState $state) use ($gmWorld) {
            $world = $gmWorld();
            $actor = Fixture::actor([
                'sub' => 'ga', 'permissions' => ['groups:update', 'posts:read', 'posts:write'],
            ]);
            $world['added'] = Fixture::type(fn() => $world['admin_ops']->addGroupMember([
                'actor' => $actor, 'group_id' => 1, 'user_id' => 'u1',
            ]));
            $world['after_add'] = $world['users']->findById('u1')['group_ids'];
            $world['removed'] = Fixture::type(fn() => $world['admin_ops']->removeGroupMember([
                'actor' => $actor, 'group_id' => 1, 'user_id' => 'u1',
            ]));
            return $world;
        })
    ->assert('the add succeeded', fn(CTGTestState $state) => $state->getSubject()['added'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the add took effect', fn(CTGTestState $state) => $state->getSubject()['after_add'], CTGTestPredicates::equals([1]))
    ->assert('the remove succeeded', fn(CTGTestState $state) => $state->getSubject()['removed'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the remove took effect', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ;

return $pipelines;

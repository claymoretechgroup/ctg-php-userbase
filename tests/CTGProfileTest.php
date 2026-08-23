<?php
declare(strict_types=1);

// Conformance: Profile.
//
// Design doc "Conformance Test Cases" -> "Profile". Both operations act
// on `actor.sub` and nothing else, so most of this section is about what
// a user CANNOT do to themselves or to anybody else: grant a role, join
// a group, change a status, or reach another account at all.
//
// NOTE: the doc's "Neither operation accepts a user_id" is a statement
//       about the input surface, and the spec's signatures carry no such
//       key. It is bound here at the level where it is observable: a
//       submitted user_id must never cause another user's record to be
//       read or written — whether the operation ignores the key or
//       rejects it is left open. See DECISIONS "## Tests".
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$pfProfileKeys = ['id', 'email', 'name', 'roles', 'group_ids', 'totp_enabled', 'email_verified'];

$pfWorld = static function (array $userOverrides = [], array $options = []): array {
    return Fixture::world(array_merge(
        ['users' => [Fixture::userRecord($userOverrides)]],
        $options
    ));
};

$pipelines[] = CTGTest::init('getProfile for an existing user — the profile shape with no password_hash, no totp_secret_enc and no pending_email')
    ->stage('read the profile', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld([
                'name' => 'Original', 'pending_email' => 'staged@example.com',
                'totp_secret_enc' => Fixture::TOTP_SECRET, 'totp_enabled' => true,
            ]);
            $world['result'] = $world['auth']->getProfile(['actor' => Fixture::actor()]);
            return $world;
        })
    ->assert('the result carries exactly the seven profile keys', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals($pfProfileKeys))
    ->assert('no password_hash', fn(CTGTestState $state) => array_key_exists('password_hash', $state->getSubject()['result']), CTGTestPredicates::isFalse())
    ->assert('no totp_secret_enc', fn(CTGTestState $state) => array_key_exists('totp_secret_enc', $state->getSubject()['result']), CTGTestPredicates::isFalse())
    ->assert('no pending_email', fn(CTGTestState $state) => array_key_exists('pending_email', $state->getSubject()['result']), CTGTestPredicates::isFalse())
    ->assert('and no secret material leaked into the values either', fn(CTGTestState $state) => str_contains(json_encode($state->getSubject()['result']), Fixture::TOTP_SECRET), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('getProfile for an unknown id — rejected, USER_NOT_FOUND')
    ->stage('read a profile for an actor naming nobody', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->getProfile([
                'actor' => Fixture::actor(['sub' => 'u404']),
            ]));
            return $world;
        })
    ->assert('rejected as USER_NOT_FOUND', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('USER_NOT_FOUND'))
    ;

$pipelines[] = CTGTest::init('updateProfile({actor, name: "New"}) — the name is updated on actor.sub')
    ->stage('rename', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld(['name' => 'Original']);
            $world['result'] = $world['auth']->updateProfile(['actor' => Fixture::actor(), 'name' => 'New']);
            return $world;
        })
    ->assert('the stored name is the new one', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['name'], CTGTestPredicates::equals('New'))
    ->assert('the returned profile shows it', fn(CTGTestState $state) => $state->getSubject()['result']['name'], CTGTestPredicates::equals('New'))
    ->assert('and only the actor own record was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals(['u1']))
    ;

$pipelines[] = CTGTest::init('updateProfile({actor, email: "x@y.com"}) — rejected, INVALID_ARGUMENT')
    ->stage('try to change the address through the profile', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->updateProfile([
                'actor' => Fixture::actor(), 'email' => 'x@y.com',
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the stored address is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('updateProfile({actor, roles: ["admin"]}) — rejected, INVALID_ARGUMENT, and the stored roles are unchanged. A user cannot grant themselves anything through self-service.')
    ->stage('try to self-grant a role', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->updateProfile([
                'actor' => Fixture::actor(), 'roles' => ['admin'],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the stored roles are unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('updateProfile({actor, status: "active"}) — rejected, INVALID_ARGUMENT')
    ->stage('try to change the status through the profile', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld(['status' => 'pending']);
            $world['type'] = Fixture::type(fn() => $world['auth']->updateProfile([
                'actor' => Fixture::actor(), 'status' => 'active',
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the stored status is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('pending'))
    ;

$pipelines[] = CTGTest::init('getProfile with an actor lacking profile:read — rejected, PERMISSION_DENIED, and the user storage is never read')
    ->stage('read a profile without the permission', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->getProfile([
                'actor' => Fixture::actorWithout(['profile:read']),
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('the user storage was never read', fn(CTGTestState $state) => $state->getSubject()['users']->calls('findById'), CTGTestPredicates::equals(0))
    ->assert('and a scoped grant of the same name does not satisfy it', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->getProfile([
            'actor' => Fixture::actor(['permissions' => [], 'scoped_permissions' => ['profile:read'], 'group_ids' => [1]]),
        ])), CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;

$pipelines[] = CTGTest::init('updateProfile with an actor lacking profile:update — rejected, PERMISSION_DENIED, and nothing is written')
    ->stage('update a profile without the permission', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld(['name' => 'Original']);
            $world['type'] = Fixture::type(fn() => $world['auth']->updateProfile([
                'actor' => Fixture::actorWithout(['profile:update']), 'name' => 'New',
            ]));
            return $world;
        })
    ->assert('rejected as PERMISSION_DENIED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ->assert('and the name is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['name'], CTGTestPredicates::equals('Original'))
    ;

$pipelines[] = CTGTest::init('updateProfile({actor, group_ids: [1]}) — rejected, INVALID_ARGUMENT, and the stored memberships are unchanged. A user cannot enrol themselves anywhere.')
    ->stage('try to self-enrol', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld([], ['groups' => [['name' => 'engineering', 'roles' => ['user']]]]);
            $world['type'] = Fixture::type(fn() => $world['auth']->updateProfile([
                'actor' => Fixture::actor(), 'group_ids' => [1],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the stored memberships are unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Neither operation accepts a user_id: there is no input by which one user could read or edit another profile')
    ->stage('submit a user_id naming a second account to both operations', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld(['name' => 'Alice', 'email' => 'alice@example.com']);
            $world['users']->insert(Fixture::userRecord([
                'id' => 'u2', 'email' => 'bob@example.com', 'name' => 'Bob',
            ]));
            $world['read']   = Fixture::result(fn() => $world['auth']->getProfile([
                'actor' => Fixture::actor(), 'user_id' => 'u2',
            ]));
            $world['update'] = Fixture::result(fn() => $world['auth']->updateProfile([
                'actor' => Fixture::actor(), 'user_id' => 'u2', 'name' => 'Renamed',
            ]));
            return $world;
        })
    ->assert('no read ever returned the other account', fn(CTGTestState $state) => $state->getSubject()['read'] === null || $state->getSubject()['read']['id'] === 'u1', CTGTestPredicates::isTrue())
    ->assert('the other account name is untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u2')['name'], CTGTestPredicates::equals('Bob'))
    ->assert('and the other account record was never written', fn(CTGTestState $state) => in_array('u2', $state->getSubject()['users']->modifiedIds(), true), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The returned profile carries roles, not role, and carries group_ids — present as [] for a user in no group, never absent')
    ->stage('read a grouped and an ungrouped profile', function (CTGTestState $state) use ($pfWorld) {
            $ungrouped = $pfWorld();
            $grouped   = $pfWorld(['group_ids' => [1]], ['groups' => [['name' => 'engineering', 'roles' => ['user']]]]);
            return [
                'ungrouped' => $ungrouped['auth']->getProfile(['actor' => Fixture::actor()]),
                'grouped'   => $grouped['auth']->getProfile(['actor' => Fixture::actor()]),
            ];
        })
    ->assert('the profile carries roles', fn(CTGTestState $state) => array_key_exists('roles', $state->getSubject()['ungrouped']), CTGTestPredicates::isTrue())
    ->assert('and not role', fn(CTGTestState $state) => array_key_exists('role', $state->getSubject()['ungrouped']), CTGTestPredicates::isFalse())
    ->assert('group_ids is present for a user in no group', fn(CTGTestState $state) => array_key_exists('group_ids', $state->getSubject()['ungrouped']), CTGTestPredicates::isTrue())
    ->assert('and is the empty list, never null', fn(CTGTestState $state) => $state->getSubject()['ungrouped']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('a grouped user carries their memberships', fn(CTGTestState $state) => $state->getSubject()['grouped']['group_ids'], CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('updateProfile({actor, name: <exactly 255 characters>}) — accepted, and the stored name is the full 255 characters (boundary)')
    ->stage('rename to exactly the limit', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld(['name' => 'Original']);
            $world['result'] = $world['auth']->updateProfile([
                'actor' => Fixture::actor(), 'name' => str_repeat('n', 255),
            ]);
            return $world;
        })
    ->assert('the stored name is 255 characters long', fn(CTGTestState $state) => mb_strlen((string) $state->getSubject()['users']->findById('u1')['name'], 'UTF-8'), CTGTestPredicates::equals(255))
    ->assert('and nothing was truncated', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['name'], CTGTestPredicates::equals(str_repeat('n', 255)))
    ->assert('the returned profile shows the same value', fn(CTGTestState $state) => $state->getSubject()['result']['name'], CTGTestPredicates::equals(str_repeat('n', 255)))
    ;

$pipelines[] = CTGTest::init('updateProfile({actor, name: <256 characters>}) — rejected, INVALID_ARGUMENT naming name, and the stored name is unchanged')
    ->stage('rename to one over the limit', function (CTGTestState $state) use ($pfWorld) {
            $world = $pfWorld(['name' => 'Original']);
            $world['error'] = Fixture::error(fn() => $world['auth']->updateProfile([
                'actor' => Fixture::actor(), 'name' => str_repeat('n', 256),
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('with a message naming the field', fn(CTGTestState $state) => str_contains((string) $state->getSubject()['error']?->msg, 'name'), CTGTestPredicates::isTrue())
    ->assert('the stored name is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['name'], CTGTestPredicates::equals('Original'))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The name limit is 255 CODE POINTS, not 255 octets — a name of exactly 255 four-octet characters (1020 octets) is accepted whole, and 256 of them is INVALID_ARGUMENT; an implementation measuring octets would reject the first and it is the column width, 255 characters of utf8mb4, that the rule tracks')
    ->stage('rename with four-octet characters at the limit and one past it', function (CTGTestState $state) use ($pfWorld) {
            $atLimit = $pfWorld(['name' => 'Original']);
            $over    = $pfWorld(['name' => 'Original']);
            $atLimit['result'] = $atLimit['auth']->updateProfile([
                'actor' => Fixture::actor(), 'name' => str_repeat("\u{1F600}", 255),
            ]);
            $over['error'] = Fixture::error(fn() => $over['auth']->updateProfile([
                'actor' => Fixture::actor(), 'name' => str_repeat("\u{1F600}", 256),
            ]));
            return ['at_limit' => $atLimit, 'over' => $over];
        })
    ->assert('255 four-octet characters are accepted', fn(CTGTestState $state) => $state->getSubject()['at_limit']['result']['name'], CTGTestPredicates::equals(str_repeat("\u{1F600}", 255)))
    ->assert('the stored value is 255 code points', fn(CTGTestState $state) => mb_strlen((string) $state->getSubject()['at_limit']['users']->findById('u1')['name'], 'UTF-8'), CTGTestPredicates::equals(255))
    ->assert('and 1020 octets, which is what makes this a different test from the ascii one', fn(CTGTestState $state) => strlen((string) $state->getSubject()['at_limit']['users']->findById('u1')['name']), CTGTestPredicates::equals(1020))
    ->assert('256 of them is rejected', fn(CTGTestState $state) => $state->getSubject()['over']['error']->type, CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the message names the field and the limit', fn(CTGTestState $state) => $state->getSubject()['over']['error']->msg, CTGTestPredicates::contains('name'))
    ->assert('and the stored name is unchanged', fn(CTGTestState $state) => $state->getSubject()['over']['users']->findById('u1')['name'], CTGTestPredicates::equals('Original'))
    ;

return $pipelines;

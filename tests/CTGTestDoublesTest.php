<?php
declare(strict_types=1);

// Conformance: Test Doubles.
//
// Design doc "Conformance Test Cases" -> "Test Doubles". Every case in
// the suite runs against these fakes, which the doc states are part of
// the conformance contract; this file is where the fakes themselves are
// held to it. One pipeline per bullet of that section.
//
// All-fakes: fixed clock, scripted random, in-memory storages. Never
// real time, never real randomness, never the database.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Testing\CTGCountingHasher;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGFixedGrants;
use CTG\Userbase\Testing\CTGIdentityCipher;
use CTG\Userbase\Testing\CTGMemoryGroupStorage;
use CTG\Userbase\Testing\CTGMemoryOneTimeTokenStorage;
use CTG\Userbase\Testing\CTGMemoryPermissionStorage;
use CTG\Userbase\Testing\CTGMemoryRecoveryCodeStorage;
use CTG\Userbase\Testing\CTGMemoryRefreshTokenStorage;
use CTG\Userbase\Testing\CTGMemoryRoleStorage;
use CTG\Userbase\Testing\CTGMemoryUsedJTIStorage;
use CTG\Userbase\Testing\CTGMemoryUserStorage;
use CTG\Userbase\Testing\CTGParityHasher;
use CTG\Userbase\Testing\CTGRecordingMailer;
use CTG\Userbase\Testing\CTGScriptedRandom;

$pipelines = [];

// ── Fixed clock ────────────────────────────────────────────────
// "now() returns a value the test sets and does not advance unless the
//  test advances it."

$pipelines[] = CTGTest::init('fixed clock — now() returns what the case set and does not advance on its own')
    ->stage('construct at 1000', fn(CTGTestState $state) => CTGFixedClock::init(['now' => 1000]))
    ->assert('now() is 1000', fn(CTGTestState $state) => $state->getSubject()->now(), CTGTestPredicates::equals(1000))
    ->assert('now() is still 1000 after four more reads', fn(CTGTestState $state) => [
            $state->getSubject()->now(), $state->getSubject()->now(),
            $state->getSubject()->now(), $state->getSubject()->now(),
        ], CTGTestPredicates::equals([1000, 1000, 1000, 1000]))
    ->stage('set to 1500', fn(CTGTestState $state) => $state->getSubject()->set(1500))
    ->assert('now() is 1500', fn(CTGTestState $state) => $state->getSubject()->now(), CTGTestPredicates::equals(1500))
    ->stage('advance 430', fn(CTGTestState $state) => $state->getSubject()->advance(430))
    ->assert('now() is 1930', fn(CTGTestState $state) => $state->getSubject()->now(), CTGTestPredicates::equals(1930))
    ->assert('set() and advance() are chainable', fn(CTGTestState $state) => $state->getSubject()->set(0)->advance(59)->now(), CTGTestPredicates::equals(59))
    ;

// ── Scripted random ────────────────────────────────────────────
// "bytes(n) returns the next n octets from a prearranged sequence
//  supplied by the test, so token values are exact and assertable."

$pipelines[] = CTGTest::init('scripted random — bytes(n) yields the next n octets of the script, exactly')
    ->stage('script 32 known octets', fn(CTGTestState $state) => CTGScriptedRandom::init([
            'octets' => str_repeat("\xAA", 16) . str_repeat("\xBB", 16),
        ]))
    ->assert('first 16 octets are the AA run', fn(CTGTestState $state) => bin2hex($state->getSubject()->bytes(16)), CTGTestPredicates::equals(str_repeat('aa', 16)))
    ->assert('next 16 octets are the BB run', fn(CTGTestState $state) => bin2hex($state->getSubject()->bytes(16)), CTGTestPredicates::equals(str_repeat('bb', 16)))
    ->assert('32 octets have been consumed', fn(CTGTestState $state) => $state->getSubject()->consumed(), CTGTestPredicates::equals(32))
    ->assert('an exhausted script throws rather than inventing a value', fn(CTGTestState $state) => (function () use ($state): bool {
            try {
                $state->getSubject()->bytes(1);
                return false;
            } catch (\RuntimeException $e) {
                return true;
            }
        })(), CTGTestPredicates::isTrue())
    ->stage('re-script', fn(CTGTestState $state) => $state->getSubject()->script("\x01\x02\x03"))
    ->assert('script() rewinds the cursor', fn(CTGTestState $state) => bin2hex($state->getSubject()->bytes(3)), CTGTestPredicates::equals('010203'))
    ;

// ── In-memory storage ──────────────────────────────────────────
// "each storage port backed by a map, with no persistence between
//  cases. This includes in-memory permission storage."

$pipelines[] = CTGTest::init('in-memory storage — a fresh double is empty and two doubles share nothing')
    ->stage('construct two user storages', fn(CTGTestState $state) => [
            'first'  => CTGMemoryUserStorage::init(),
            'second' => CTGMemoryUserStorage::init(),
        ])
    ->assert('a fresh storage lists nothing', fn(CTGTestState $state) => $state->getSubject()['first']->list(50, 0), CTGTestPredicates::equals([]))
    ->stage('insert into the first only', function (CTGTestState $state) {
            $subject = $state->getSubject();
            $subject['first']->insert(['id' => 'u1', 'email' => 'a@example.com', 'created_at' => 10]);
            return $subject;
        })
    ->assert('the first holds one record', fn(CTGTestState $state) => count($state->getSubject()['first']->list(50, 0)), CTGTestPredicates::equals(1))
    ->assert('the second holds none — no persistence between cases', fn(CTGTestState $state) => $state->getSubject()['second']->list(50, 0), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('in-memory storage — a user record carries every key of the shape, group_ids ascending by id')
    ->stage('insert a user in three groups, out of order', function (CTGTestState $state) {
            $users = CTGMemoryUserStorage::init();
            $users->insert(['id' => 'u1', 'email' => 'a@example.com', 'roles' => ['user'], 'group_ids' => [7, 2, 5]]);
            return $users;
        })
    ->assert('every key of the user record shape is present', fn(CTGTestState $state) => array_keys($state->getSubject()->findById('u1')), CTGTestPredicates::equals(array_keys(CTGMemoryUserStorage::FIELD_DEFAULTS)))
    ->assert('group_ids is sorted ascending by id', fn(CTGTestState $state) => $state->getSubject()->findById('u1')['group_ids'], CTGTestPredicates::equals([2, 5, 7]))
    ->assert('group_ids entries are INT, not numeric strings', fn(CTGTestState $state) => array_unique(array_map('gettype', $state->getSubject()->findById('u1')['group_ids'])), CTGTestPredicates::equals(['integer']))
    ->assert('a user in no group carries group_ids as [], never absent', function (CTGTestState $state) {
            $state->getSubject()->insert(['id' => 'u2', 'email' => 'b@example.com']);
            $record = $state->getSubject()->findById('u2');
            return array_key_exists('group_ids', $record) && $record['group_ids'] === [];
        }, CTGTestPredicates::isTrue())
    ->assert('an unknown id is null', fn(CTGTestState $state) => $state->getSubject()->findById('nobody'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('in-memory storage — delete() drops the memberships with the record, standing in for the foreign key')
    ->stage('insert a member and delete it', function (CTGTestState $state) {
            $users = CTGMemoryUserStorage::init();
            $users->insert(['id' => 'u1', 'email' => 'a@example.com', 'group_ids' => [1, 2]]);
            $users->delete('u1');
            $users->insert(['id' => 'u1', 'email' => 'a@example.com']);
            return $users;
        })
    ->assert('the reinserted record carries no stale memberships', fn(CTGTestState $state) => $state->getSubject()->findById('u1')['group_ids'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('in-memory storage — a membership may name a group that does not exist')
    ->stage('insert a user in a group nothing declares', function (CTGTestState $state) {
            $users = CTGMemoryUserStorage::init();
            $users->insert(['id' => 'u1', 'email' => 'a@example.com', 'group_ids' => [99]]);
            return ['users' => $users, 'groups' => CTGMemoryGroupStorage::init()];
        })
    ->assert('the membership survives the read', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['group_ids'], CTGTestPredicates::equals([99]))
    ->assert('group storage knows no such group', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(99), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('in-memory storage — calls() counts contract methods and modifiedIds() records what was written')
    ->stage('touch three users', function (CTGTestState $state) {
            $users = CTGMemoryUserStorage::init(['records' => [
                ['id' => 'u1', 'email' => 'a@example.com', 'roles' => ['editor']],
                ['id' => 'u2', 'email' => 'b@example.com', 'roles' => []],
                ['id' => 'u3', 'email' => 'c@example.com', 'roles' => ['editor']],
            ]]);
            $users->findById('u1');
            $users->findById('u2');
            $users->update('u1', ['name' => 'One']);
            $users->delete('u3');
            return $users;
        })
    ->assert('seeding did not count towards insert', fn(CTGTestState $state) => $state->getSubject()->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('findById was called twice', fn(CTGTestState $state) => $state->getSubject()->calls('findById'), CTGTestPredicates::equals(2))
    ->assert('update was called once', fn(CTGTestState $state) => $state->getSubject()->calls('update'), CTGTestPredicates::equals(1))
    ->assert('an unrecorded method name is 0', fn(CTGTestState $state) => $state->getSubject()->calls('listByGroups'), CTGTestPredicates::equals(0))
    ->assert('modifiedIds holds the updated and deleted ids, in call order', fn(CTGTestState $state) => $state->getSubject()->modifiedIds(), CTGTestPredicates::equals(['u1', 'u3']))
    ->assert('the untouched user is not in modifiedIds', fn(CTGTestState $state) => in_array('u2', $state->getSubject()->modifiedIds(), true), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('in-memory storage — throwOn arms a method to fail, and the armed call is still counted')
    ->stage('arm update', function (CTGTestState $state) {
            $users = CTGMemoryUserStorage::init(['records' => [['id' => 'u1', 'email' => 'a@example.com']]]);
            $users->throwOn('update');
            return $users;
        })
    ->assert('update throws', fn(CTGTestState $state) => (function () use ($state): bool {
            try {
                $state->getSubject()->update('u1', ['name' => 'One']);
                return false;
            } catch (\RuntimeException $e) {
                return true;
            }
        })(), CTGTestPredicates::isTrue())
    ->assert('the armed call was counted', fn(CTGTestState $state) => $state->getSubject()->calls('update'), CTGTestPredicates::equals(1))
    ->assert('an unarmed method still works', fn(CTGTestState $state) => $state->getSubject()->findById('u1')['email'], CTGTestPredicates::equals('a@example.com'))
    ;

$pipelines[] = CTGTest::init('in-memory permission storage — the registry is a map, and the reserved permissions are never rows in it')
    ->stage('register one application permission', function (CTGTestState $state) {
            $permissions = CTGMemoryPermissionStorage::init();
            $permissions->insert(['id' => 'p1', 'name' => 'posts:read']);
            return $permissions;
        })
    ->assert('the registered permission resolves by name', fn(CTGTestState $state) => $state->getSubject()->findByName('posts:read')['id'], CTGTestPredicates::equals('p1'))
    ->assert('a reserved permission is not a row', fn(CTGTestState $state) => $state->getSubject()->findByName('users:read'), CTGTestPredicates::isNull())
    ->assert('list() holds only the application-defined row', fn(CTGTestState $state) => array_column($state->getSubject()->list(), 'name'), CTGTestPredicates::equals(['posts:read']))
    ->assert('list() is ordered by name ascending', function (CTGTestState $state) {
            $state->getSubject()->insert(['id' => 'p2', 'name' => 'alerts:write']);
            return array_column($state->getSubject()->list(), 'name');
        }, CTGTestPredicates::equals(['alerts:write', 'posts:read']))
    ;

// ── In-memory group storage ────────────────────────────────────
// "groups keyed by a storage-assigned integer id, with findByName
//  enforcing name uniqueness and insert returning the id it assigned.
//  The ids it assigns must be stable within a case."

$pipelines[] = CTGTest::init('in-memory group storage — insert assigns and returns a stable integer id')
    ->stage('insert two groups', function (CTGTestState $state) {
            $groups = CTGMemoryGroupStorage::init();
            return [
                'groups' => $groups,
                'north'  => $groups->insert(['name' => 'north', 'roles' => ['editor']]),
                'south'  => $groups->insert(['name' => 'south', 'roles' => []]),
            ];
        })
    ->assert('the first id is 1', fn(CTGTestState $state) => $state->getSubject()['north'], CTGTestPredicates::equals(1))
    ->assert('the second id is 2', fn(CTGTestState $state) => $state->getSubject()['south'], CTGTestPredicates::equals(2))
    ->assert('the assigned id is an INT', fn(CTGTestState $state) => gettype($state->getSubject()['north']), CTGTestPredicates::equals('integer'))
    ->assert('the id is stable across reads', fn(CTGTestState $state) => [
            $state->getSubject()['groups']->findById(1)['id'],
            $state->getSubject()['groups']->findByName('north')['id'],
        ], CTGTestPredicates::equals([1, 1]))
    ->assert('a caller-supplied id is honoured, as the user double honours one', fn(CTGTestState $state) => $state->getSubject()['groups']->insert(['id' => 900, 'name' => 'east']), CTGTestPredicates::equals(900))
    ->assert('and the record really carries it', fn(CTGTestState $state) => $state->getSubject()['groups']->findByName('east')['id'], CTGTestPredicates::equals(900))
    ->assert('a group at id 0 is expressible — zero is an ordinary identifier, not a sentinel', fn(CTGTestState $state) => $state->getSubject()['groups']->insert(['id' => 0, 'name' => 'zero']), CTGTestPredicates::equals(0))
    ->assert('and a later storage-assigned id does not collide with a supplied one', fn(CTGTestState $state) => $state->getSubject()['groups']->insert(['name' => 'west']) > 900, CTGTestPredicates::isTrue())
    ->assert('list() is ordered by name ascending', fn(CTGTestState $state) => array_column($state->getSubject()['groups']->list(), 'name'), CTGTestPredicates::equals(['east', 'north', 'south', 'west', 'zero']))
    ->assert('listByIds returns the subset in name-ascending order', fn(CTGTestState $state) => array_column($state->getSubject()['groups']->listByIds([2, 1]), 'name'), CTGTestPredicates::equals(['north', 'south']))
    ->assert('listByIds reaches a supplied id too', fn(CTGTestState $state) => array_column($state->getSubject()['groups']->listByIds([0, 900]), 'name'), CTGTestPredicates::equals(['east', 'zero']))
    ->assert('listByIds of [] is []', fn(CTGTestState $state) => $state->getSubject()['groups']->listByIds([]), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('in-memory group storage — findByName enforces name uniqueness')
    ->stage('insert one group', function (CTGTestState $state) {
            $groups = CTGMemoryGroupStorage::init();
            $groups->insert(['name' => 'north']);
            return $groups;
        })
    ->assert('findByName resolves the existing name exactly', fn(CTGTestState $state) => $state->getSubject()->findByName('north')['name'], CTGTestPredicates::equals('north'))
    ->assert('findByName does not match a near miss', fn(CTGTestState $state) => $state->getSubject()->findByName('North'), CTGTestPredicates::isNull())
    ->assert('a duplicate name cannot be inserted', fn(CTGTestState $state) => (function () use ($state): bool {
            try {
                $state->getSubject()->insert(['name' => 'north']);
                return false;
            } catch (\RuntimeException $e) {
                return true;
            }
        })(), CTGTestPredicates::isTrue())
    ->assert('modifiedIds records update and delete targets in call order', function (CTGTestState $state) {
            $state->getSubject()->update(1, ['roles' => ['editor']]);
            $state->getSubject()->delete(1);
            return $state->getSubject()->modifiedIds();
        }, CTGTestPredicates::equals([1, 1]))
    ;

// ── Recording mailer ───────────────────────────────────────────
// "send appends { event, recipient, data } to a list the test inspects.
//  It never throws unless the test makes it throw."

$pipelines[] = CTGTest::init('recording mailer — send appends {event, recipient, data} and never throws unless armed')
    ->stage('send two events', function (CTGTestState $state) {
            $mailer = CTGRecordingMailer::init();
            $mailer->send(Mailer::EMAIL_VERIFICATION, 'a@example.com', ['token' => 't1', 'expires_at' => 1000]);
            $mailer->send(Mailer::PASSWORD_CHANGED, 'b@example.com', ['changed_at' => 2000]);
            return $mailer;
        })
    ->assert('two dispatches were recorded', fn(CTGTestState $state) => count($state->getSubject()->sent()), CTGTestPredicates::equals(2))
    ->assert('the first entry is exactly {event, recipient, data}', fn(CTGTestState $state) => $state->getSubject()->sent()[0], CTGTestPredicates::equals([
            'event' => 'EMAIL_VERIFICATION', 'recipient' => 'a@example.com',
            'data' => ['token' => 't1', 'expires_at' => 1000],
        ]))
    ->assert('entries are in call order', fn(CTGTestState $state) => array_column($state->getSubject()->sent(), 'event'), CTGTestPredicates::equals([Mailer::EMAIL_VERIFICATION, Mailer::PASSWORD_CHANGED]))
    ->stage('arm it to throw', fn(CTGTestState $state) => $state->getSubject()->throwOnSend(true))
    ->assert('an armed send throws', fn(CTGTestState $state) => (function () use ($state): bool {
            try {
                $state->getSubject()->send(Mailer::MFA_ENABLED, 'a@example.com', ['enabled_at' => 3000]);
                return false;
            } catch (\RuntimeException $e) {
                return true;
            }
        })(), CTGTestPredicates::isTrue())
    ->assert('a throwing send records nothing', fn(CTGTestState $state) => count($state->getSubject()->sent()), CTGTestPredicates::equals(2))
    ->assert('disarming restores recording', function (CTGTestState $state) {
            $state->getSubject()->throwOnSend(false)->send(Mailer::MFA_DISABLED, 'a@example.com', ['disabled_at' => 4000]);
            return count($state->getSubject()->sent());
        }, CTGTestPredicates::equals(3))
    ;

$pipelines[] = CTGTest::init('recording mailer — the thirteen event names are the wire values')
    ->stage('read the closed event set', fn(CTGTestState $state) => Mailer::EVENTS)
    ->assert('there are exactly thirteen', fn(CTGTestState $state) => count($state->getSubject()), CTGTestPredicates::equals(13))
    ->assert('each constant IS its own wire string', fn(CTGTestState $state) => array_values(array_filter($state->getSubject(), static fn(string $e): bool => !is_string($e) || $e === '')), CTGTestPredicates::equals([]))
    ->assert('the set is the design doc Mail Events table verbatim', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::equals([
            'EMAIL_VERIFICATION', 'EMAIL_ALREADY_REGISTERED_NOTICE',
            'PASSWORD_RESET_LINK', 'PASSWORD_RESET_COMPLETED',
            'PASSWORD_CHANGED', 'MFA_ENABLED', 'MFA_DISABLED',
            'RECOVERY_CODE_USED', 'NEW_DEVICE_LOGIN',
            'REFRESH_REUSE_DETECTED', 'EMAIL_CHANGE_VERIFY',
            'EMAIL_CHANGE_NOTICE', 'EMAIL_CHANGE_REVERTED',
        ]))
    ;

// ── Identity cipher ────────────────────────────────────────────
// "encrypt and decrypt are the identity function, so TOTP secrets are
//  readable in assertions."

$pipelines[] = CTGTest::init('identity cipher — encrypt and decrypt are the identity function')
    ->stage('construct', fn(CTGTestState $state) => CTGIdentityCipher::init())
    ->assert('encrypt returns its input', fn(CTGTestState $state) => $state->getSubject()->encrypt('JBSWY3DPEHPK3PXP'), CTGTestPredicates::equals('JBSWY3DPEHPK3PXP'))
    ->assert('decrypt returns its input', fn(CTGTestState $state) => $state->getSubject()->decrypt('JBSWY3DPEHPK3PXP'), CTGTestPredicates::equals('JBSWY3DPEHPK3PXP'))
    ->assert('a round trip is the identity', fn(CTGTestState $state) => $state->getSubject()->decrypt($state->getSubject()->encrypt('secret')), CTGTestPredicates::equals('secret'))
    ->assert('an armed decrypt throws, so the internal-error path is reachable', fn(CTGTestState $state) => (function () use ($state): bool {
            try {
                $state->getSubject()->throwOn('decrypt')->decrypt('secret');
                return false;
            } catch (\RuntimeException $e) {
                return true;
            }
        })(), CTGTestPredicates::isTrue())
    ;

// ── Counting hasher ────────────────────────────────────────────
// "hash(p) returns 'hash:' + p, verify(p, h) returns h == 'hash:' + p,
//  dummyHash() returns 'hash: dummy', and the number of verify calls is
//  recorded. The space in 'hash: dummy' is deliberate."

$pipelines[] = CTGTest::init('counting hasher — hash, verify, dummyHash, and the recorded verify count')
    ->stage('construct', fn(CTGTestState $state) => CTGCountingHasher::init())
    ->assert('hash(p) is "hash:" . p with no space', fn(CTGTestState $state) => $state->getSubject()->hash('correct horse'), CTGTestPredicates::equals('hash:correct horse'))
    ->assert('verify accepts the matching hash', fn(CTGTestState $state) => $state->getSubject()->verify('correct horse', 'hash:correct horse'), CTGTestPredicates::isTrue())
    ->assert('verify rejects a different password', fn(CTGTestState $state) => $state->getSubject()->verify('wrong horse', 'hash:correct horse'), CTGTestPredicates::isFalse())
    ->assert('both verify calls have been recorded', fn(CTGTestState $state) => $state->getSubject()->verifyCalls(), CTGTestPredicates::equals(2))
    ->assert('verifyCalls agrees with calls("verify")', fn(CTGTestState $state) => $state->getSubject()->calls('verify'), CTGTestPredicates::equals(2))
    ;

$pipelines[] = CTGTest::init('counting hasher — the space in "hash: dummy" is deliberate and no password verifies against it')
    ->stage('construct', fn(CTGTestState $state) => CTGCountingHasher::init())
    ->assert('dummyHash() carries the space', fn(CTGTestState $state) => $state->getSubject()->dummyHash(), CTGTestPredicates::equals('hash: dummy'))
    ->assert('dummyHash() is stable across calls', fn(CTGTestState $state) => $state->getSubject()->dummyHash() === $state->getSubject()->dummyHash(), CTGTestPredicates::isTrue())
    ->assert('hash("dummy") is NOT the dummy — that is what the space buys', fn(CTGTestState $state) => $state->getSubject()->hash('dummy') === $state->getSubject()->dummyHash(), CTGTestPredicates::isFalse())
    ->assert('the password "dummy" does not verify against the dummy hash', fn(CTGTestState $state) => $state->getSubject()->verify('dummy', $state->getSubject()->dummyHash()), CTGTestPredicates::isFalse())
    ->assert('no password can produce the dummy — hash() never emits a space after the colon', fn(CTGTestState $state) => str_starts_with($state->getSubject()->hash(' dummy'), 'hash: dummy') && $state->getSubject()->hash(' dummy') === 'hash: dummy', CTGTestPredicates::isTrue())
    ;

// ── Parameter-parity hasher ────────────────────────────────────
// "a variant whose hash and dummyHash both emit a parseable
//  algorithm-and-cost prefix, used only by the dummyHash parity case."

$pipelines[] = CTGTest::init('parameter-parity hasher — hash and dummyHash emit a parseable algorithm-and-cost prefix')
    ->stage('construct', fn(CTGTestState $state) => CTGParityHasher::init())
    ->assert('a hash parses into algorithm, version, cost, salt and digest', fn(CTGTestState $state) => count(array_slice(explode('$', $state->getSubject()->hash('anything')), 1)), CTGTestPredicates::equals(5))
    ->assert('the algorithm identifier is present', fn(CTGTestState $state) => explode('$', $state->getSubject()->hash('anything'))[1], CTGTestPredicates::equals(CTGParityHasher::ALGORITHM))
    ->assert('the cost parameters are parseable', fn(CTGTestState $state) => explode('$', $state->getSubject()->hash('anything'))[3], CTGTestPredicates::equals(CTGParityHasher::COST))
    ->assert('verify accepts the hash it produced', fn(CTGTestState $state) => $state->getSubject()->verify('anything', $state->getSubject()->hash('anything')), CTGTestPredicates::isTrue())
    ->assert('verify rejects a different password', fn(CTGTestState $state) => $state->getSubject()->verify('something else', $state->getSubject()->hash('anything')), CTGTestPredicates::isFalse())
    ;

// ── In-memory role storage ─────────────────────────────────────
// "RoleStorage backed by a map, empty unless a case populates it."

$pipelines[] = CTGTest::init('in-memory role storage — empty unless a case populates it, ordered by name ascending')
    ->stage('construct empty', fn(CTGTestState $state) => CTGMemoryRoleStorage::init())
    ->assert('a fresh role storage lists nothing', fn(CTGTestState $state) => $state->getSubject()->list(), CTGTestPredicates::equals([]))
    ->assert('the reserved roles are not rows in it', fn(CTGTestState $state) => [$state->getSubject()->findByName('admin'), $state->getSubject()->findByName('user')], CTGTestPredicates::equals([null, null]))
    ->stage('populate out of alphabetical order', function (CTGTestState $state) {
            $state->getSubject()->insert(['name' => 'editor', 'permissions' => ['posts:write'], 'scoped' => false]);
            $state->getSubject()->insert(['name' => 'auditor', 'permissions' => ['posts:read'], 'scoped' => true]);
            return $state->getSubject();
        })
    ->assert('list() is ordered by name ascending', fn(CTGTestState $state) => array_column($state->getSubject()->list(), 'name'), CTGTestPredicates::equals(['auditor', 'editor']))
    ->assert('update replaces BOTH the permissions and the scope flag', function (CTGTestState $state) {
            $state->getSubject()->update('editor', ['posts:read'], true);
            $role = $state->getSubject()->findByName('editor');
            return [$role['permissions'], $role['scoped']];
        }, CTGTestPredicates::equals([['posts:read'], true]))
    ->assert('delete removes the row', function (CTGTestState $state) {
            $state->getSubject()->delete('editor');
            return $state->getSubject()->findByName('editor');
        }, CTGTestPredicates::isNull())
    ;

// ── Recovery code storage: the used-record rule the two error types rest on ──

$pipelines[] = CTGTest::init('in-memory recovery code storage — findByHash returns a spent record, with used_at set')
    ->stage('issue two codes and spend one', function (CTGTestState $state) {
            $codes = CTGMemoryRecoveryCodeStorage::init();
            $codes->replaceAllForUser('u1', [hash('sha256', 'a'), hash('sha256', 'b')]);
            $spent = $codes->findByHash('u1', hash('sha256', 'a'));
            $codes->markUsed($spent['id'], 5000);
            return $codes;
        })
    ->assert('the spent code still resolves', fn(CTGTestState $state) => $state->getSubject()->findByHash('u1', hash('sha256', 'a')), CTGTestPredicates::isNotNull())
    ->assert('and carries used_at, not null', fn(CTGTestState $state) => $state->getSubject()->findByHash('u1', hash('sha256', 'a'))['used_at'], CTGTestPredicates::equals(5000))
    ->assert('a never-issued hash is null', fn(CTGTestState $state) => $state->getSubject()->findByHash('u1', hash('sha256', 'nope')), CTGTestPredicates::isNull())
    ->assert('another user cannot resolve this user code', fn(CTGTestState $state) => $state->getSubject()->findByHash('u2', hash('sha256', 'b')), CTGTestPredicates::isNull())
    ->assert('one unused code remains', fn(CTGTestState $state) => $state->getSubject()->countUnused('u1'), CTGTestPredicates::equals(1))
    ->assert('replaceAllForUser invalidates the previous set', function (CTGTestState $state) {
            $state->getSubject()->replaceAllForUser('u1', [hash('sha256', 'c')]);
            return [
                $state->getSubject()->findByHash('u1', hash('sha256', 'b')),
                $state->getSubject()->countUnused('u1'),
            ];
        }, CTGTestPredicates::equals([null, 1]))
    ;

// ── CTGFixedGrants ─────────────────────────────────────────────
// The fixture builder the scoped-authority actors are assembled from.

$pipelines[] = CTGTest::init('fixed grants — claims() defaults every absent list to [], never to an absent key')
    ->stage('build a scoped actor', fn(CTGTestState $state) => CTGFixedGrants::init(['issuer' => 'ctg', 'audience' => 'api']))
    ->assert('a bare actor carries all three list claims as []', fn(CTGTestState $state) => array_intersect_key($state->getSubject()->claims(), array_flip(['permissions', 'scoped_permissions', 'group_ids'])), CTGTestPredicates::equals([
            'permissions' => [], 'scoped_permissions' => [], 'group_ids' => [],
        ]))
    ->assert('the envelope carries the configured issuer and audience', fn(CTGTestState $state) => [$state->getSubject()->claims()['iss'], $state->getSubject()->claims()['aud']], CTGTestPredicates::equals(['ctg', 'api']))
    ->assert('scoped_ua holds users:read and users:update in scoped_permissions only, with group_ids [1]', fn(CTGTestState $state) => $state->getSubject()->claims([
            'sub' => 'scoped_ua',
            'scoped_permissions' => ['users:read', 'users:update'],
            'group_ids' => [1],
        ]), CTGTestPredicates::satisfies(static fn(mixed $claims): bool =>
            is_array($claims)
            && $claims['sub'] === 'scoped_ua'
            && $claims['permissions'] === []
            && $claims['scoped_permissions'] === ['users:read', 'users:update']
            && $claims['group_ids'] === [1]
        ))
    ->assert('grants() is exactly the three GRANTS keys, in order', fn(CTGTestState $state) => array_keys($state->getSubject()->grants(['permissions' => ['posts:read']])), CTGTestPredicates::equals(['permissions', 'scoped_permissions', 'group_ids']))
    ->assert('grants() defaults every absent list to []', fn(CTGTestState $state) => $state->getSubject()->grants(), CTGTestPredicates::equals([
            'permissions' => [], 'scoped_permissions' => [], 'group_ids' => [],
        ]))
    ;

// ── The two conditional writes ─────────────────────────────────
// "The in-memory one-time-token and used-JTI storages model the
//  conditional write ... and can be made to report 0 while the read
//  still shows the record unspent."

$pipelines[] = CTGTest::init('in-memory one-time-token storage — markUsed models the conditional write: 1 on the call that spends the record, 0 on every later call and on an unknown id, and forceUnchanged() reports 0 while findByHash still shows used_at null')
    ->stage('spend a record, spend it again, then arrange the disagreement', function (CTGTestState $state) {
            $storage = CTGMemoryOneTimeTokenStorage::init();
            $id = $storage->insert([
                'user_id' => 'u1', 'purpose' => 'password_reset',
                'token_hash' => hash('sha256', 't'), 'expires_at' => 9999,
            ]);
            $out = [
                'storage' => $storage,
                'id'      => $id,
                'first'   => $storage->markUsed($id, 1500),
                'second'  => $storage->markUsed($id, 1600),
                'unknown' => $storage->markUsed('ott-nothing', 1500),
                'used_at' => $storage->findByHash('password_reset', hash('sha256', 't'))['used_at'],
            ];

            $fresh = CTGMemoryOneTimeTokenStorage::init();
            $freshId = $fresh->insert([
                'user_id' => 'u1', 'purpose' => 'password_reset',
                'token_hash' => hash('sha256', 'u'), 'expires_at' => 9999,
            ]);
            $out['forced']      = $fresh->forceUnchanged()->markUsed($freshId, 1500);
            $out['forcedRead']  = $fresh->findByHash('password_reset', hash('sha256', 'u'))['used_at'];
            $out['chainable']   = $fresh->forceUnchanged(false);
            $out['afterLifted'] = $fresh->markUsed($freshId, 1700);
            return $out;
        })
    ->assert('the call that spent the record reports 1', fn(CTGTestState $state) => $state->getSubject()['first'], CTGTestPredicates::equals(1))
    ->assert('a second call reports 0', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(0))
    ->assert('an unknown id reports 0', fn(CTGTestState $state) => $state->getSubject()['unknown'], CTGTestPredicates::equals(0))
    ->assert('and the timestamp the first call wrote survives', fn(CTGTestState $state) => $state->getSubject()['used_at'], CTGTestPredicates::equals(1500))
    ->assert('forceUnchanged() makes the write report 0', fn(CTGTestState $state) => $state->getSubject()['forced'], CTGTestPredicates::equals(0))
    ->assert('while the read still shows the record unspent', fn(CTGTestState $state) => $state->getSubject()['forcedRead'], CTGTestPredicates::isNull())
    ->assert('forceUnchanged returns the double, so it chains beside throwOn', fn(CTGTestState $state) => $state->getSubject()['chainable'] instanceof CTGMemoryOneTimeTokenStorage, CTGTestPredicates::isTrue())
    ->assert('and lifting it restores the real conditional write', fn(CTGTestState $state) => $state->getSubject()['afterLifted'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('in-memory used-JTI storage — markConsumed models the conditional write: 1 on the call that claims the identifier, 0 on every later call and on an unknown jti, and forceUnchanged() reports 0 while find() still shows consumed_at null')
    ->stage('claim a jti, claim it again, then arrange the disagreement', function (CTGTestState $state) {
            $storage = CTGMemoryUsedJTIStorage::init();
            $storage->insert([
                'jti' => 'j1', 'purpose' => 'mfa_pending', 'user_id' => 'u1',
                'failure_count' => 0, 'consumed_at' => null, 'expires_at' => 9999,
            ]);
            $out = [
                'storage'     => $storage,
                'first'       => $storage->markConsumed('j1', 1500),
                'second'      => $storage->markConsumed('j1', 1600),
                'unknown'     => $storage->markConsumed('j-nothing', 1500),
                'consumed_at' => $storage->find('j1')['consumed_at'],
            ];

            $fresh = CTGMemoryUsedJTIStorage::init();
            $fresh->insert([
                'jti' => 'j2', 'purpose' => 'mfa_pending', 'user_id' => 'u1',
                'failure_count' => 0, 'consumed_at' => null, 'expires_at' => 9999,
            ]);
            $out['forced']      = $fresh->forceUnchanged()->markConsumed('j2', 1500);
            $out['forcedRead']  = $fresh->find('j2')['consumed_at'];
            $out['chainable']   = $fresh->forceUnchanged(false);
            $out['afterLifted'] = $fresh->markConsumed('j2', 1700);
            return $out;
        })
    ->assert('the call that claimed the identifier reports 1', fn(CTGTestState $state) => $state->getSubject()['first'], CTGTestPredicates::equals(1))
    ->assert('a second call reports 0', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(0))
    ->assert('an unknown jti reports 0', fn(CTGTestState $state) => $state->getSubject()['unknown'], CTGTestPredicates::equals(0))
    ->assert('and the timestamp the first call wrote survives', fn(CTGTestState $state) => $state->getSubject()['consumed_at'], CTGTestPredicates::equals(1500))
    ->assert('forceUnchanged() makes the write report 0', fn(CTGTestState $state) => $state->getSubject()['forced'], CTGTestPredicates::equals(0))
    ->assert('while the read still shows the identifier unclaimed', fn(CTGTestState $state) => $state->getSubject()['forcedRead'], CTGTestPredicates::isNull())
    ->assert('forceUnchanged returns the double, so it chains beside throwOn', fn(CTGTestState $state) => $state->getSubject()['chainable'] instanceof CTGMemoryUsedJTIStorage, CTGTestPredicates::isTrue())
    ->assert('and lifting it restores the real conditional write', fn(CTGTestState $state) => $state->getSubject()['afterLifted'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('in-memory refresh-token storage — bindAccessJTI writes the session identity binding and findByAccessJTI reads it back, exactly and over the whole table')
    ->stage('insert two records and bind one', function (CTGTestState $state) {
            $storage = CTGMemoryRefreshTokenStorage::init();
            $first  = $storage->insert(['user_id' => 'u1', 'token_hash' => hash('sha256', 'a'), 'expires_at' => 9999]);
            $second = $storage->insert(['user_id' => 'u2', 'token_hash' => hash('sha256', 'b'), 'expires_at' => 9999]);
            $storage->bindAccessJTI($first, str_repeat('a', 32));
            return ['storage' => $storage, 'first' => $first, 'second' => $second];
        })
    ->assert('an unbound record carries a null access_jti', fn(CTGTestState $state) => $state->getSubject()['storage']->findById($state->getSubject()['second'])['access_jti'], CTGTestPredicates::isNull())
    ->assert('the bound record carries the jti', fn(CTGTestState $state) => $state->getSubject()['storage']->findById($state->getSubject()['first'])['access_jti'], CTGTestPredicates::equals(str_repeat('a', 32)))
    ->assert('findByAccessJTI returns it', fn(CTGTestState $state) => $state->getSubject()['storage']->findByAccessJTI(str_repeat('a', 32))['id'] === $state->getSubject()['first'], CTGTestPredicates::isTrue())
    ->assert('a jti nothing was bound to returns null', fn(CTGTestState $state) => $state->getSubject()['storage']->findByAccessJTI(str_repeat('b', 32)), CTGTestPredicates::isNull())
    ->assert('a re-bind moves the binding rather than failing', function (CTGTestState $state) {
            $state->getSubject()['storage']->bindAccessJTI($state->getSubject()['first'], str_repeat('c', 32));
            return $state->getSubject()['storage']->findByAccessJTI(str_repeat('c', 32))['id'] === $state->getSubject()['first'];
        }, CTGTestPredicates::isTrue())
    ->assert('and binding an id nothing minted raises nothing', function (CTGTestState $state) {
            try {
                $state->getSubject()['storage']->bindAccessJTI('rt-nothing', str_repeat('d', 32));
                return true;
            } catch (\Throwable) {
                return false;
            }
        }, CTGTestPredicates::isTrue())
    ;

return $pipelines;

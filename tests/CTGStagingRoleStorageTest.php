<?php
declare(strict_types=1);

// Staging: CTGMySQLRoleStorage against real MySQL.
//
// `roles` is keyed by name, so uniqueness is the primary key rather than
// a secondary index and a duplicate insert is a storage-level refusal
// rather than an operation-level one. The two things worth proving on a
// real column are the JSON permission list (a PHP list, in order) and
// `scoped` (TINYINT(1) in, `bool` out — a storage returning 0/1 makes
// mayGrant's bool parameter a TypeError under strict_types).

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

// The role record shape, in Data Shapes key order
$rsKeys = ['name', 'permissions', 'scoped', 'created_at', 'updated_at'];

$pipelines[] = CTGStagingTest::init('insert then findByName returns the record with every Data Shapes key, the permission list in written order, and scoped as a PHP bool')
    ->stage('insert a scoped role and read it back', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:write', 'posts:read'], true));
            $world['record'] = $world['roles']->findByName('editor');
            return $world;
        })
    ->assert('the record carries the five keys in Data Shapes order', fn(CTGTestState $state) => array_keys($state->getSubject()['record']), CTGTestPredicates::equals($rsKeys))
    ->assert('the name round-trips', fn(CTGTestState $state) => $state->getSubject()['record']['name'], CTGTestPredicates::equals('editor'))
    ->assert('the permission list keeps its written order', fn(CTGTestState $state) => $state->getSubject()['record']['permissions'], CTGTestPredicates::equals(['posts:write', 'posts:read']))
    ->assert('and is sequentially keyed', fn(CTGTestState $state) => array_keys($state->getSubject()['record']['permissions']), CTGTestPredicates::equals([0, 1]))
    ->assert('scoped is a bool, not TINYINT 1', fn(CTGTestState $state) => $state->getSubject()['record']['scoped'], CTGTestPredicates::isTrue())
    ->assert('and the timestamps are ints', fn(CTGTestState $state) => $state->getSubject()['record']['created_at'], CTGTestPredicates::isType('integer'))
    ;

$pipelines[] = CTGStagingTest::init('an unscoped role reads back scoped: false, and an empty permission list reads back [] rather than null')
    ->stage('insert an unscoped role with no permissions', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('bare', [], false));
            $world['record'] = $world['roles']->findByName('bare');
            return $world;
        })
    ->assert('scoped is false, not 0', fn(CTGTestState $state) => $state->getSubject()['record']['scoped'], CTGTestPredicates::isFalse())
    ->assert('and the permission list is []', fn(CTGTestState $state) => $state->getSubject()['record']['permissions'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGStagingTest::init('findByName returns null for a name that is not stored, and matches exactly — a differently-cased name is a different name under the binary collation')
    ->stage('look up an absent name and a recased one', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:read'], false));
            $world['absent'] = $world['roles']->findByName('auditor');
            $world['cased']  = $world['roles']->findByName('Editor');
            return $world;
        })
    ->assert('an absent name is null', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::isNull())
    ->assert('and a recased name is null too', fn(CTGTestState $state) => $state->getSubject()['cased'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('the name is the primary key: a second insert under the same name is refused, the failure reaches the caller as CTGDBError, and the first record is unchanged')
    ->stage('insert the same role name twice', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:read'], false));
            $world['second'] = Staging::threw(fn() => $world['roles']->insert(
                Staging::roleRecord('editor', ['posts:write'], true)
            ));
            $world['record'] = $world['roles']->findByName('editor');
            $world['count']  = Staging::scalar('SELECT COUNT(*) FROM roles');
            return $world;
        })
    ->assert('the second insert threw CTGDBError', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ->assert('one row survives', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ->assert('with the first insert\'s permissions', fn(CTGTestState $state) => $state->getSubject()['record']['permissions'], CTGTestPredicates::equals(['posts:read']))
    ->assert('and the first insert\'s scope', fn(CTGTestState $state) => $state->getSubject()['record']['scoped'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGStagingTest::init('list returns every role ordered by name ascending, and [] when there are none')
    ->stage('list an empty table, then three roles', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['empty'] = $world['roles']->list();
            foreach (['zebra', 'alpha', 'middle'] as $name) {
                $world['roles']->insert(Staging::roleRecord($name, ['posts:read'], false));
            }
            $world['listing'] = $world['roles']->list();
            return $world;
        })
    ->assert('an empty table lists []', fn(CTGTestState $state) => $state->getSubject()['empty'], CTGTestPredicates::equals([]))
    ->assert('and three roles come back name-ascending', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'name'), CTGTestPredicates::equals(['alpha', 'middle', 'zebra']))
    ->assert('each one fully shaped', fn(CTGTestState $state) => array_keys($state->getSubject()['listing'][0]), CTGTestPredicates::equals($rsKeys))
    ;

$pipelines[] = CTGStagingTest::init('update replaces BOTH the permission list and the scope flag — a role\'s authority is the pair, and there is no operation that moves one without the other')
    ->stage('update a scoped role to an unscoped one with different permissions', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:write', 'posts:read'], true));
            $world['roles']->update('editor', ['posts:publish'], false);
            $world['record'] = $world['roles']->findByName('editor');
            return $world;
        })
    ->assert('the permission list was replaced, not merged', fn(CTGTestState $state) => $state->getSubject()['record']['permissions'], CTGTestPredicates::equals(['posts:publish']))
    ->assert('and the scope flag moved with it', fn(CTGTestState $state) => $state->getSubject()['record']['scoped'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGStagingTest::init('update of a name that is not stored writes nothing and raises nothing')
    ->stage('update an absent role', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:read'], false));
            $world['threw'] = Staging::threw(fn() => $world['roles']->update('ghost', ['posts:write'], true));
            $world['count'] = Staging::scalar('SELECT COUNT(*) FROM roles');
            $world['record'] = $world['roles']->findByName('editor');
            return $world;
        })
    ->assert('nothing was raised', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('no row was created by the update', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ->assert('and the role that does exist is untouched', fn(CTGTestState $state) => $state->getSubject()['record']['permissions'], CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGStagingTest::init('delete removes the row; deleting a name that is not there is a no-op, not an error')
    ->stage('delete a role twice', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:read'], false));
            $world['roles']->insert(Staging::roleRecord('auditor', ['posts:read'], false));
            $world['roles']->delete('editor');
            $world['gone']   = $world['roles']->findByName('editor');
            $world['again']  = Staging::threw(fn() => $world['roles']->delete('editor'));
            $world['others'] = array_column($world['roles']->list(), 'name');
            return $world;
        })
    ->assert('the role is gone', fn(CTGTestState $state) => $state->getSubject()['gone'], CTGTestPredicates::isNull())
    ->assert('deleting it again raises nothing', fn(CTGTestState $state) => $state->getSubject()['again'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the other role survives', fn(CTGTestState $state) => $state->getSubject()['others'], CTGTestPredicates::equals(['auditor']))
    ;

$pipelines[] = CTGStagingTest::init('a role name carrying an underscore is stored and found by that exact name — the character that is a LIKE wildcard elsewhere is inert on an equality lookup')
    ->stage('store two names one wildcard apart', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('ops_role', ['posts:read'], false));
            $world['roles']->insert(Staging::roleRecord('opsxrole', ['posts:write'], false));
            $world['under'] = $world['roles']->findByName('ops_role');
            $world['other'] = $world['roles']->findByName('opsxrole');
            $world['roles']->delete('ops_role');
            $world['survivor'] = $world['roles']->findByName('opsxrole');
            return $world;
        })
    ->assert('the underscored name resolves to its own record', fn(CTGTestState $state) => $state->getSubject()['under']['permissions'], CTGTestPredicates::equals(['posts:read']))
    ->assert('the other name resolves to its own', fn(CTGTestState $state) => $state->getSubject()['other']['permissions'], CTGTestPredicates::equals(['posts:write']))
    ->assert('and deleting the underscored one leaves the other standing', fn(CTGTestState $state) => $state->getSubject()['survivor'], CTGTestPredicates::isNotNull())
    ;

return $pipelines;

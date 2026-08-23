<?php
declare(strict_types=1);

// Staging: CTGMySQLGroupStorage against real MySQL.
//
// Group ids are the one identifier the design doc types as an `int` and
// requires storage to assign, so `insert` returns `(int) lastInsertId()`
// and everything above the boundary compares those ints strictly. The
// other two real-database concerns here are `uq_user_groups_name`, and
// `removeRoleFromAll` — the same statement as the users one, over
// `user_groups`, with the same bound pipe escape character.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

// The group record shape, in Data Shapes key order
$gsKeys = ['id', 'name', 'roles', 'created_at', 'updated_at'];

$pipelines[] = CTGStagingTest::init('insert assigns the id and returns it as an int; findById returns the record with every Data Shapes key and the role list in written order')
    ->stage('insert one group and read it back by id', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['id']     = $world['groups']->insert(Staging::groupRecord('engineering', ['editor', 'auditor']));
            $world['record'] = $world['groups']->findById($world['id']);
            return $world;
        })
    ->assert('the returned id is an int, not a numeric string', fn(CTGTestState $state) => $state->getSubject()['id'], CTGTestPredicates::isType('integer'))
    ->assert('and it is a real AUTO_INCREMENT value', fn(CTGTestState $state) => $state->getSubject()['id'], CTGTestPredicates::greaterThan(0))
    ->assert('the record carries the five keys in Data Shapes order', fn(CTGTestState $state) => array_keys($state->getSubject()['record']), CTGTestPredicates::equals($gsKeys))
    ->assert('the record id is an int too', fn(CTGTestState $state) => $state->getSubject()['record']['id'], CTGTestPredicates::isType('integer'))
    ->assert('and equals the assigned one', fn(CTGTestState $state) => $state->getSubject()['record']['id'] === $state->getSubject()['id'], CTGTestPredicates::isTrue())
    ->assert('the role list keeps its written order', fn(CTGTestState $state) => $state->getSubject()['record']['roles'], CTGTestPredicates::equals(['editor', 'auditor']))
    ->assert('and the timestamps are ints', fn(CTGTestState $state) => $state->getSubject()['record']['updated_at'], CTGTestPredicates::isType('integer'))
    ;

$pipelines[] = CTGStagingTest::init('successive inserts get ascending ids, and a group with no roles reads back []')
    ->stage('insert two groups', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['first']  = $world['groups']->insert(Staging::groupRecord('alpha'));
            $world['second'] = $world['groups']->insert(Staging::groupRecord('beta'));
            $world['record'] = $world['groups']->findById($world['first']);
            return $world;
        })
    ->assert('the second id is greater than the first', fn(CTGTestState $state) => $state->getSubject()['second'] > $state->getSubject()['first'], CTGTestPredicates::isTrue())
    ->assert('and an empty role list reads back []', fn(CTGTestState $state) => $state->getSubject()['record']['roles'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGStagingTest::init('findById and findByName return null for a group that is not there; findByName matches exactly')
    ->stage('look up an absent id, an absent name and a recased name', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['groups']->insert(Staging::groupRecord('engineering'));
            $world['by_id']   = $world['groups']->findById(4242);
            $world['by_name'] = $world['groups']->findByName('marketing');
            $world['cased']   = $world['groups']->findByName('Engineering');
            $world['found']   = $world['groups']->findByName('engineering');
            return $world;
        })
    ->assert('an absent id is null', fn(CTGTestState $state) => $state->getSubject()['by_id'], CTGTestPredicates::isNull())
    ->assert('an absent name is null', fn(CTGTestState $state) => $state->getSubject()['by_name'], CTGTestPredicates::isNull())
    ->assert('a recased name is null', fn(CTGTestState $state) => $state->getSubject()['cased'], CTGTestPredicates::isNull())
    ->assert('and the exact name resolves', fn(CTGTestState $state) => $state->getSubject()['found']['name'], CTGTestPredicates::equals('engineering'))
    ;

$pipelines[] = CTGStagingTest::init('the group name is unique: a second insert under the same name is refused by uq_user_groups_name and reaches the caller as CTGDBError')
    ->stage('insert the same group name twice', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['first']  = $world['groups']->insert(Staging::groupRecord('engineering', ['editor']));
            $world['second'] = Staging::threw(fn() => $world['groups']->insert(Staging::groupRecord('engineering', ['auditor'])));
            $world['count']  = Staging::scalar('SELECT COUNT(*) FROM user_groups');
            $world['record'] = $world['groups']->findByName('engineering');
            return $world;
        })
    ->assert('the second insert threw CTGDBError', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ->assert('one row survives', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ->assert('and it is the first insert\'s', fn(CTGTestState $state) => $state->getSubject()['record']['roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGStagingTest::init('list returns every group name-ascending, whatever order the ids were assigned in, and [] when there are none')
    ->stage('list an empty table, then three groups inserted out of name order', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['empty'] = $world['groups']->list();
            foreach (['zebra', 'alpha', 'middle'] as $name) {
                $world['groups']->insert(Staging::groupRecord($name));
            }
            $world['listing'] = $world['groups']->list();
            return $world;
        })
    ->assert('an empty table lists []', fn(CTGTestState $state) => $state->getSubject()['empty'], CTGTestPredicates::equals([]))
    ->assert('the listing is name-ascending, not id-ascending', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'name'), CTGTestPredicates::equals(['alpha', 'middle', 'zebra']))
    ->assert('and every listed id is an int', fn(CTGTestState $state) => array_values(array_unique(array_map(static fn(array $one): string => gettype($one['id']), $state->getSubject()['listing']))), CTGTestPredicates::equals(['integer']))
    ;

$pipelines[] = CTGStagingTest::init('listByIds returns the named subset in name-ascending order, ignores ids naming no group, and returns [] for an empty input without issuing a query')
    ->stage('ask for two of three groups, then for none', function (CTGTestState $state) {
            $world = Staging::storages();
            $zebra  = $world['groups']->insert(Staging::groupRecord('zebra'));
            $alpha  = $world['groups']->insert(Staging::groupRecord('alpha'));
            $world['groups']->insert(Staging::groupRecord('middle'));
            $world['subset']  = $world['groups']->listByIds([$zebra, $alpha]);
            $world['partial'] = $world['groups']->listByIds([$alpha, 4242]);
            $world['none']    = $world['groups']->listByIds([]);
            return $world;
        })
    ->assert('the subset comes back name-ascending, not in the order asked for', fn(CTGTestState $state) => array_column($state->getSubject()['subset'], 'name'), CTGTestPredicates::equals(['alpha', 'zebra']))
    ->assert('the third group is not in it', fn(CTGTestState $state) => $state->getSubject()['subset'], CTGTestPredicates::hasCount(2))
    ->assert('an id naming no group contributes nothing', fn(CTGTestState $state) => array_column($state->getSubject()['partial'], 'name'), CTGTestPredicates::equals(['alpha']))
    ->assert('and an empty input is []', fn(CTGTestState $state) => $state->getSubject()['none'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGStagingTest::init('update takes a partial field map — name and/or roles — and leaves the field it was not given alone')
    ->stage('rename a group, then replace its roles', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['id'] = $world['groups']->insert(Staging::groupRecord('engineering', ['editor']));
            $world['groups']->update($world['id'], ['name' => 'platform']);
            $world['renamed'] = $world['groups']->findById($world['id']);
            $world['groups']->update($world['id'], ['roles' => ['auditor', 'editor']]);
            $world['rerolled'] = $world['groups']->findById($world['id']);
            return $world;
        })
    ->assert('the rename took', fn(CTGTestState $state) => $state->getSubject()['renamed']['name'], CTGTestPredicates::equals('platform'))
    ->assert('and left the roles alone', fn(CTGTestState $state) => $state->getSubject()['renamed']['roles'], CTGTestPredicates::equals(['editor']))
    ->assert('the role replacement took, in written order', fn(CTGTestState $state) => $state->getSubject()['rerolled']['roles'], CTGTestPredicates::equals(['auditor', 'editor']))
    ->assert('and left the name alone', fn(CTGTestState $state) => $state->getSubject()['rerolled']['name'], CTGTestPredicates::equals('platform'))
    ;

$pipelines[] = CTGStagingTest::init('update of an id that is not there writes nothing and raises nothing')
    ->stage('update an absent group', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['groups']->insert(Staging::groupRecord('engineering'));
            $world['threw'] = Staging::threw(fn() => $world['groups']->update(4242, ['name' => 'ghost']));
            $world['count'] = Staging::scalar('SELECT COUNT(*) FROM user_groups');
            return $world;
        })
    ->assert('nothing was raised', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and nothing was written', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('delete removes the group, and fk_members_group removes any surviving membership rows with it; deleting an absent id is a no-op')
    ->stage('delete a group that still has a member', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['id']   = $world['groups']->insert(Staging::groupRecord('engineering'));
            $world['user'] = $world['users']->insert(Staging::userRecord());
            $world['users']->update($world['user'], ['group_ids' => [$world['id']]]);
            $world['before'] = Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE group_id = ?', [$world['id']]);
            $world['groups']->delete($world['id']);
            $world['after']  = Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE group_id = ?', [$world['id']]);
            $world['gone']   = $world['groups']->findById($world['id']);
            $world['member'] = $world['users']->findById($world['user']);
            $world['again']  = Staging::threw(fn() => $world['groups']->delete($world['id']));
            return $world;
        })
    ->assert('the membership existed before the delete', fn(CTGTestState $state) => (int) $state->getSubject()['before'], CTGTestPredicates::equals(1))
    ->assert('the group is gone', fn(CTGTestState $state) => $state->getSubject()['gone'], CTGTestPredicates::isNull())
    ->assert('the membership row went with it', fn(CTGTestState $state) => (int) $state->getSubject()['after'], CTGTestPredicates::equals(0))
    ->assert('so the member reads back with no groups rather than a dangling id', fn(CTGTestState $state) => $state->getSubject()['member']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('and deleting it again raises nothing', fn(CTGTestState $state) => $state->getSubject()['again'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGStagingTest::init('removeRoleFromAll strips the name from every group conferring it, returns the number of group records changed, and preserves each group\'s other roles and their order')
    ->stage('strip a role conferred by two of three groups', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['a'] = $world['groups']->insert(Staging::groupRecord('alpha', ['editor', 'auditor', 'reviewer']));
            $world['b'] = $world['groups']->insert(Staging::groupRecord('beta', ['auditor']));
            $world['c'] = $world['groups']->insert(Staging::groupRecord('gamma', ['editor']));
            $world['changed'] = $world['groups']->removeRoleFromAll('auditor');
            $world['a_roles'] = $world['groups']->findById($world['a'])['roles'];
            $world['b_roles'] = $world['groups']->findById($world['b'])['roles'];
            $world['c_roles'] = $world['groups']->findById($world['c'])['roles'];
            return $world;
        })
    ->assert('two group records changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(2))
    ->assert('the group conferring three keeps the other two in order', fn(CTGTestState $state) => $state->getSubject()['a_roles'], CTGTestPredicates::equals(['editor', 'reviewer']))
    ->assert('the group conferring one is left with []', fn(CTGTestState $state) => $state->getSubject()['b_roles'], CTGTestPredicates::equals([]))
    ->assert('and the group that never conferred it is untouched', fn(CTGTestState $state) => $state->getSubject()['c_roles'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGStagingTest::init('a group conferring "opsxrole" survives removeRoleFromAll("ops_role") untouched — the group statement carries the same bound escape character as the user one, or a deletion takes a different role with it')
    ->stage('delete ops_role while a group confers opsxrole', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['holder'] = $world['groups']->insert(Staging::groupRecord('alpha', ['ops_role', 'editor']));
            $world['other']  = $world['groups']->insert(Staging::groupRecord('beta', ['opsxrole']));
            $world['changed']      = $world['groups']->removeRoleFromAll('ops_role');
            $world['holder_roles'] = $world['groups']->findById($world['holder'])['roles'];
            $world['other_roles']  = $world['groups']->findById($world['other'])['roles'];
            return $world;
        })
    ->assert('only the real holder changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(1))
    ->assert('the holder lost ops_role and kept its other role', fn(CTGTestState $state) => $state->getSubject()['holder_roles'], CTGTestPredicates::equals(['editor']))
    ->assert('and the group conferring opsxrole still confers it', fn(CTGTestState $state) => $state->getSubject()['other_roles'], CTGTestPredicates::equals(['opsxrole']))
    ;

$pipelines[] = CTGStagingTest::init('removeRoleFromAll returns 0 when no group confers the name')
    ->stage('strip a role no group has', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['id'] = $world['groups']->insert(Staging::groupRecord('alpha', ['editor']));
            $world['changed'] = $world['groups']->removeRoleFromAll('nobody-confers-this');
            $world['roles']   = $world['groups']->findById($world['id'])['roles'];
            return $world;
        })
    ->assert('no record changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(0))
    ->assert('and the role list is untouched', fn(CTGTestState $state) => $state->getSubject()['roles'], CTGTestPredicates::equals(['editor']))
    ;

return $pipelines;

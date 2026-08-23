<?php
declare(strict_types=1);

// Staging: CTGMySQLPermissionStorage against real MySQL.
//
// Two of this contract's methods are not about the `permissions` table
// at all: `renameInRoles` and `removeFromRoles` rewrite the `roles`
// table, inside one transaction, under `FOR UPDATE` row locks. They are
// storage operations precisely so a partial cascade is unreachable, and
// that is what the real database can show and the in-memory double can
// only imitate. Neither builds a LIKE pattern — both select with
// `JSON_CONTAINS(permissions, JSON_QUOTE(?))`, exact equality — so a
// permission string carrying `%` or `_` is inert, which is asserted
// here rather than assumed.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

// The permission record shape, in Data Shapes key order
$psKeys = ['id', 'name', 'created_at', 'updated_at'];

$pipelines[] = CTGStagingTest::init('insert stores a permission under a storage-assigned hex id; findByName and findById both resolve it, fully shaped')
    ->stage('insert one permission and read it back two ways', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['permissions']->insert(Staging::permissionRecord('posts:read'));
            $world['by_name'] = $world['permissions']->findByName('posts:read');
            $world['by_id']   = $world['permissions']->findById($world['by_name']['id']);
            return $world;
        })
    ->assert('the record carries the four keys in Data Shapes order', fn(CTGTestState $state) => array_keys($state->getSubject()['by_name']), CTGTestPredicates::equals($psKeys))
    ->assert('the id is bin2hex of sixteen octets', fn(CTGTestState $state) => $state->getSubject()['by_name']['id'], Staging::isHexId())
    ->assert('the name round-trips', fn(CTGTestState $state) => $state->getSubject()['by_name']['name'], CTGTestPredicates::equals('posts:read'))
    ->assert('the timestamps are ints', fn(CTGTestState $state) => $state->getSubject()['by_name']['created_at'], CTGTestPredicates::isType('integer'))
    ->assert('and the id lookup returns the same record', fn(CTGTestState $state) => $state->getSubject()['by_id'] === $state->getSubject()['by_name'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGStagingTest::init('findByName and findById return null for a permission that is not registered')
    ->stage('look up an unregistered name and an unknown id', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['permissions']->insert(Staging::permissionRecord('posts:read'));
            $world['by_name'] = $world['permissions']->findByName('posts:write');
            $world['by_id']   = $world['permissions']->findById(str_repeat('0', 32));
            return $world;
        })
    ->assert('an unregistered name is null', fn(CTGTestState $state) => $state->getSubject()['by_name'], CTGTestPredicates::isNull())
    ->assert('and an unknown id is null', fn(CTGTestState $state) => $state->getSubject()['by_id'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('the permission name is unique: a second registration of the same string is refused by uq_permissions_name and reaches the caller as CTGDBError')
    ->stage('register the same string twice', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['permissions']->insert(Staging::permissionRecord('posts:read'));
            $world['second'] = Staging::threw(fn() => $world['permissions']->insert(Staging::permissionRecord('posts:read')));
            $world['count']  = Staging::scalar('SELECT COUNT(*) FROM permissions');
            return $world;
        })
    ->assert('the second insert threw CTGDBError', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ->assert('and one row survives', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('list returns the registry name-ascending, and [] when nothing is registered')
    ->stage('list an empty registry, then three permissions', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['empty'] = $world['permissions']->list();
            foreach (['posts:write', 'posts:delete', 'posts:read'] as $name) {
                $world['permissions']->insert(Staging::permissionRecord($name));
            }
            $world['listing'] = $world['permissions']->list();
            return $world;
        })
    ->assert('an empty registry lists []', fn(CTGTestState $state) => $state->getSubject()['empty'], CTGTestPredicates::equals([]))
    ->assert('and the listing is name-ascending', fn(CTGTestState $state) => array_column($state->getSubject()['listing'], 'name'), CTGTestPredicates::equals(['posts:delete', 'posts:read', 'posts:write']))
    ;

$pipelines[] = CTGStagingTest::init('rename changes the name and KEEPS the id — that is what makes a rename an edit rather than a delete and a create')
    ->stage('rename a registered permission', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['permissions']->insert(Staging::permissionRecord('posts:read'));
            $world['id'] = $world['permissions']->findByName('posts:read')['id'];
            $world['permissions']->rename($world['id'], 'articles:read');
            $world['record'] = $world['permissions']->findById($world['id']);
            $world['old']    = $world['permissions']->findByName('posts:read');
            return $world;
        })
    ->assert('the id still resolves', fn(CTGTestState $state) => $state->getSubject()['record'], CTGTestPredicates::isNotNull())
    ->assert('to the new name', fn(CTGTestState $state) => $state->getSubject()['record']['name'], CTGTestPredicates::equals('articles:read'))
    ->assert('under the same id', fn(CTGTestState $state) => $state->getSubject()['record']['id'] === $state->getSubject()['id'], CTGTestPredicates::isTrue())
    ->assert('and the old name resolves to nothing', fn(CTGTestState $state) => $state->getSubject()['old'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('rename and delete of an id that is not there write nothing and raise nothing')
    ->stage('rename and delete an absent id', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['permissions']->insert(Staging::permissionRecord('posts:read'));
            $world['renamed'] = Staging::threw(fn() => $world['permissions']->rename(str_repeat('f', 32), 'ghost'));
            $world['deleted'] = Staging::threw(fn() => $world['permissions']->delete(str_repeat('f', 32)));
            $world['count']   = Staging::scalar('SELECT COUNT(*) FROM permissions');
            return $world;
        })
    ->assert('the rename raised nothing', fn(CTGTestState $state) => $state->getSubject()['renamed'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('the delete raised nothing', fn(CTGTestState $state) => $state->getSubject()['deleted'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the registry is unchanged', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('delete removes the registry row and leaves the others standing')
    ->stage('delete one of two permissions', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['permissions']->insert(Staging::permissionRecord('posts:read'));
            $world['permissions']->insert(Staging::permissionRecord('posts:write'));
            $world['permissions']->delete($world['permissions']->findByName('posts:read')['id']);
            $world['gone']    = $world['permissions']->findByName('posts:read');
            $world['listing'] = array_column($world['permissions']->list(), 'name');
            return $world;
        })
    ->assert('the deleted string is unregistered', fn(CTGTestState $state) => $state->getSubject()['gone'], CTGTestPredicates::isNull())
    ->assert('and the other survives', fn(CTGTestState $state) => $state->getSubject()['listing'], CTGTestPredicates::equals(['posts:write']))
    ;

$pipelines[] = CTGStagingTest::init('renameInRoles replaces the string in place in every role holding it, leaves that role\'s other permissions and their order unchanged, and returns the number of roles rewritten')
    ->stage('rename a permission held by two of three roles', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:read', 'posts:write', 'posts:publish'], false));
            $world['roles']->insert(Staging::roleRecord('auditor', ['posts:write'], true));
            $world['roles']->insert(Staging::roleRecord('reader', ['posts:read'], false));
            $world['permissions']->insert(Staging::permissionRecord('posts:write'));
            $world['touched'] = $world['permissions']->renameInRoles('posts:write', 'articles:write');
            $world['editor']  = $world['roles']->findByName('editor');
            $world['auditor'] = $world['roles']->findByName('auditor');
            $world['reader']  = $world['roles']->findByName('reader');
            return $world;
        })
    ->assert('two roles were rewritten', fn(CTGTestState $state) => $state->getSubject()['touched'], CTGTestPredicates::equals(2))
    ->assert('the replacement happened IN PLACE, not appended', fn(CTGTestState $state) => $state->getSubject()['editor']['permissions'], CTGTestPredicates::equals(['posts:read', 'articles:write', 'posts:publish']))
    ->assert('the single-permission role was rewritten too', fn(CTGTestState $state) => $state->getSubject()['auditor']['permissions'], CTGTestPredicates::equals(['articles:write']))
    ->assert('and kept its scope flag through the rewrite', fn(CTGTestState $state) => $state->getSubject()['auditor']['scoped'], CTGTestPredicates::isTrue())
    ->assert('and the role that never held it is untouched', fn(CTGTestState $state) => $state->getSubject()['reader']['permissions'], CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGStagingTest::init('removeFromRoles strips the string from every role holding it, preserving the order of what remains, and returns the number of roles rewritten')
    ->stage('remove a permission held by two of three roles', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:read', 'posts:write', 'posts:publish'], false));
            $world['roles']->insert(Staging::roleRecord('auditor', ['posts:write'], false));
            $world['roles']->insert(Staging::roleRecord('reader', ['posts:read'], false));
            $world['touched'] = $world['permissions']->removeFromRoles('posts:write');
            $world['editor']  = $world['roles']->findByName('editor')['permissions'];
            $world['auditor'] = $world['roles']->findByName('auditor')['permissions'];
            $world['reader']  = $world['roles']->findByName('reader')['permissions'];
            return $world;
        })
    ->assert('two roles were rewritten', fn(CTGTestState $state) => $state->getSubject()['touched'], CTGTestPredicates::equals(2))
    ->assert('the survivors keep their order', fn(CTGTestState $state) => $state->getSubject()['editor'], CTGTestPredicates::equals(['posts:read', 'posts:publish']))
    ->assert('a role left with nothing holds []', fn(CTGTestState $state) => $state->getSubject()['auditor'], CTGTestPredicates::equals([]))
    ->assert('and the role that never held it is untouched', fn(CTGTestState $state) => $state->getSubject()['reader'], CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGStagingTest::init('both cascades return 0 and rewrite nothing when no role holds the string — including when there are no roles at all')
    ->stage('cascade a string nothing holds', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['none_at_all'] = $world['permissions']->removeFromRoles('posts:read');
            $world['roles']->insert(Staging::roleRecord('editor', ['posts:read'], false));
            $world['renamed'] = $world['permissions']->renameInRoles('posts:write', 'articles:write');
            $world['removed'] = $world['permissions']->removeFromRoles('posts:write');
            $world['editor']  = $world['roles']->findByName('editor')['permissions'];
            return $world;
        })
    ->assert('an empty roles table cascades to 0', fn(CTGTestState $state) => $state->getSubject()['none_at_all'], CTGTestPredicates::equals(0))
    ->assert('a rename nothing holds touches 0 roles', fn(CTGTestState $state) => $state->getSubject()['renamed'], CTGTestPredicates::equals(0))
    ->assert('a removal nothing holds touches 0 roles', fn(CTGTestState $state) => $state->getSubject()['removed'], CTGTestPredicates::equals(0))
    ->assert('and the role that holds something else is untouched', fn(CTGTestState $state) => $state->getSubject()['editor'], CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGStagingTest::init('the cascades match permission strings by exact equality: a string carrying % and _ is neither a wildcard on the way in nor matched by one on the way out')
    ->stage('cascade a permission string full of LIKE metacharacters', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['roles']->insert(Staging::roleRecord('editor', ['a%b_c', 'axxbyc'], false));
            $world['roles']->insert(Staging::roleRecord('auditor', ['axxbyc'], false));
            $world['touched'] = $world['permissions']->removeFromRoles('a%b_c');
            $world['editor']  = $world['roles']->findByName('editor')['permissions'];
            $world['auditor'] = $world['roles']->findByName('auditor')['permissions'];
            return $world;
        })
    ->assert('only the role holding the literal string was rewritten', fn(CTGTestState $state) => $state->getSubject()['touched'], CTGTestPredicates::equals(1))
    ->assert('the string the pattern would have matched survives in that role', fn(CTGTestState $state) => $state->getSubject()['editor'], CTGTestPredicates::equals(['axxbyc']))
    ->assert('and the other role is untouched', fn(CTGTestState $state) => $state->getSubject()['auditor'], CTGTestPredicates::equals(['axxbyc']))
    ;

return $pipelines;

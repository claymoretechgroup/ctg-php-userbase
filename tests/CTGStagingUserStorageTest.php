<?php
declare(strict_types=1);

// Staging: CTGMySQLUserStorage against real MySQL.
//
// The UserStorage contract (spec -> Interfaces) read against the real
// `users` and `user_group_members` tables: every method's happy path and
// its not-found path, plus the invariants only a real database can show
// — the unique index on email, the junction that IS `group_ids`, the FK
// that removes memberships with the user, the JSON round trip, and the
// two cascades whose whole point is that they are one statement.
//
// The clock and random source are fake here exactly as in the all-fakes
// suite; the storage is the only thing that changed.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

// The user record shape, in Data Shapes key order. Every record the
// storage returns carries all fourteen keys, `group_ids` included.
$usKeys = [
    'id', 'email', 'password_hash', 'name', 'roles', 'group_ids', 'status',
    'email_verified_at', 'totp_secret_enc', 'totp_enabled', 'totp_last_step',
    'pending_email', 'created_at', 'updated_at',
];

// Seeds one user and returns its storage-assigned id
$usSeed = static function (array $world, array $overrides = []): string {
    return $world['users']->insert(Staging::userRecord($overrides));
};

// Seeds one group and returns its storage-assigned id
$usGroup = static function (array $world, string $name): int {
    return $world['groups']->insert(Staging::groupRecord($name));
};

/* ── insert / findById / findByEmail ──────────────────────────────── */

$pipelines[] = CTGStagingTest::init('insert assigns a hex id and findById returns the whole record, every Data Shapes key present and correctly typed')
    ->stage('insert one user and read it back', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['id']     = $usSeed($world, ['name' => 'Ada', 'roles' => ['user', 'editor']]);
            $world['record'] = $world['users']->findById($world['id']);
            return $world;
        })
    ->assert('the returned id is bin2hex of sixteen octets', fn(CTGTestState $state) => $state->getSubject()['id'], Staging::isHexId())
    ->assert('the record carries the fourteen keys in Data Shapes order', fn(CTGTestState $state) => array_keys($state->getSubject()['record']), CTGTestPredicates::equals($usKeys))
    ->assert('the id round-trips', fn(CTGTestState $state) => $state->getSubject()['record']['id'] === $state->getSubject()['id'], CTGTestPredicates::isTrue())
    ->assert('roles came back as a PHP list of strings', fn(CTGTestState $state) => $state->getSubject()['record']['roles'], CTGTestPredicates::equals(['user', 'editor']))
    ->assert('group_ids is [] and not an absent key', fn(CTGTestState $state) => $state->getSubject()['record']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('totp_enabled came back as a bool, not TINYINT 0', fn(CTGTestState $state) => $state->getSubject()['record']['totp_enabled'], CTGTestPredicates::isFalse())
    ->assert('created_at came back as an int', fn(CTGTestState $state) => $state->getSubject()['record']['created_at'], CTGTestPredicates::isType('integer'))
    ->assert('email_verified_at came back as an int', fn(CTGTestState $state) => $state->getSubject()['record']['email_verified_at'], CTGTestPredicates::isType('integer'))
    ->assert('a null column comes back null, with the key present', fn(CTGTestState $state) => $state->getSubject()['record']['pending_email'], CTGTestPredicates::isNull())
    ->assert('and name round-trips', fn(CTGTestState $state) => $state->getSubject()['record']['name'], CTGTestPredicates::equals('Ada'))
    ;

$pipelines[] = CTGStagingTest::init('findById and findByEmail return null for a row that is not there')
    ->stage('look up an unseeded id and an unseeded email', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['by_id']    = $world['users']->findById(str_repeat('0', 32));
            $world['by_email'] = $world['users']->findByEmail('nobody@example.com');
            return $world;
        })
    ->assert('findById is null', fn(CTGTestState $state) => $state->getSubject()['by_id'], CTGTestPredicates::isNull())
    ->assert('and findByEmail is null', fn(CTGTestState $state) => $state->getSubject()['by_email'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('findByEmail matches the stored address exactly — the binary collation means a differently-cased address is a different address')
    ->stage('seed one user and look the address up two ways', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $usSeed($world, ['email' => 'ada@example.com']);
            $world['exact'] = $world['users']->findByEmail('ada@example.com');
            $world['cased'] = $world['users']->findByEmail('Ada@Example.com');
            return $world;
        })
    ->assert('the exact address is found', fn(CTGTestState $state) => $state->getSubject()['exact']['email'], CTGTestPredicates::equals('ada@example.com'))
    ->assert('and the recased one is not', fn(CTGTestState $state) => $state->getSubject()['cased'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('email is unique at the storage level: a second insert of the same address is refused by uq_users_email and the failure reaches the caller as CTGDBError, untranslated')
    ->stage('insert the same address twice', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $usSeed($world, ['email' => 'ada@example.com']);
            $world['second'] = Staging::threw(fn() => $world['users']->insert(
                Staging::userRecord(['email' => 'ada@example.com'])
            ));
            $world['count'] = Staging::scalar('SELECT COUNT(*) FROM users');
            return $world;
        })
    ->assert('the second insert threw CTGDBError', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ->assert('and one row survives', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ;

/* ── update ───────────────────────────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('update writes only the fields it is given and leaves every other column alone')
    ->stage('update two fields of a seeded user', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['id'] = $usSeed($world, ['name' => 'Ada', 'roles' => ['user']]);
            $world['users']->update($world['id'], [
                'name'       => 'Ada Lovelace',
                'status'     => 'suspended',
                'updated_at' => 2000,
            ]);
            $world['record'] = $world['users']->findById($world['id']);
            return $world;
        })
    ->assert('the named fields changed', fn(CTGTestState $state) => $state->getSubject()['record']['name'], CTGTestPredicates::equals('Ada Lovelace'))
    ->assert('status changed too', fn(CTGTestState $state) => $state->getSubject()['record']['status'], CTGTestPredicates::equals('suspended'))
    ->assert('updated_at changed', fn(CTGTestState $state) => $state->getSubject()['record']['updated_at'], CTGTestPredicates::equals(2000))
    ->assert('and the untouched columns are untouched', fn(CTGTestState $state) => $state->getSubject()['record']['roles'], CTGTestPredicates::equals(['user']))
    ->assert('including created_at', fn(CTGTestState $state) => $state->getSubject()['record']['created_at'], CTGTestPredicates::equals(Staging::NOW))
    ;

$pipelines[] = CTGStagingTest::init('update of an id that is not there changes nothing and raises nothing — an UPDATE matching no row is not an error')
    ->stage('update an absent id', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $usSeed($world);
            $world['threw'] = Staging::threw(fn() => $world['users']->update(str_repeat('f', 32), ['name' => 'Ghost']));
            $world['count'] = Staging::scalar("SELECT COUNT(*) FROM users WHERE name = 'Ghost'");
            return $world;
        })
    ->assert('nothing was raised', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and no row was written', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('a roles list round-trips through the JSON column as a PHP list, order preserved, and an empty list comes back [] rather than null')
    ->stage('write three roles, then none', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['id'] = $usSeed($world, ['roles' => ['zebra', 'alpha', 'middle']]);
            $world['three'] = $world['users']->findById($world['id'])['roles'];
            $world['users']->update($world['id'], ['roles' => []]);
            $world['none'] = $world['users']->findById($world['id'])['roles'];
            return $world;
        })
    ->assert('the stored order is the written order, not a sorted one', fn(CTGTestState $state) => $state->getSubject()['three'], CTGTestPredicates::equals(['zebra', 'alpha', 'middle']))
    ->assert('the list is sequentially keyed', fn(CTGTestState $state) => array_keys($state->getSubject()['three']), CTGTestPredicates::equals([0, 1, 2]))
    ->assert('and an emptied list is []', fn(CTGTestState $state) => $state->getSubject()['none'], CTGTestPredicates::equals([]))
    ;

/* ── group_ids: the junction table ────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('group_ids is written through update and assembled from the junction — ascending by id, as ints, never as the numeric strings PDO hands back')
    ->stage('put one user in two groups, in descending order', function (CTGTestState $state) use ($usSeed, $usGroup) {
            $world = Staging::storages();
            $world['id'] = $usSeed($world);
            $world['g1'] = $usGroup($world, 'alpha');
            $world['g2'] = $usGroup($world, 'beta');
            $world['users']->update($world['id'], ['group_ids' => [$world['g2'], $world['g1']]]);
            $world['record'] = $world['users']->findById($world['id']);
            return $world;
        })
    ->assert('both memberships came back', fn(CTGTestState $state) => $state->getSubject()['record']['group_ids'], CTGTestPredicates::hasCount(2))
    ->assert('ascending by id whatever order they were written in', fn(CTGTestState $state) => $state->getSubject()['record']['group_ids'] === [$state->getSubject()['g1'], $state->getSubject()['g2']], CTGTestPredicates::isTrue())
    ->assert('and every entry is an int', fn(CTGTestState $state) => array_values(array_unique(array_map('gettype', $state->getSubject()['record']['group_ids']))), CTGTestPredicates::equals(['integer']))
    ;

$pipelines[] = CTGStagingTest::init('a group_ids update reconciles the junction: ids dropped from the list lose their row, ids kept do not, and re-writing the same list is a no-op')
    ->stage('write, narrow, then rewrite the same membership list', function (CTGTestState $state) use ($usSeed, $usGroup) {
            $world = Staging::storages();
            $world['id'] = $usSeed($world);
            $world['g1'] = $usGroup($world, 'alpha');
            $world['g2'] = $usGroup($world, 'beta');
            $world['users']->update($world['id'], ['group_ids' => [$world['g1'], $world['g2']]]);
            $world['users']->update($world['id'], ['group_ids' => [$world['g2']]]);
            $world['narrowed'] = $world['users']->findById($world['id'])['group_ids'];
            $world['users']->update($world['id'], ['group_ids' => [$world['g2']]]);
            $world['again'] = $world['users']->findById($world['id'])['group_ids'];
            $world['rows']  = Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE user_id = ?', [$world['id']]);
            return $world;
        })
    ->assert('the narrowed list holds only the surviving id', fn(CTGTestState $state) => $state->getSubject()['narrowed'] === [$state->getSubject()['g2']], CTGTestPredicates::isTrue())
    ->assert('rewriting the same list changes nothing', fn(CTGTestState $state) => $state->getSubject()['again'] === $state->getSubject()['narrowed'], CTGTestPredicates::isTrue())
    ->assert('and the junction holds exactly one row for the user', fn(CTGTestState $state) => (int) $state->getSubject()['rows'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('an empty group_ids list clears every membership row for the user and leaves the record readable')
    ->stage('empty a populated membership list', function (CTGTestState $state) use ($usSeed, $usGroup) {
            $world = Staging::storages();
            $world['id'] = $usSeed($world);
            $world['users']->update($world['id'], ['group_ids' => [$usGroup($world, 'alpha'), $usGroup($world, 'beta')]]);
            $world['users']->update($world['id'], ['group_ids' => []]);
            $world['record'] = $world['users']->findById($world['id']);
            $world['rows']   = Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE user_id = ?', [$world['id']]);
            return $world;
        })
    ->assert('group_ids reads back []', fn(CTGTestState $state) => $state->getSubject()['record']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('and no junction row survives', fn(CTGTestState $state) => (int) $state->getSubject()['rows'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('a membership naming a group that does not exist is dropped rather than refused — INSERT IGNORE downgrades the foreign key violation to a warning, so a direct junction writer gets no error and no row')
    ->stage('write a membership for a nonexistent group id', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['id']    = $usSeed($world);
            $world['threw'] = Staging::threw(fn() => $world['users']->update($world['id'], ['group_ids' => [4242]]));
            $world['record'] = $world['users']->findById($world['id']);
            $world['rows']   = Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE user_id = ?', [$world['id']]);
            return $world;
        })
    ->assert('nothing was raised', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('the membership was not stored', fn(CTGTestState $state) => (int) $state->getSubject()['rows'], CTGTestPredicates::equals(0))
    ->assert('and the user reads back with no groups', fn(CTGTestState $state) => $state->getSubject()['record']['group_ids'], CTGTestPredicates::equals([]))
    ;

/* ── list / listByGroups ──────────────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('list pages by created_at ascending then id ascending, and a page past the end is [] rather than a second query with an empty IN clause')
    ->stage('seed three users across two instants and page through them', function (CTGTestState $state) {
            $world = Staging::storages();
            $world['users']->insert(Staging::userRecord(['email' => 'c@example.com', 'created_at' => 200]));
            $world['users']->insert(Staging::userRecord(['email' => 'a@example.com', 'created_at' => 100]));
            $world['users']->insert(Staging::userRecord(['email' => 'b@example.com', 'created_at' => 100]));
            $world['page']  = $world['users']->list(10, 0);
            $world['first'] = $world['users']->list(2, 0);
            $world['rest']  = $world['users']->list(2, 2);
            $world['past']  = $world['users']->list(10, 99);
            return $world;
        })
    ->assert('the whole page is three records', fn(CTGTestState $state) => $state->getSubject()['page'], CTGTestPredicates::hasCount(3))
    ->assert('the later-created user sorts last', fn(CTGTestState $state) => $state->getSubject()['page'][2]['email'], CTGTestPredicates::equals('c@example.com'))
    ->assert('the two same-instant users are ordered by id, which is the stable tiebreak', fn(CTGTestState $state) => (function (array $page): bool {
            return $page[0]['created_at'] === 100 && $page[1]['created_at'] === 100 && $page[0]['id'] < $page[1]['id'];
        })($state->getSubject()['page']), CTGTestPredicates::isTrue())
    ->assert('a limit of two returns two', fn(CTGTestState $state) => $state->getSubject()['first'], CTGTestPredicates::hasCount(2))
    ->assert('and the offset picks up where they left off', fn(CTGTestState $state) => $state->getSubject()['rest'][0]['id'] === $state->getSubject()['page'][2]['id'], CTGTestPredicates::isTrue())
    ->assert('a page past the end is []', fn(CTGTestState $state) => $state->getSubject()['past'], CTGTestPredicates::equals([]))
    ->assert('and every listed record still carries its group_ids key', fn(CTGTestState $state) => array_values(array_unique(array_map(static fn(array $one): string => gettype($one['group_ids']), $state->getSubject()['page']))), CTGTestPredicates::equals(['array']))
    ;

$pipelines[] = CTGStagingTest::init('listByGroups restricts the page to members of the named groups, returns a member of two of them exactly once, and matches NOTHING for an empty list')
    ->stage('seed three users across two groups and filter', function (CTGTestState $state) use ($usGroup) {
            $world = Staging::storages();
            $g1 = $usGroup($world, 'alpha');
            $g2 = $usGroup($world, 'beta');
            $both  = $world['users']->insert(Staging::userRecord(['email' => 'both@example.com', 'created_at' => 100]));
            $one   = $world['users']->insert(Staging::userRecord(['email' => 'one@example.com', 'created_at' => 200]));
            $none  = $world['users']->insert(Staging::userRecord(['email' => 'none@example.com', 'created_at' => 300]));
            $world['users']->update($both, ['group_ids' => [$g1, $g2]]);
            $world['users']->update($one, ['group_ids' => [$g2]]);
            $world['none_id']  = $none;
            $world['filtered'] = $world['users']->listByGroups([$g1, $g2], 10, 0);
            $world['single']   = $world['users']->listByGroups([$g1], 10, 0);
            $world['empty']    = $world['users']->listByGroups([], 10, 0);
            $world['paged']    = $world['users']->listByGroups([$g1, $g2], 1, 1);
            return $world;
        })
    ->assert('the member of both groups appears once', fn(CTGTestState $state) => array_column($state->getSubject()['filtered'], 'email'), CTGTestPredicates::equals(['both@example.com', 'one@example.com']))
    ->assert('the non-member is absent', fn(CTGTestState $state) => in_array('none@example.com', array_column($state->getSubject()['filtered'], 'email'), true), CTGTestPredicates::isFalse())
    ->assert('a single group narrows further', fn(CTGTestState $state) => array_column($state->getSubject()['single'], 'email'), CTGTestPredicates::equals(['both@example.com']))
    ->assert('an empty group list matches nothing', fn(CTGTestState $state) => $state->getSubject()['empty'], CTGTestPredicates::equals([]))
    ->assert('and limit/offset page over the FILTERED set, not over the table', fn(CTGTestState $state) => array_column($state->getSubject()['paged'], 'email'), CTGTestPredicates::equals(['one@example.com']))
    ;

/* ── delete ───────────────────────────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('delete removes the user, and fk_members_user removes their memberships with them; deleting an absent id is a no-op')
    ->stage('delete a user who belongs to a group, then delete an id that is gone', function (CTGTestState $state) use ($usSeed, $usGroup) {
            $world = Staging::storages();
            $world['id'] = $usSeed($world);
            $world['users']->update($world['id'], ['group_ids' => [$usGroup($world, 'alpha')]]);
            $world['before'] = Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE user_id = ?', [$world['id']]);
            $world['users']->delete($world['id']);
            $world['after']  = Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE user_id = ?', [$world['id']]);
            $world['record'] = $world['users']->findById($world['id']);
            $world['again']  = Staging::threw(fn() => $world['users']->delete($world['id']));
            return $world;
        })
    ->assert('the membership existed before the delete', fn(CTGTestState $state) => (int) $state->getSubject()['before'], CTGTestPredicates::equals(1))
    ->assert('the user is gone', fn(CTGTestState $state) => $state->getSubject()['record'], CTGTestPredicates::isNull())
    ->assert('the membership went with them', fn(CTGTestState $state) => (int) $state->getSubject()['after'], CTGTestPredicates::equals(0))
    ->assert('and deleting again raises nothing', fn(CTGTestState $state) => $state->getSubject()['again'], CTGTestPredicates::equals('NO_THROW'))
    ;

/* ── existsWithRole ───────────────────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('existsWithRole is an exact JSON_CONTAINS match: true for a holder, false for a name nobody holds, and false for a name that is only a prefix of one that is held')
    ->stage('ask about three role names', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $usSeed($world, ['email' => 'a@example.com', 'roles' => ['user', 'editor']]);
            $world['held']   = $world['users']->existsWithRole('editor');
            $world['unheld'] = $world['users']->existsWithRole('auditor');
            $world['prefix'] = $world['users']->existsWithRole('edit');
            return $world;
        })
    ->assert('a held role is found', fn(CTGTestState $state) => $state->getSubject()['held'], CTGTestPredicates::isTrue())
    ->assert('an unheld one is not', fn(CTGTestState $state) => $state->getSubject()['unheld'], CTGTestPredicates::isFalse())
    ->assert('and a prefix of a held one is not', fn(CTGTestState $state) => $state->getSubject()['prefix'], CTGTestPredicates::isFalse())
    ;

/* ── removeRoleFromAll ────────────────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('removeRoleFromAll strips the name from every holder in one statement, returns the number of user records changed, and leaves each holder other roles and their order alone')
    ->stage('strip a role held by two of three users', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['a'] = $usSeed($world, ['email' => 'a@example.com', 'roles' => ['user', 'editor', 'auditor']]);
            $world['b'] = $usSeed($world, ['email' => 'b@example.com', 'roles' => ['editor']]);
            $world['c'] = $usSeed($world, ['email' => 'c@example.com', 'roles' => ['user']]);
            $world['changed'] = $world['users']->removeRoleFromAll('editor');
            $world['a_roles'] = $world['users']->findById($world['a'])['roles'];
            $world['b_roles'] = $world['users']->findById($world['b'])['roles'];
            $world['c_roles'] = $world['users']->findById($world['c'])['roles'];
            return $world;
        })
    ->assert('two records changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(2))
    ->assert('the holder of three keeps the other two, in order', fn(CTGTestState $state) => $state->getSubject()['a_roles'], CTGTestPredicates::equals(['user', 'auditor']))
    ->assert('the holder of one is left with []', fn(CTGTestState $state) => $state->getSubject()['b_roles'], CTGTestPredicates::equals([]))
    ->assert('and the non-holder is untouched', fn(CTGTestState $state) => $state->getSubject()['c_roles'], CTGTestPredicates::equals(['user']))
    ;

$pipelines[] = CTGStagingTest::init('removeRoleFromAll returns 0 and writes nothing when nobody holds the name')
    ->stage('strip a role nobody has', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['id'] = $usSeed($world, ['roles' => ['user'], 'updated_at' => 900]);
            $world['changed'] = $world['users']->removeRoleFromAll('nobody-holds-this');
            $world['record']  = $world['users']->findById($world['id']);
            return $world;
        })
    ->assert('no record changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(0))
    ->assert('the role list is untouched', fn(CTGTestState $state) => $state->getSubject()['record']['roles'], CTGTestPredicates::equals(['user']))
    ->assert('and updated_at was not bumped on a row nothing matched', fn(CTGTestState $state) => $state->getSubject()['record']['updated_at'], CTGTestPredicates::equals(900))
    ;

$pipelines[] = CTGStagingTest::init('removeRoleFromAll("ops_role") does NOT strip "opsxrole" — the underscore is a LIKE wildcard to JSON_SEARCH, and the escape argument is what keeps a deletion from taking a different role with it')
    ->stage('delete ops_role while another user holds opsxrole', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['holder'] = $usSeed($world, ['email' => 'holder@example.com', 'roles' => ['user', 'ops_role']]);
            $world['other']  = $usSeed($world, ['email' => 'other@example.com', 'roles' => ['user', 'opsxrole']]);
            $world['both']   = $usSeed($world, ['email' => 'both@example.com', 'roles' => ['ops_role', 'opsxrole']]);
            $world['changed']      = $world['users']->removeRoleFromAll('ops_role');
            $world['holder_roles'] = $world['users']->findById($world['holder'])['roles'];
            $world['other_roles']  = $world['users']->findById($world['other'])['roles'];
            $world['both_roles']   = $world['users']->findById($world['both'])['roles'];
            return $world;
        })
    ->assert('only the two real holders changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(2))
    ->assert('the holder lost ops_role', fn(CTGTestState $state) => $state->getSubject()['holder_roles'], CTGTestPredicates::equals(['user']))
    ->assert('the user who only held opsxrole still holds it', fn(CTGTestState $state) => $state->getSubject()['other_roles'], CTGTestPredicates::equals(['user', 'opsxrole']))
    ->assert('and the user who held both kept opsxrole', fn(CTGTestState $state) => $state->getSubject()['both_roles'], CTGTestPredicates::equals(['opsxrole']))
    ;

$pipelines[] = CTGStagingTest::init('the same escaping holds for a percent sign: removeRoleFromAll("a%b") strips only that name, never every name matching the pattern')
    ->stage('strip a role name carrying a percent sign', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['exact'] = $usSeed($world, ['email' => 'exact@example.com', 'roles' => ['a%b']]);
            $world['wide']  = $usSeed($world, ['email' => 'wide@example.com', 'roles' => ['axxxb']]);
            $world['changed'] = $world['users']->removeRoleFromAll('a%b');
            $world['exact_roles'] = $world['users']->findById($world['exact'])['roles'];
            $world['wide_roles']  = $world['users']->findById($world['wide'])['roles'];
            return $world;
        })
    ->assert('one record changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(1))
    ->assert('the literal name is gone', fn(CTGTestState $state) => $state->getSubject()['exact_roles'], CTGTestPredicates::equals([]))
    ->assert('and the name the wildcard would have matched survives', fn(CTGTestState $state) => $state->getSubject()['wide_roles'], CTGTestPredicates::equals(['axxxb']))
    ;

/* ── removeGroupFromAll ───────────────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('removeGroupFromAll deletes the group\'s membership rows, returns the number of user records changed, and leaves each member\'s other memberships in place')
    ->stage('strip one group from two of three users', function (CTGTestState $state) use ($usSeed, $usGroup) {
            $world = Staging::storages();
            $g1 = $usGroup($world, 'alpha');
            $g2 = $usGroup($world, 'beta');
            $world['g1'] = $g1;
            $world['g2'] = $g2;
            $world['a'] = $usSeed($world, ['email' => 'a@example.com']);
            $world['b'] = $usSeed($world, ['email' => 'b@example.com']);
            $world['c'] = $usSeed($world, ['email' => 'c@example.com']);
            $world['users']->update($world['a'], ['group_ids' => [$g1, $g2]]);
            $world['users']->update($world['b'], ['group_ids' => [$g1]]);
            $world['users']->update($world['c'], ['group_ids' => [$g2]]);
            $world['changed'] = $world['users']->removeGroupFromAll($g1);
            $world['a_ids'] = $world['users']->findById($world['a'])['group_ids'];
            $world['b_ids'] = $world['users']->findById($world['b'])['group_ids'];
            $world['c_ids'] = $world['users']->findById($world['c'])['group_ids'];
            $world['rows']  = Staging::scalar('SELECT COUNT(*) FROM user_group_members WHERE group_id = ?', [$g1]);
            return $world;
        })
    ->assert('two user records changed', fn(CTGTestState $state) => $state->getSubject()['changed'], CTGTestPredicates::equals(2))
    ->assert('the member of both keeps the other group', fn(CTGTestState $state) => $state->getSubject()['a_ids'] === [$state->getSubject()['g2']], CTGTestPredicates::isTrue())
    ->assert('the member of only that group is left with []', fn(CTGTestState $state) => $state->getSubject()['b_ids'], CTGTestPredicates::equals([]))
    ->assert('the non-member is untouched', fn(CTGTestState $state) => $state->getSubject()['c_ids'] === [$state->getSubject()['g2']], CTGTestPredicates::isTrue())
    ->assert('and no junction row for that group survives', fn(CTGTestState $state) => (int) $state->getSubject()['rows'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('removeGroupFromAll returns 0 for a group nobody is in, including one that does not exist')
    ->stage('strip an empty group and an absent one', function (CTGTestState $state) use ($usSeed, $usGroup) {
            $world = Staging::storages();
            $usSeed($world);
            $world['empty']  = $world['users']->removeGroupFromAll($usGroup($world, 'nobody-here'));
            $world['absent'] = $world['users']->removeGroupFromAll(4242);
            return $world;
        })
    ->assert('an empty group changes nothing', fn(CTGTestState $state) => $state->getSubject()['empty'], CTGTestPredicates::equals(0))
    ->assert('and an id naming no group changes nothing', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::equals(0))
    ;

/* ── the unknown status ───────────────────────────────────────────── */

$pipelines[] = CTGStagingTest::init('a status the library does not recognize is stored, read back verbatim, and never rewritten by an update that does not name it — VARCHAR rather than ENUM is what makes that representable')
    ->stage('store an unrecognized status and update another field', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['id'] = $usSeed($world, ['status' => 'quarantined']);
            $world['read'] = $world['users']->findById($world['id'])['status'];
            $world['users']->update($world['id'], ['name' => 'Ada', 'updated_at' => 2000]);
            $world['after']  = $world['users']->findById($world['id'])['status'];
            $world['stored'] = Staging::scalar('SELECT status FROM users WHERE id = ?', [$world['id']]);
            return $world;
        })
    ->assert('the storage returns it verbatim', fn(CTGTestState $state) => $state->getSubject()['read'], CTGTestPredicates::equals('quarantined'))
    ->assert('an unrelated update leaves it alone', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals('quarantined'))
    ->assert('and the column itself still holds it', fn(CTGTestState $state) => $state->getSubject()['stored'], CTGTestPredicates::equals('quarantined'))
    ;

/* ── the name column is 255 CHARACTERS, not 255 octets ────────────── */

$pipelines[] = CTGStagingTest::init('users.name holds 255 four-octet characters — 1020 octets — whole and untruncated: the operation-level rule counts code points because that is what VARCHAR(255) under utf8mb4 counts, and this is the case that ties the two together')
    ->stage('store a name of 255 four-octet characters and read the column back', function (CTGTestState $state) use ($usSeed) {
            $world = Staging::storages();
            $world['name'] = str_repeat("\u{1F600}", 255);
            $world['id']   = $usSeed($world, ['name' => $world['name']]);
            $world['read']   = $world['users']->findById($world['id'])['name'];
            $world['chars']  = (int) Staging::scalar('SELECT CHAR_LENGTH(name) FROM users WHERE id = ?', [$world['id']]);
            $world['octets'] = (int) Staging::scalar('SELECT OCTET_LENGTH(name) FROM users WHERE id = ?', [$world['id']]);
            return $world;
        })
    ->assert('the storage returns the name unchanged', fn(CTGTestState $state) => $state->getSubject()['read'] === $state->getSubject()['name'], CTGTestPredicates::isTrue())
    ->assert('the column holds 255 characters', fn(CTGTestState $state) => $state->getSubject()['chars'], CTGTestPredicates::equals(255))
    ->assert('and 1020 octets — the column width is characters, so the rule is characters', fn(CTGTestState $state) => $state->getSubject()['octets'], CTGTestPredicates::equals(1020))
    ;

return $pipelines;

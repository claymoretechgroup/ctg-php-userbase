<?php
declare(strict_types=1);

// Conformance: Scoped Resolution and Token Shape.
//
// Design doc "Conformance Test Cases" -> "Scoped Resolution and Token
// Shape". resolveGrants is where a role's scope flag turns into the
// shape of a token: one permission string, two lists, and a membership
// claim rendered in canonical order.
//
// The last case is stated about a token rather than about the service,
// so it goes through login on the shared world.
//
// All-fakes: CTGUserbaseFixture::permissionWorld and ::world.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// reader is unscoped; local-editor is SCOPED; global-editor is unscoped
$srRoles = static fn(): array => [
    Fixture::roleRecord('reader', ['posts:read']),
    Fixture::roleRecord('local-editor', ['posts:read', 'posts:write'], true),
    Fixture::roleRecord('global-editor', ['posts:write']),
];

$srWorld = static fn(): array => Fixture::permissionWorld(['roles' => $srRoles()]);

// The general property the doc asks for as a property, not as one case
$srDisjoint = static function (array $grants): bool {
    return array_intersect($grants['permissions'], $grants['scoped_permissions']) === [];
};

$pipelines[] = CTGTest::init('resolveGrants(["reader"], []) — all three keys present, the empty ones []')
    ->stage('resolve an unscoped role with no memberships', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['grants'] = $world['service']->resolveGrants(['reader'], []);
            return $world;
        })
    ->assert('exactly the three GRANTS keys, in order', fn(CTGTestState $state) => array_keys($state->getSubject()['grants']), CTGTestPredicates::equals(['permissions', 'scoped_permissions', 'group_ids']))
    ->assert('permissions carries the role grant', fn(CTGTestState $state) => $state->getSubject()['grants']['permissions'], CTGTestPredicates::equals(['posts:read']))
    ->assert('scoped_permissions is [] and not null', fn(CTGTestState $state) => $state->getSubject()['grants']['scoped_permissions'], CTGTestPredicates::equals([]))
    ->assert('group_ids is [] and not null', fn(CTGTestState $state) => $state->getSubject()['grants']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('and the two permission lists are disjoint', fn(CTGTestState $state) => $srDisjoint($state->getSubject()['grants']), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('resolveGrants(["local-editor"], [5]) — { permissions: [], scoped_permissions: ["posts:read", "posts:write"], group_ids: [5] }')
    ->stage('resolve a scoped role for a group member', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['grants'] = $world['service']->resolveGrants(['local-editor'], [5]);
            return $world;
        })
    ->assert('nothing arrives globally', fn(CTGTestState $state) => $state->getSubject()['grants']['permissions'], CTGTestPredicates::equals([]))
    ->assert('both permissions arrive scopewise, in order', fn(CTGTestState $state) => $state->getSubject()['grants']['scoped_permissions'], CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ->assert('the membership is echoed', fn(CTGTestState $state) => $state->getSubject()['grants']['group_ids'], CTGTestPredicates::equals([5]))
    ->assert('and the two permission lists are disjoint', fn(CTGTestState $state) => $srDisjoint($state->getSubject()['grants']), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('Global subsumes scoped. resolveGrants(["reader", "local-editor"], [5]) — posts:read appears ONLY in permissions, in neither list twice and in both lists never')
    ->stage('resolve a permission arriving both ways', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['grants'] = $world['service']->resolveGrants(['reader', 'local-editor'], [5]);
            return $world;
        })
    ->assert('permissions is exactly ["posts:read"]', fn(CTGTestState $state) => $state->getSubject()['grants']['permissions'], CTGTestPredicates::equals(['posts:read']))
    ->assert('scoped_permissions is exactly ["posts:write"]', fn(CTGTestState $state) => $state->getSubject()['grants']['scoped_permissions'], CTGTestPredicates::equals(['posts:write']))
    ->assert('group_ids is [5]', fn(CTGTestState $state) => $state->getSubject()['grants']['group_ids'], CTGTestPredicates::equals([5]))
    ->assert('posts:read appears once across both lists', fn(CTGTestState $state) => count(array_keys(array_merge($state->getSubject()['grants']['permissions'], $state->getSubject()['grants']['scoped_permissions']), 'posts:read', true)), CTGTestPredicates::equals(1))
    ->assert('and the two lists are disjoint', fn(CTGTestState $state) => $srDisjoint($state->getSubject()['grants']), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('The two lists are disjoint in every case above — asserted as a general property, not only in the case built to show it')
    ->stage('resolve every combination of the three roles against three membership shapes', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $names = ['reader', 'local-editor', 'global-editor'];
            $combinations = [];
            // every non-empty subset of the three roles, in both orders
            // the doc cares about, against three membership shapes
            foreach ([[0], [1], [2], [0, 1], [1, 0], [0, 2], [1, 2], [2, 1], [0, 1, 2]] as $indexes) {
                $combinations[] = array_map(static fn(int $one): string => $names[$one], $indexes);
            }
            $world['results'] = [];
            foreach ($combinations as $roleNames) {
                foreach ([[], [5], [1, 5]] as $memberships) {
                    $world['results'][] = $world['service']->resolveGrants($roleNames, $memberships);
                }
            }
            return $world;
        })
    ->assert('twenty-seven resolutions were taken', fn(CTGTestState $state) => $state->getSubject()['results'], CTGTestPredicates::hasCount(27))
    ->assert('the intersection of the two lists is empty in every one', fn(CTGTestState $state) => array_values(array_filter($state->getSubject()['results'], static fn(array $one): bool => array_intersect($one['permissions'], $one['scoped_permissions']) !== [])), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Monotonicity. Starting from ["local-editor"] and adding "reader": no permission is lost, and posts:read moves from scoped_permissions to permissions')
    ->stage('resolve before and after adding the unscoped role', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['before'] = $world['service']->resolveGrants(['local-editor'], [5]);
            $world['after']  = $world['service']->resolveGrants(['local-editor', 'reader'], [5]);
            return $world;
        })
    ->assert('no permission is lost across the addition', function (CTGTestState $state) {
            $subject = $state->getSubject();
            $before = array_merge($subject['before']['permissions'], $subject['before']['scoped_permissions']);
            $after  = array_merge($subject['after']['permissions'], $subject['after']['scoped_permissions']);
            return array_diff($before, $after);
        }, CTGTestPredicates::equals([]))
    ->assert('posts:read was scoped before', fn(CTGTestState $state) => in_array('posts:read', $state->getSubject()['before']['scoped_permissions'], true), CTGTestPredicates::isTrue())
    ->assert('and is global after', fn(CTGTestState $state) => in_array('posts:read', $state->getSubject()['after']['permissions'], true), CTGTestPredicates::isTrue())
    ->assert('nothing was demoted from permissions into scoped_permissions', function (CTGTestState $state) {
            $subject = $state->getSubject();
            return array_intersect($subject['before']['permissions'], $subject['after']['scoped_permissions']);
        }, CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('resolveGrants([], []) — three empty lists, not nulls and not absent keys')
    ->stage('resolve nothing at all', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['grants'] = $world['service']->resolveGrants([], []);
            return $world;
        })
    ->assert('all three keys are present', fn(CTGTestState $state) => array_keys($state->getSubject()['grants']), CTGTestPredicates::equals(['permissions', 'scoped_permissions', 'group_ids']))
    ->assert('and every one is [] rather than null', fn(CTGTestState $state) => $state->getSubject()['grants'], CTGTestPredicates::equals(['permissions' => [], 'scoped_permissions' => [], 'group_ids' => []]))
    ;

$pipelines[] = CTGTest::init('resolveGrants(["ghost"], [99]) — three empty lists except group_ids: [99]; the unknown role and the unknown group each contribute nothing, nothing is thrown, and nothing is written')
    ->stage('resolve an unknown role and an unknown group', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['threw'] = false;
            try {
                $world['grants'] = $world['service']->resolveGrants(['ghost'], [99]);
            } catch (\Throwable $error) {
                $world['threw']  = true;
                $world['grants'] = null;
            }
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('the two permission lists are empty and the membership survives', fn(CTGTestState $state) => $state->getSubject()['grants'], CTGTestPredicates::equals(['permissions' => [], 'scoped_permissions' => [], 'group_ids' => [99]]))
    ->assert('nothing was written to role storage', fn(CTGTestState $state) => $state->getSubject()['roles']->calls('update') + $state->getSubject()['roles']->calls('insert') + $state->getSubject()['roles']->calls('delete'), CTGTestPredicates::equals(0))
    ->assert('and nothing was written to group storage', fn(CTGTestState $state) => $state->getSubject()['groups']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The stored membership is echoed, not filtered. group_ids is exactly [99] — a dangling id confers no roles and is not removed by a read.')
    ->stage('resolve a dangling membership and read the claim back', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['grants'] = $world['service']->resolveGrants(['ghost'], [99]);
            return $world;
        })
    ->assert('the dangling id is still in the claim', fn(CTGTestState $state) => $state->getSubject()['grants']['group_ids'], CTGTestPredicates::equals([99]))
    ->assert('and it conferred nothing', fn(CTGTestState $state) => array_merge($state->getSubject()['grants']['permissions'], $state->getSubject()['grants']['scoped_permissions']), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('resolveGrants(["reader"], [5, 5]) — group_ids is [5]; membership is a set, so duplicates collapse')
    ->stage('resolve a duplicated membership', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['grants'] = $world['service']->resolveGrants(['reader'], [5, 5]);
            return $world;
        })
    ->assert('the duplicate collapsed', fn(CTGTestState $state) => $state->getSubject()['grants']['group_ids'], CTGTestPredicates::equals([5]))
    ;

$pipelines[] = CTGTest::init('Membership is rendered in canonical order. resolveGrants(["reader"], [5, 1]) — group_ids is [1, 5], ascending by id, and two users with the same memberships produce byte-identical claims')
    ->stage('resolve the same membership stated in two orders', function (CTGTestState $state) use ($srWorld) {
            $world = $srWorld();
            $world['descending'] = $world['service']->resolveGrants(['reader'], [5, 1]);
            $world['ascending']  = $world['service']->resolveGrants(['reader'], [1, 5]);
            return $world;
        })
    ->assert('the claim is ascending by id, not the order the input gave', fn(CTGTestState $state) => $state->getSubject()['descending']['group_ids'], CTGTestPredicates::equals([1, 5]))
    ->assert('and the two orders produce byte-identical claims', fn(CTGTestState $state) => json_encode($state->getSubject()['descending']) === json_encode($state->getSubject()['ascending']), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('A user holding ["local-editor"] logs in: permissions is [] and scoped_permissions contains posts:write. A user holding ["global-editor"] logs in: the reverse. The same string, two forms, decided by the role.')
    ->stage('log both users in and read their access tokens', function (CTGTestState $state) use ($srRoles) {
            $world = Fixture::world([
                'roles' => $srRoles(),
                'users' => [
                    Fixture::userRecord(['id' => 'u1', 'email' => 'local@example.com', 'roles' => ['local-editor']]),
                    Fixture::userRecord(['id' => 'u2', 'email' => 'global@example.com', 'roles' => ['global-editor']]),
                ],
            ]);
            $local = $world['auth']->login([
                'email' => 'local@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $global = $world['auth']->login([
                'email' => 'global@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['local']  = $world['jwt']->verify($local['state']['access_token']);
            $world['global'] = $world['jwt']->verify($global['state']['access_token']);
            return $world;
        })
    ->assert('the scoped holder carries nothing globally', fn(CTGTestState $state) => $state->getSubject()['local']['permissions'], CTGTestPredicates::equals([]))
    ->assert('and carries posts:write scopewise', fn(CTGTestState $state) => in_array('posts:write', $state->getSubject()['local']['scoped_permissions'], true), CTGTestPredicates::isTrue())
    ->assert('the unscoped holder carries posts:write globally', fn(CTGTestState $state) => $state->getSubject()['global']['permissions'], CTGTestPredicates::equals(['posts:write']))
    ->assert('and carries nothing scopewise', fn(CTGTestState $state) => $state->getSubject()['global']['scoped_permissions'], CTGTestPredicates::equals([]))
    ;

return $pipelines;

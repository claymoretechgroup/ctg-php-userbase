<?php
declare(strict_types=1);

// Conformance: Permission Resolution, and Effective Roles and Group
// Resolution.
//
// Design doc "Conformance Test Cases" -> "Permission Resolution" and
// "Effective Roles and Group Resolution". Both sections are stated
// against CTGPermissionService directly, so these pipelines build the
// three RBAC storages and the service over them and nothing else —
// no world, no ops, no token.
//
// NOTE: the doc's `effectiveRoles([], [0])` case asserts BOTH halves of
//       "zero is an ordinary identifier". CTGMemoryGroupStorage assigns
//       ids from a counter starting at 1, so a group with id 0 cannot be
//       constructed through it at all; the second half is bound against
//       a minimal test-local GroupStorage that holds one group at id 0.
//       See DECISIONS "## Tests".
//
// All-fakes: CTGUserbaseFixture::permissionWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\GroupStorage;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// The role storage every Permission Resolution case runs against
$prRoles = static fn(): array => [
    Fixture::roleRecord('editor', ['posts:read', 'posts:write']),
    Fixture::roleRecord('author', ['posts:read', 'posts:publish']),
    Fixture::roleRecord('empty', []),
];

// The three groups the Effective Roles cases add on top
$prGroups = static fn(): array => [
    Fixture::groupRecord('east', ['editor']),               // id 1
    Fixture::groupRecord('west', ['author', 'editor']),     // id 2
    Fixture::groupRecord('hollow', []),                     // id 3
];

$prWorld = static function (bool $withGroups = false) use ($prRoles, $prGroups): array {
    return Fixture::permissionWorld([
        'roles'  => $prRoles(),
        'groups' => $withGroups ? $prGroups() : [],
    ]);
};

// Nothing was written to either storage, in the form the doc states it
$prWroteNothing = static function (array $subject): bool {
    return $subject['roles']->calls('insert') === 0
        && $subject['roles']->calls('update') === 0
        && $subject['roles']->calls('delete') === 0
        && $subject['groups']->modifiedIds() === []
        && $subject['groups']->calls('insert') === 0;
};

/* Permission Resolution */

$pipelines[] = CTGTest::init('resolvePermissions([]) — returns []')
    ->stage('resolve an empty role list', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['result'] = $world['service']->resolvePermissions([]);
            return $world;
        })
    ->assert('the result is the empty list', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["editor"]) — returns ["posts:read", "posts:write"]')
    ->stage('resolve one role', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['result'] = $world['service']->resolvePermissions(['editor']);
            return $world;
        })
    ->assert('the role permissions in their stored order', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ;

$pipelines[] = CTGTest::init('Dedup across roles: resolvePermissions(["editor", "author"]) — exactly three entries, posts:read once, order by first occurrence')
    ->stage('resolve two overlapping roles', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['result'] = $world['service']->resolvePermissions(['editor', 'author']);
            return $world;
        })
    ->assert('exactly the three permissions in first-occurrence order', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['posts:read', 'posts:write', 'posts:publish']))
    ->assert('three entries, not four', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(3))
    ->assert('posts:read appears once despite both roles granting it', fn(CTGTestState $state) => count(array_keys($state->getSubject()['result'], 'posts:read', true)), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["author", "editor"]) — the input order determines the output order')
    ->stage('resolve the same two roles the other way round', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['result'] = $world['service']->resolvePermissions(['author', 'editor']);
            return $world;
        })
    ->assert('author first, then editor own remaining permission', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['posts:read', 'posts:publish', 'posts:write']))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["empty"]) — returns []')
    ->stage('resolve a role granting nothing', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['result'] = $world['service']->resolvePermissions(['empty']);
            return $world;
        })
    ->assert('the result is the empty list', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Unknown role resolves to nothing: resolvePermissions(["ghost"]) — returns [], throws nothing, and writes nothing to any storage')
    ->stage('resolve a name no role storage holds', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['threw']  = false;
            try {
                $world['result'] = $world['service']->resolvePermissions(['ghost']);
            } catch (\Throwable $error) {
                $world['threw']  = true;
                $world['result'] = null;
            }
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('the result is the empty list', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([]))
    ->assert('and nothing was written to any storage', fn(CTGTestState $state) => $prWroteNothing($state->getSubject()), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["editor", "ghost"]) — the unknown name is skipped and the known one still resolves')
    ->stage('resolve a known and an unknown name together', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['result'] = $world['service']->resolvePermissions(['editor', 'ghost']);
            return $world;
        })
    ->assert('only the known role contributes', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["admin"]) — the sixteen reserved administration permissions in their stated order, with empty role storage')
    ->stage('resolve the reserved admin role against empty role storage', function (CTGTestState $state) {
            $world = Fixture::permissionWorld();
            $world['result'] = $world['service']->resolvePermissions(['admin']);
            return $world;
        })
    ->assert('exactly the sixteen, in order', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(Fixture::ADMIN_PERMISSIONS))
    ->assert('sixteen entries', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(16))
    ->assert('and role storage held nothing', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["user"]) — the six reserved self-service permissions in their stated order, with empty role storage')
    ->stage('resolve the reserved user role against empty role storage', function (CTGTestState $state) {
            $world = Fixture::permissionWorld();
            $world['result'] = $world['service']->resolvePermissions(['user']);
            return $world;
        })
    ->assert('exactly the six, in order', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(Fixture::USER_PERMISSIONS))
    ->assert('six entries', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(6))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["admin", "editor"]) — the sixteen reserved permissions followed by posts:read and posts:write')
    ->stage('resolve a reserved role and a stored one', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            $world['result'] = $world['service']->resolvePermissions(['admin', 'editor']);
            return $world;
        })
    ->assert('the reserved sixteen first, then the stored role', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(array_merge(Fixture::ADMIN_PERMISSIONS, ['posts:read', 'posts:write'])))
    ->assert('eighteen entries', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(18))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["user", "admin"]) — the six self-service permissions followed by the sixteen administration permissions, twenty-two entries with no overlap')
    ->stage('resolve both reserved roles', function (CTGTestState $state) {
            $world = Fixture::permissionWorld();
            $world['result'] = $world['service']->resolvePermissions(['user', 'admin']);
            return $world;
        })
    ->assert('the six then the sixteen, in order', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(array_merge(Fixture::USER_PERMISSIONS, Fixture::ADMIN_PERMISSIONS)))
    ->assert('twenty-two entries', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(22))
    ->assert('and no entry appears twice — the two sets do not overlap', fn(CTGTestState $state) => count(array_unique($state->getSubject()['result'])), CTGTestPredicates::equals(22))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(["ghost"]) where ghost was never created — returns [], throws nothing, writes nothing (the unknown-role rule is still reachable via a name written directly to storage)')
    ->stage('resolve a name written onto a user record that no role storage ever held', function (CTGTestState $state) {
            // The name reaches resolution the way it reaches it in
            // production now that deletion cascades: it was written
            // directly to a user record, never created as a role.
            $world = Fixture::permissionWorld(['roles' => [Fixture::roleRecord('editor', ['posts:read'])]]);
            $world['threw']  = false;
            try {
                $world['result'] = $world['service']->resolvePermissions(['ghost']);
            } catch (\Throwable $error) {
                $world['threw']  = true;
                $world['result'] = null;
            }
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('the result is the empty list', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([]))
    ->assert('the role storage was not repaired', fn(CTGTestState $state) => $prWroteNothing($state->getSubject()), CTGTestPredicates::isTrue())
    ;

/* Effective Roles and Group Resolution */

$pipelines[] = CTGTest::init('effectiveRoles([], []) — returns []')
    ->stage('resolve nothing from nothing', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->effectiveRoles([], []);
            return $world;
        })
    ->assert('the result is the empty list', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('effectiveRoles(["editor"], []) — returns ["editor"]')
    ->stage('resolve a direct role with no memberships', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->effectiveRoles(['editor'], []);
            return $world;
        })
    ->assert('the direct role, unchanged', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('effectiveRoles([], [1]) — returns ["editor"]; a user with no direct roles draws everything from their group')
    ->stage('resolve from a group alone', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->effectiveRoles([], [1]);
            return $world;
        })
    ->assert('the group confers its role', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('effectiveRoles(["author"], [1]) — returns ["author", "editor"]; direct roles first, then group-conferred')
    ->stage('resolve a direct role and a group', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->effectiveRoles(['author'], [1]);
            return $world;
        })
    ->assert('direct first, then conferred', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['author', 'editor']))
    ;

$pipelines[] = CTGTest::init('Dedup across paths: effectiveRoles(["editor"], [1]) — exactly one entry. Holding a role directly and through a group holds it once.')
    ->stage('resolve a role held both ways', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->effectiveRoles(['editor'], [1]);
            return $world;
        })
    ->assert('exactly one entry', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::hasCount(1))
    ->assert('and it is editor', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('effectiveRoles([], [1, 2]) — returns ["editor", "author"]; group order determines order, and editor appears once')
    ->stage('resolve two overlapping groups', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->effectiveRoles([], [1, 2]);
            return $world;
        })
    ->assert('group order decides, dedup by first occurrence', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['editor', 'author']))
    ->assert('editor appears once despite both groups conferring it', fn(CTGTestState $state) => count(array_keys($state->getSubject()['result'], 'editor', true)), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('effectiveRoles([], [3]) — returns []; a group conferring nothing contributes nothing')
    ->stage('resolve a group with no roles', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->effectiveRoles([], [3]);
            return $world;
        })
    ->assert('the result is the empty list', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('Unknown group resolves to nothing: effectiveRoles([], [99]) — returns [], throws nothing, and writes nothing to any storage')
    ->stage('resolve a membership naming no group', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['threw']  = false;
            try {
                $world['result'] = $world['service']->effectiveRoles([], [99]);
            } catch (\Throwable $error) {
                $world['threw']  = true;
                $world['result'] = null;
            }
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('the result is the empty list', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals([]))
    ->assert('and nothing was written to any storage', fn(CTGTestState $state) => $prWroteNothing($state->getSubject()), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('effectiveRoles(["editor"], [99]) — returns ["editor"]; the unknown id is skipped and the direct role still resolves')
    ->stage('resolve a direct role with a dangling membership', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->effectiveRoles(['editor'], [99]);
            return $world;
        })
    ->assert('the direct role survives the dangling id', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('effectiveRoles([], [0]) — returns [] if no group has id 0, and resolves that group roles if one does. Zero is an ordinary identifier, not a sentinel; both halves.')
    ->stage('half one: no group holds id 0', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['absent'] = $world['service']->effectiveRoles([], [0]);
            return $world;
        })
    ->assert('id 0 naming no group contributes nothing', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::equals([]))
    ->stage('half two: a group really does hold id 0', function (CTGTestState $state) {
            // CTGMemoryGroupStorage assigns ids from a counter starting
            // at 1, so a group at id 0 is unconstructible through it.
            // This is the minimum GroupStorage that can hold one.
            $groups = new class implements GroupStorage {
                private array $_records = [
                    0 => ['id' => 0, 'name' => 'zero', 'roles' => ['editor'], 'created_at' => 0, 'updated_at' => 0],
                ];
                public function findById(int $id): ?array { return $this->_records[$id] ?? null; }
                public function findByName(string $name): ?array {
                    foreach ($this->_records as $one) { if ($one['name'] === $name) { return $one; } }
                    return null;
                }
                public function list(): array { return array_values($this->_records); }
                public function listByIds(array $ids): array {
                    return array_values(array_filter($this->_records, fn(array $one): bool => in_array($one['id'], $ids, true)));
                }
                public function insert(array $record): int { throw new \RuntimeException('read-only fixture'); }
                public function update(int $id, array $fields): void { throw new \RuntimeException('read-only fixture'); }
                public function delete(int $id): void { throw new \RuntimeException('read-only fixture'); }
                public function removeRoleFromAll(string $roleName): int { throw new \RuntimeException('read-only fixture'); }
            };
            $subject = $state->getSubject();
            $service = \CTG\Userbase\Services\CTGPermissionService::init([
                'roles'       => $subject['roles'],
                'groups'      => $groups,
                'permissions' => $subject['permissions'],
            ]);
            $subject['present'] = $service->effectiveRoles([], [0]);
            return $subject;
        })
    ->assert('id 0 naming a group resolves that group roles', fn(CTGTestState $state) => $state->getSubject()['present'], CTGTestPredicates::equals(['editor']))
    ;

$pipelines[] = CTGTest::init('resolvePermissions(effectiveRoles([], [1])) — returns ["posts:read", "posts:write"]; a group member resolves exactly what the role confers')
    ->stage('resolve a group member permissions end to end', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld(true);
            $world['result'] = $world['service']->resolvePermissions(
                $world['service']->effectiveRoles([], [1])
            );
            return $world;
        })
    ->assert('exactly what the conferred role grants', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ;

return $pipelines;

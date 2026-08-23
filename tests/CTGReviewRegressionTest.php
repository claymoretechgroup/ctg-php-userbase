<?php
declare(strict_types=1);

// Regressions found by the independent implementation review (see
// DECISIONS-08-22-26.md -> "## Review"). Every pipeline here fails against
// the code as it stood at f74cc89 and passes against the fix.
//
// All-fakes for the operation-layer cases; no staging gate, because none of
// them needs a real connection.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Services\CTGAdminOps;
use CTG\Userbase\Services\CTGPermissionService;
use CTG\Userbase\Endpoints\CTGUserbaseValidators;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

/* -----------------------------------------------------------------------
 * 1. deleteRole's cascades run BEFORE the registry row is removed.
 *
 * With the user-side cascade throwing, the old order left the role row
 * DELETED and the holder still carrying the name — so re-creating that
 * name silently re-conferred the NEW permissions on a user nobody had
 * granted them to, which the design doc's Rejected Paths table declares
 * impossible ("Re-creating a deleted role to restore its holders | Not
 * possible; deletion cascaded the name out of every user record").
 * --------------------------------------------------------------------- */

$rvWorld = static fn(): array => Fixture::adminWorld([
    'permissions' => [Fixture::permissionRecord('posts:read'), Fixture::permissionRecord('posts:write')],
    'roles'       => [Fixture::roleRecord('ops', ['posts:read'])],
    'groups'      => [Fixture::groupRecord('east', ['ops'])],
    'users'       => [Fixture::userRecord([
        'id' => 'u1', 'email' => 'holder@example.com', 'roles' => ['user', 'ops'], 'group_ids' => [1],
    ])],
]);

$pipelines[] = CTGTest::init('deleteRole with the user-side cascade throwing leaves the role PRESENT, not absent-with-holders — the cascades run before the registry row goes')
    ->stage('arm users.removeRoleFromAll and delete the role', function (CTGTestState $state) use ($rvWorld) {
            $world = $rvWorld();
            $world['users']->throwOn('removeRoleFromAll');
            $world['threw'] = false;
            try {
                $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'ops']);
            } catch (\Throwable) {
                $world['threw'] = true;
            }
            return $world;
        })
    ->assert('the cascade failure surfaced', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::equals(true))
    ->assert('the role row is still present', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('ops') !== null, CTGTestPredicates::equals(true))
    ->assert('and the holder still carries a name that still resolves', fn(CTGTestState $state) => $state->getSubject()['permission_service']->resolvePermissions(['ops']), CTGTestPredicates::equals(['posts:read']))
    ;

$pipelines[] = CTGTest::init('A role deleted while the user-side cascade fails cannot be re-created into a back door: the holder does not silently acquire the re-created role\'s new permissions')
    ->stage('fail the cascade, then re-create the same name with different permissions', function (CTGTestState $state) use ($rvWorld) {
            $world = $rvWorld();
            $world['users']->throwOn('removeRoleFromAll');
            try {
                $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'ops']);
            } catch (\Throwable) {
            }
            $world['users']->throwOn('removeRoleFromAll', false);
            $world['recreate'] = Fixture::type(fn() => $world['admin_ops']->createRole([
                'actor' => Fixture::admin(), 'name' => 'ops',
                'permissions' => ['posts:write'], 'scoped' => false,
            ]));
            $user = $world['users']->findById('u1');
            $world['granted'] = $world['permission_service']->resolveGrants($user['roles'], $user['group_ids']);
            return $world;
        })
    ->assert('re-creating the name is refused, because the role was never removed', fn(CTGTestState $state) => $state->getSubject()['recreate'], CTGTestPredicates::equals('ROLE_ALREADY_EXISTS'))
    ->assert('and the holder did not acquire posts:write', fn(CTGTestState $state) => in_array('posts:write', $state->getSubject()['granted']['permissions'], true), CTGTestPredicates::equals(false))
    ;

$pipelines[] = CTGTest::init('The reordering is invisible on the success path: deleteRole still strips the name from the holder, from the conferring group, and from the registry')
    ->stage('delete the role with nothing armed', function (CTGTestState $state) use ($rvWorld) {
            $world = $rvWorld();
            $world['admin_ops']->deleteRole(['actor' => Fixture::admin(), 'name' => 'ops']);
            return $world;
        })
    ->assert('the registry row is gone', fn(CTGTestState $state) => $state->getSubject()['roles']->findByName('ops'), CTGTestPredicates::equals(null))
    ->assert('the holder no longer carries it', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['roles'], CTGTestPredicates::equals(['user']))
    ->assert('the group no longer confers it', fn(CTGTestState $state) => $state->getSubject()['groups']->findById(1)['roles'], CTGTestPredicates::equals([]))
    ->assert('the user-side cascade still ran exactly once', fn(CTGTestState $state) => $state->getSubject()['users']->calls('removeRoleFromAll'), CTGTestPredicates::equals(1))
    ->assert('and the group-side cascade still ran exactly once', fn(CTGTestState $state) => $state->getSubject()['groups']->calls('removeRoleFromAll'), CTGTestPredicates::equals(1))
    ;

/* -----------------------------------------------------------------------
 * 2. NAME_PATTERN is anchored at the true end of subject.
 *
 * PCRE's `$` also matches immediately before a final newline, so the `$`
 * form accepted "editor\n" — and "admin\n", which _rejectReservedRole's
 * strict comparison does not catch.
 * --------------------------------------------------------------------- */

$pipelines[] = CTGTest::init('A role or group name carrying a trailing newline is refused — PCRE\'s $ matches before a final newline and \z does not')
    ->stage('build an admin world', fn(CTGTestState $state) => Fixture::adminWorld([]))
    ->assert('the raw predicate refuses "editor\n"', fn(CTGTestState $state) => CTGUserbaseValidators::isName("editor\n"), CTGTestPredicates::equals(false))
    ->assert('the raw predicate refuses "admin\n"', fn(CTGTestState $state) => CTGUserbaseValidators::isName("admin\n"), CTGTestPredicates::equals(false))
    ->assert('and still accepts an ordinary name', fn(CTGTestState $state) => CTGUserbaseValidators::isName('editor'), CTGTestPredicates::equals(true))
    ->assert('and still accepts the 64-character maximum', fn(CTGTestState $state) => CTGUserbaseValidators::isName(str_repeat('a', 64)), CTGTestPredicates::equals(true))
    ->assert('and still refuses 65 characters', fn(CTGTestState $state) => CTGUserbaseValidators::isName(str_repeat('a', 65)), CTGTestPredicates::equals(false))
    ->assert('createRole("admin\n") is INVALID_ARGUMENT, not a role beside the reserved one', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->createRole([
            'actor' => Fixture::admin(), 'name' => "admin\n", 'permissions' => [], 'scoped' => false,
        ])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('createGroup("east\n") is INVALID_ARGUMENT', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->createGroup([
            'actor' => Fixture::admin(), 'name' => "east\n",
        ])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and no role row was written', fn(CTGTestState $state) => $state->getSubject()['roles']->list(), CTGTestPredicates::equals([]))
    ;

/* -----------------------------------------------------------------------
 * 3. Release Gate 1: no storage class reads the platform clock.
 * --------------------------------------------------------------------- */

$pipelines[] = CTGTest::init('Release Gate 1: no file under src/ outside Util reaches for the platform clock or the platform CSPRNG')
    ->stage('grep the tree', function (CTGTestState $state) {
            $hits = [];
            $root = dirname(__DIR__) . '/src';
            $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root));
            foreach ($it as $file) {
                if ($file->getExtension() !== 'php') {
                    continue;
                }
                $path = $file->getPathname();
                if (str_contains($path, '/src/Util/')) {
                    continue;   // the default port implementations are where these belong
                }
                foreach (file($path) as $number => $line) {
                    $code = preg_replace('#//.*$#', '', $line);
                    if (preg_match('/(?<![\w>$])(time|microtime|hrtime|random_bytes|random_int|mt_rand|uniqid)\s*\(/', (string) $code) === 1) {
                        $hits[] = basename($path) . ':' . ($number + 1);
                    }
                }
            }
            sort($hits);
            return $hits;
        })
    ->assert('there are no hits outside src/Util', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::equals([]))
    ;

/* -----------------------------------------------------------------------
 * 4. Release Gate 9: scoped_permissions is read in the four sanctioned
 *    places and nowhere else.
 * --------------------------------------------------------------------- */

$pipelines[] = CTGTest::init('Release Gate 9: every call site reading scoped_permissions lives in CTGPermissionService or in one of the two filtered listings')
    ->stage('grep for the claim key', function (CTGTestState $state) {
            $hits = [];
            foreach (['Services/CTGAuthOps.php', 'Services/CTGAdminOps.php', 'Services/CTGPermissionService.php',
                      'Services/CTGTokenLifecycle.php', 'Endpoints/CTGUserbaseHTTP.php'] as $rel) {
                $path = dirname(__DIR__) . '/src/' . $rel;
                foreach (file($path) as $number => $line) {
                    $code = preg_replace('#//.*$#', '', $line);
                    if (str_contains((string) $code, "'scoped_permissions'")) {
                        $hits[] = basename($path);
                    }
                }
            }
            return array_count_values($hits);
        })
    // CTGAuthOps must never read it at all; CTGAdminOps reads it exactly twice,
    // in adminListUsers and listGroups — the two filtered listings the gate names
    ->assert('CTGAuthOps never reads it', fn(CTGTestState $state) => $state->getSubject()['CTGAuthOps.php'] ?? 0, CTGTestPredicates::equals(0))
    ->assert('CTGAdminOps reads it exactly twice, in the two filtered listings', fn(CTGTestState $state) => $state->getSubject()['CTGAdminOps.php'] ?? 0, CTGTestPredicates::equals(2))
    ->assert('CTGTokenLifecycle never reads it', fn(CTGTestState $state) => $state->getSubject()['CTGTokenLifecycle.php'] ?? 0, CTGTestPredicates::equals(0))
    ->assert('and CTGUserbaseHTTP never reads it', fn(CTGTestState $state) => $state->getSubject()['CTGUserbaseHTTP.php'] ?? 0, CTGTestPredicates::equals(0))
    ;

/* -----------------------------------------------------------------------
 * 5. A scoped-only actor holding EVERY admin permission in scoped form
 *    cannot reach a global grant through any single operation.
 * --------------------------------------------------------------------- */

$svScoped = static fn(): array => Fixture::actor([
    'sub' => 'scoped-actor', 'permissions' => [], 'group_ids' => [1],
    'scoped_permissions' => CTGPermissionService::ADMIN_PERMISSIONS,
]);

$pipelines[] = CTGTest::init('A scoped-only holder of all sixteen admin permissions cannot widen: every route that would place GLOBAL authority is PERMISSION_DENIED')
    ->stage('build a world the scoped actor shares a group with', function (CTGTestState $state) {
            $world = Fixture::adminWorld([
                'permissions' => [Fixture::permissionRecord('posts:read')],
                'roles'       => [Fixture::roleRecord('weak', ['users:read'], true)],
                'groups'      => [Fixture::groupRecord('east', [])],
                'users'       => [Fixture::userRecord([
                    'id' => 'u1', 'email' => 'target@example.com', 'roles' => ['user'], 'group_ids' => [1],
                ])],
            ]);
            return $world;
        })
    ->assert('createRole in unscoped form', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->createRole([
            'actor' => $svScoped(), 'name' => 'r1', 'permissions' => ['users:read'], 'scoped' => false,
        ])), CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('createRole at all — roles:create is targetless', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->createRole([
            'actor' => $svScoped(), 'name' => 'r2', 'permissions' => [], 'scoped' => true,
        ])), CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('createPermission — targetless', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->createPermission([
            'actor' => $svScoped(), 'name' => 'app:new',
        ])), CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('createGroup — targetless', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->createGroup([
            'actor' => $svScoped(), 'name' => 'west',
        ])), CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('adminCreateUser — targetless', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->adminCreateUser([
            'actor' => $svScoped(), 'email' => 'new@example.com', 'password' => Fixture::PASSWORD,
        ])), CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('flipping a scoped role to unscoped', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->updateRole([
            'actor' => $svScoped(), 'name' => 'weak', 'permissions' => ['users:read'], 'scoped' => false,
        ])), CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('granting a shared-group user the reserved admin role', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['admin_ops']->adminUpdateUser([
            'actor' => $svScoped(), 'user_id' => 'u1', 'roles' => ['admin'],
        ])), CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and nothing was written to the role registry', fn(CTGTestState $state) => count($state->getSubject()['roles']->list()), CTGTestPredicates::equals(1))
    ;

return $pipelines;

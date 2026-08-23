<?php
declare(strict_types=1);

// Conformance: hasPermission, hasPermissionInAnyForm, hasPermissionOver.
//
// Design doc "Conformance Test Cases" -> "hasPermission" and
// "hasPermissionInAnyForm and hasPermissionOver". All three predicates
// are pure on the arrays they are handed: the sections are as much
// about what they do NOT do (expand wildcards, fold case, read storage)
// as about what they answer.
//
// NOTE: the claim arrays here are written out literally rather than
//       built through CTGFixedGrants wherever the case is ABOUT a
//       missing or malformed claim key — the fixture builder always
//       produces all ten keys, which is the opposite of what those
//       cases need.
//
// All-fakes: CTGUserbaseFixture::permissionWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$ppService = static fn(): array => Fixture::permissionWorld();

// A world whose every storage double throws on every method it carries
$ppArmed = static fn(): array => Fixture::armAll(Fixture::permissionWorld(), ['roles', 'groups', 'permissions']);

// The actor the second half of the section is written against
$ppActorA = static fn(): array => Fixture::actor([
    'permissions'        => ['users:delete'],
    'scoped_permissions' => ['users:read'],
    'group_ids'          => [1, 2],
]);

/* hasPermission */

$pipelines[] = CTGTest::init('hasPermission({ permissions: ["users:read"] }, "users:read") — true')
    ->stage('ask for a permission the actor holds', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermission(Fixture::actor(['permissions' => ['users:read']]), 'users:read');
            return $world;
        })
    ->assert('true', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('hasPermission({ permissions: ["users:read"] }, "users:write") — false')
    ->stage('ask for a permission the actor does not hold', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermission(Fixture::actor(['permissions' => ['users:read']]), 'users:write');
            return $world;
        })
    ->assert('false', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('hasPermission({ permissions: [] }, "users:read") — false')
    ->stage('ask an actor holding nothing', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermission(Fixture::actor(['permissions' => []]), 'users:read');
            return $world;
        })
    ->assert('false', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('hasPermission({ permissions: ["users:*"] }, "users:read") — false. There is no wildcard expansion; users:* is a literal permission.')
    ->stage('ask whether a star expands', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermission(Fixture::actor(['permissions' => ['users:*']]), 'users:read');
            return $world;
        })
    ->assert('false — nothing expands', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('hasPermission({ permissions: ["users:*"] }, "users:*") — true')
    ->stage('ask for the literal star string', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermission(Fixture::actor(['permissions' => ['users:*']]), 'users:*');
            return $world;
        })
    ->assert('true — it is an ordinary string like any other', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('hasPermission({ permissions: ["Users:Read"] }, "users:read") — false; matching is exact and case-sensitive')
    ->stage('ask with the case changed', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermission(Fixture::actor(['permissions' => ['Users:Read']]), 'users:read');
            return $world;
        })
    ->assert('false — nothing is folded', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('Claims with no permissions key — false, not an error')
    ->stage('ask a claim array missing the key entirely', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $claims = Fixture::actor(['permissions' => ['users:read']]);
            unset($claims['permissions']);
            $world['threw'] = false;
            try {
                $world['result'] = $world['service']->hasPermission($claims, 'users:read');
            } catch (\Throwable $error) {
                $world['threw']  = true;
                $world['result'] = null;
            }
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('and the answer is false', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('Claims whose permissions is a string rather than a list — false')
    ->stage('ask a claim array whose permissions is a bare string', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $claims = Fixture::actor();
            $claims['permissions'] = 'users:read';
            $world['threw'] = false;
            try {
                $world['result'] = $world['service']->hasPermission($claims, 'users:read');
            } catch (\Throwable $error) {
                $world['threw']  = true;
                $world['result'] = null;
            }
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('and the answer is false', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The call performs no storage access: run it with every storage double configured to throw on any method, and it still returns correctly')
    ->stage('ask both a true and a false question against armed storage', function (CTGTestState $state) use ($ppArmed) {
            $world = $ppArmed();
            $actor = Fixture::actor(['permissions' => ['users:read']]);
            $world['threw'] = false;
            try {
                $world['held']   = $world['service']->hasPermission($actor, 'users:read');
                $world['unheld'] = $world['service']->hasPermission($actor, 'users:write');
            } catch (\Throwable $error) {
                $world['threw'] = true;
            }
            return $world;
        })
    ->assert('no storage double fired', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('the held permission still answers true', fn(CTGTestState $state) => $state->getSubject()['held'], CTGTestPredicates::isTrue())
    ->assert('the unheld one still answers false', fn(CTGTestState $state) => $state->getSubject()['unheld'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('A scoped permission never satisfies it. hasPermission({ permissions: [], scoped_permissions: ["users:read"] }, "users:read") — false')
    ->stage('ask for a permission the actor holds only scopewise', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermission(Fixture::actor([
                'permissions' => [], 'scoped_permissions' => ['users:read'],
            ]), 'users:read');
            return $world;
        })
    ->assert('false — hasPermission reads permissions and nothing else', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

/* hasPermissionInAnyForm and hasPermissionOver */

$pipelines[] = CTGTest::init('hasPermissionInAnyForm(A, "users:delete") — true (global)')
    ->stage('ask stage one for a globally held permission', function (CTGTestState $state) use ($ppService, $ppActorA) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermissionInAnyForm($ppActorA(), 'users:delete');
            return $world;
        })
    ->assert('true', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('hasPermissionInAnyForm(A, "users:read") — true (scoped)')
    ->stage('ask stage one for a scopewise held permission', function (CTGTestState $state) use ($ppService, $ppActorA) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermissionInAnyForm($ppActorA(), 'users:read');
            return $world;
        })
    ->assert('true — either list satisfies stage one', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('hasPermissionInAnyForm(A, "users:create") — false')
    ->stage('ask stage one for a permission held in neither form', function (CTGTestState $state) use ($ppService, $ppActorA) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermissionInAnyForm($ppActorA(), 'users:create');
            return $world;
        })
    ->assert('false', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('hasPermissionInAnyForm({}, "users:read") — false; absence never grants, and neither list being present is not an error')
    ->stage('ask stage one of an empty claim array', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['threw'] = false;
            try {
                $world['result'] = $world['service']->hasPermissionInAnyForm([], 'users:read');
            } catch (\Throwable $error) {
                $world['threw']  = true;
                $world['result'] = null;
            }
            return $world;
        })
    ->assert('nothing was thrown', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('and the answer is false', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('Global reaches everything: hasPermissionOver(A, "users:delete", []) — true, and hasPermissionOver(A, "users:delete", [9]) — true')
    ->stage('ask stage two of a global holder, against no target groups and a foreign one', function (CTGTestState $state) use ($ppService, $ppActorA) {
            $world = $ppService();
            $actor = $ppActorA();
            $world['targetless'] = $world['service']->hasPermissionOver($actor, 'users:delete', []);
            $world['foreign']    = $world['service']->hasPermissionOver($actor, 'users:delete', [9]);
            return $world;
        })
    ->assert('a target in no group is still reachable', fn(CTGTestState $state) => $state->getSubject()['targetless'], CTGTestPredicates::isTrue())
    ->assert('and so is a target in a group the actor is not in', fn(CTGTestState $state) => $state->getSubject()['foreign'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('Scoped needs overlap: hasPermissionOver(A, "users:read", [2]) — true; hasPermissionOver(A, "users:read", [3]) — false')
    ->stage('ask stage two of a scoped holder, overlapping and not', function (CTGTestState $state) use ($ppService, $ppActorA) {
            $world = $ppService();
            $actor = $ppActorA();
            $world['overlapping'] = $world['service']->hasPermissionOver($actor, 'users:read', [2]);
            $world['disjoint']    = $world['service']->hasPermissionOver($actor, 'users:read', [3]);
            return $world;
        })
    ->assert('a shared group is enough', fn(CTGTestState $state) => $state->getSubject()['overlapping'], CTGTestPredicates::isTrue())
    ->assert('and no shared group is not', fn(CTGTestState $state) => $state->getSubject()['disjoint'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('hasPermissionOver(A, "users:read", [3, 1]) — true; one shared id is enough and neither side need be a subset of the other')
    ->stage('ask stage two against a partially overlapping membership', function (CTGTestState $state) use ($ppService, $ppActorA) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermissionOver($ppActorA(), 'users:read', [3, 1]);
            return $world;
        })
    ->assert('true on the single shared id', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('A target in no group is unreachable by scoped authority: hasPermissionOver(A, "users:read", []) — false')
    ->stage('ask stage two of a scoped holder against a target in no group', function (CTGTestState $state) use ($ppService, $ppActorA) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermissionOver($ppActorA(), 'users:read', []);
            return $world;
        })
    ->assert('false — an empty target membership can only be satisfied globally', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('An actor in no group has no scoped reach: hasPermissionOver({ permissions: [], scoped_permissions: ["users:read"], group_ids: [] }, "users:read", [1]) — false')
    ->stage('ask stage two of a scoped holder belonging to nothing', function (CTGTestState $state) use ($ppService) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermissionOver(Fixture::actor([
                'permissions' => [], 'scoped_permissions' => ['users:read'], 'group_ids' => [],
            ]), 'users:read', [1]);
            return $world;
        })
    ->assert('false — an empty actor membership makes the intersection unsatisfiable', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('hasPermissionOver(A, "users:create", [1]) — false; overlap does not manufacture a permission the actor does not hold')
    ->stage('ask stage two for a permission held in neither form, with overlap', function (CTGTestState $state) use ($ppService, $ppActorA) {
            $world = $ppService();
            $world['result'] = $world['service']->hasPermissionOver($ppActorA(), 'users:create', [1]);
            return $world;
        })
    ->assert('false', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('Both predicates perform no storage access: run them with every storage double configured to throw on any method')
    ->stage('ask both predicates, both ways, against armed storage', function (CTGTestState $state) use ($ppArmed, $ppActorA) {
            $world = $ppArmed();
            $actor = $ppActorA();
            $world['threw'] = false;
            try {
                $world['any_true']  = $world['service']->hasPermissionInAnyForm($actor, 'users:read');
                $world['any_false'] = $world['service']->hasPermissionInAnyForm($actor, 'users:create');
                $world['over_true'] = $world['service']->hasPermissionOver($actor, 'users:read', [2]);
                $world['over_false'] = $world['service']->hasPermissionOver($actor, 'users:read', [3]);
            } catch (\Throwable $error) {
                $world['threw'] = true;
            }
            return $world;
        })
    ->assert('no storage double fired', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::isFalse())
    ->assert('and all four answers are the ones the earlier cases pinned', fn(CTGTestState $state) => [
            $state->getSubject()['any_true'], $state->getSubject()['any_false'],
            $state->getSubject()['over_true'], $state->getSubject()['over_false'],
        ], CTGTestPredicates::equals([true, false, true, false]))
    ;

return $pipelines;

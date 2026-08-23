<?php
declare(strict_types=1);

// Staging: CTGMySQLRefreshTokenStorage against real MySQL.
//
// The rotation chain is the part of this contract a real database
// changes: `revokeChain` is two statements inside one transaction — a
// recursive CTE collecting the transitive closure over parent_id /
// replaced_by_id in both directions, then an UPDATE over the collected
// ids with `revoked_at IS NULL` on the UPDATE and not on the SELECT.
// That predicate placement is the whole of the count semantics, and it
// is what these cases pin. `uq_refresh_parent` is the other one: it is
// the design doc's "unique constraint on parent_id", made concrete, and
// it is what makes two concurrent rotations resolve to one successor.

require_once __DIR__ . '/CTGStagingFixture.php';

use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Tests\CTGStagingFixture as Staging;
use CTG\Userbase\Tests\CTGStagingTest;

$pipelines = [];

// The refresh token record shape, in Data Shapes key order
$rtKeys = [
    'id', 'user_id', 'token_hash', 'expires_at', 'revoked_at', 'replaced_by_id',
    'parent_id', 'access_jti', 'user_agent', 'ip', 'created_at', 'last_used_at',
];

// Seeds a user and returns its id — refresh rows carry a user_id, and
// while no foreign key enforces it the cases read better against a real
// one.
$rtUser = static fn(array $world, string $email = 'user@example.com'): string
    => $world['users']->insert(Staging::userRecord(['email' => $email]));

// Builds a three-link rotation chain t1 -> t2 -> t3 the way
// rotateRefreshToken does: insert the successor naming its parent, then
// revoke the predecessor naming its replacement.
$rtChain = static function (array $world, string $userId): array {
    $t1 = $world['refresh_tokens']->insert(Staging::refreshRecord($userId, ['token_hash' => hash('sha256', 'rt1')]));
    $t2 = $world['refresh_tokens']->insert(Staging::refreshRecord($userId, ['token_hash' => hash('sha256', 'rt2'), 'parent_id' => $t1]));
    $world['refresh_tokens']->revoke($t1, 1100, $t2);
    $t3 = $world['refresh_tokens']->insert(Staging::refreshRecord($userId, ['token_hash' => hash('sha256', 'rt3'), 'parent_id' => $t2]));
    $world['refresh_tokens']->revoke($t2, 1200, $t3);
    return [$t1, $t2, $t3];
};

$pipelines[] = CTGStagingTest::init('insert assigns a hex id; findById and findByHash both return the whole record, every Data Shapes key present and correctly typed')
    ->stage('insert one token and read it back two ways', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $world['id']     = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1')]));
            $world['by_id']   = $world['refresh_tokens']->findById($world['id']);
            $world['by_hash'] = $world['refresh_tokens']->findByHash(hash('sha256', 'rt1'));
            return $world;
        })
    ->assert('the returned id is bin2hex of sixteen octets', fn(CTGTestState $state) => $state->getSubject()['id'], Staging::isHexId())
    ->assert('the record carries the twelve keys in Data Shapes order', fn(CTGTestState $state) => array_keys($state->getSubject()['by_id']), CTGTestPredicates::equals($rtKeys))
    ->assert('the hash lookup finds the same record', fn(CTGTestState $state) => $state->getSubject()['by_hash'] === $state->getSubject()['by_id'], CTGTestPredicates::isTrue())
    ->assert('expires_at is an int', fn(CTGTestState $state) => $state->getSubject()['by_id']['expires_at'], CTGTestPredicates::isType('integer'))
    ->assert('an unset revoked_at is null with the key present', fn(CTGTestState $state) => $state->getSubject()['by_id']['revoked_at'], CTGTestPredicates::isNull())
    ->assert('an unset last_used_at is null too', fn(CTGTestState $state) => $state->getSubject()['by_id']['last_used_at'], CTGTestPredicates::isNull())
    ->assert('and the device columns round-trip', fn(CTGTestState $state) => [$state->getSubject()['by_id']['ip'], $state->getSubject()['by_id']['user_agent']], CTGTestPredicates::equals(['203.0.113.7', 'staging-agent']))
    ;

$pipelines[] = CTGStagingTest::init('findById and findByHash return null for a token that is not stored')
    ->stage('look up an absent id and an absent hash', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $world['refresh_tokens']->insert(Staging::refreshRecord($rtUser($world), ['token_hash' => hash('sha256', 'rt1')]));
            $world['by_id']   = $world['refresh_tokens']->findById(str_repeat('0', 32));
            $world['by_hash'] = $world['refresh_tokens']->findByHash(hash('sha256', 'not-issued'));
            return $world;
        })
    ->assert('an absent id is null', fn(CTGTestState $state) => $state->getSubject()['by_id'], CTGTestPredicates::isNull())
    ->assert('and an unissued hash is null', fn(CTGTestState $state) => $state->getSubject()['by_hash'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGStagingTest::init('the token hash is unique: two rows cannot carry the same hash, and the refusal reaches the caller as CTGDBError')
    ->stage('insert the same hash twice', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1')]));
            $world['second'] = Staging::threw(fn() => $world['refresh_tokens']->insert(
                Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1')])
            ));
            $world['count'] = Staging::scalar('SELECT COUNT(*) FROM refresh_tokens');
            return $world;
        })
    ->assert('the second insert threw CTGDBError', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ->assert('and one row survives', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('uq_refresh_parent admits one successor per token: the second insert naming the same parent is refused, which is what makes two concurrent rotations resolve to one winner')
    ->stage('rotate the same token twice', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $world['parent'] = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1')]));
            $world['winner'] = $world['refresh_tokens']->insert(Staging::refreshRecord($user, [
                'token_hash' => hash('sha256', 'rt2'), 'parent_id' => $world['parent'],
            ]));
            $world['loser'] = Staging::threw(fn() => $world['refresh_tokens']->insert(Staging::refreshRecord($user, [
                'token_hash' => hash('sha256', 'rt3'), 'parent_id' => $world['parent'],
            ])));
            $world['successors'] = Staging::scalar('SELECT COUNT(*) FROM refresh_tokens WHERE parent_id = ?', [$world['parent']]);
            return $world;
        })
    ->assert('the first rotation succeeded', fn(CTGTestState $state) => $state->getSubject()['winner'], Staging::isHexId())
    ->assert('the second was refused as CTGDBError', fn(CTGTestState $state) => $state->getSubject()['loser'], CTGTestPredicates::equals(\CTG\DB\CTGDBError::class))
    ->assert('and exactly one successor exists', fn(CTGTestState $state) => (int) $state->getSubject()['successors'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGStagingTest::init('a NULL parent_id is not constrained by uq_refresh_parent — every root token carries one, and there is no limit on how many roots a user has')
    ->stage('insert three root tokens for one user', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $world['threw'] = Staging::threw(function () use ($world, $user) {
                foreach (['rt1', 'rt2', 'rt3'] as $seed) {
                    $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', $seed)]));
                }
            });
            $world['count'] = Staging::scalar('SELECT COUNT(*) FROM refresh_tokens WHERE parent_id IS NULL');
            return $world;
        })
    ->assert('nothing was refused', fn(CTGTestState $state) => $state->getSubject()['threw'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and all three roots are stored', fn(CTGTestState $state) => (int) $state->getSubject()['count'], CTGTestPredicates::equals(3))
    ;

$pipelines[] = CTGStagingTest::init('markUsed stamps last_used_at and touches nothing else; markUsed of an absent id is a no-op')
    ->stage('mark a token used, then mark an id that is not there', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $world['id'] = $world['refresh_tokens']->insert(Staging::refreshRecord($rtUser($world), ['token_hash' => hash('sha256', 'rt1')]));
            $world['refresh_tokens']->markUsed($world['id'], 1500);
            $world['record'] = $world['refresh_tokens']->findById($world['id']);
            $world['absent'] = Staging::threw(fn() => $world['refresh_tokens']->markUsed(str_repeat('0', 32), 1500));
            return $world;
        })
    ->assert('last_used_at is the stamped instant', fn(CTGTestState $state) => $state->getSubject()['record']['last_used_at'], CTGTestPredicates::equals(1500))
    ->assert('the token is still live', fn(CTGTestState $state) => $state->getSubject()['record']['revoked_at'], CTGTestPredicates::isNull())
    ->assert('and marking an absent id raises nothing', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGStagingTest::init('revoke stamps revoked_at, and records the replacement when it is given one — the two halves of a rotation')
    ->stage('revoke one token bare and one with a successor', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $world['bare']      = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1')]));
            $world['rotated']   = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt2')]));
            $world['successor'] = $world['refresh_tokens']->insert(Staging::refreshRecord($user, [
                'token_hash' => hash('sha256', 'rt3'), 'parent_id' => $world['rotated'],
            ]));
            $world['refresh_tokens']->revoke($world['bare'], 1300);
            $world['refresh_tokens']->revoke($world['rotated'], 1400, $world['successor']);
            $world['bare_record']    = $world['refresh_tokens']->findById($world['bare']);
            $world['rotated_record'] = $world['refresh_tokens']->findById($world['rotated']);
            $world['absent']         = Staging::threw(fn() => $world['refresh_tokens']->revoke(str_repeat('0', 32), 1400));
            return $world;
        })
    ->assert('the bare revocation stamped the instant', fn(CTGTestState $state) => $state->getSubject()['bare_record']['revoked_at'], CTGTestPredicates::equals(1300))
    ->assert('and left replaced_by_id null', fn(CTGTestState $state) => $state->getSubject()['bare_record']['replaced_by_id'], CTGTestPredicates::isNull())
    ->assert('the rotation stamped its own instant', fn(CTGTestState $state) => $state->getSubject()['rotated_record']['revoked_at'], CTGTestPredicates::equals(1400))
    ->assert('and recorded the successor', fn(CTGTestState $state) => $state->getSubject()['rotated_record']['replaced_by_id'] === $state->getSubject()['successor'], CTGTestPredicates::isTrue())
    ->assert('revoking an absent id raises nothing', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGStagingTest::init('listActiveByUser returns the user\'s unrevoked, unexpired tokens ordered by created_at ascending — and [] for a user with none')
    ->stage('seed live, revoked and expired tokens for two users', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world, 'a@example.com');
            $other = $rtUser($world, 'b@example.com');
            $world['later'] = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt2'), 'created_at' => 900]));
            $world['early'] = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1'), 'created_at' => 100]));
            $world['dead']  = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt3'), 'created_at' => 200]));
            $world['refresh_tokens']->revoke($world['dead'], 950);
            $world['refresh_tokens']->insert(Staging::refreshRecord($user, [
                'token_hash' => hash('sha256', 'rt4'), 'created_at' => 300, 'expires_at' => 999,
            ]));
            $world['refresh_tokens']->insert(Staging::refreshRecord($other, ['token_hash' => hash('sha256', 'rt5')]));
            $world['active'] = $world['refresh_tokens']->listActiveByUser($user, 1000);
            $world['none']   = $world['refresh_tokens']->listActiveByUser(str_repeat('0', 32), 1000);
            return $world;
        })
    ->assert('only the two live tokens come back', fn(CTGTestState $state) => $state->getSubject()['active'], CTGTestPredicates::hasCount(2))
    ->assert('ordered by created_at ascending', fn(CTGTestState $state) => array_column($state->getSubject()['active'], 'created_at'), CTGTestPredicates::equals([100, 900]))
    ->assert('the revoked one is absent', fn(CTGTestState $state) => in_array($state->getSubject()['dead'], array_column($state->getSubject()['active'], 'id'), true), CTGTestPredicates::isFalse())
    ->assert('every returned row belongs to the asked-for user', fn(CTGTestState $state) => array_values(array_unique(array_column($state->getSubject()['active'], 'user_id'))), CTGTestPredicates::hasCount(1))
    ->assert('and a user with no tokens gets []', fn(CTGTestState $state) => $state->getSubject()['none'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGStagingTest::init('revokeChain walks the rotation chain in BOTH directions from the token it is given and revokes every member — presenting a spent middle link revokes the ancestor and the descendant alike')
    ->stage('revoke the chain from its middle link', function (CTGTestState $state) use ($rtUser, $rtChain) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            [$t1, $t2, $t3] = $rtChain($world, $user);
            $world['t1'] = $t1;
            $world['t2'] = $t2;
            $world['t3'] = $t3;
            // t1 and t2 were revoked by the rotations themselves; only t3 is live.
            $world['revoked'] = $world['refresh_tokens']->revokeChain($t2, 2000);
            $world['r1'] = $world['refresh_tokens']->findById($t1)['revoked_at'];
            $world['r2'] = $world['refresh_tokens']->findById($t2)['revoked_at'];
            $world['r3'] = $world['refresh_tokens']->findById($t3)['revoked_at'];
            return $world;
        })
    ->assert('the call revoked only the link that was still live', fn(CTGTestState $state) => $state->getSubject()['revoked'], CTGTestPredicates::equals(1))
    ->assert('the already-revoked ancestor keeps its ORIGINAL instant', fn(CTGTestState $state) => $state->getSubject()['r1'], CTGTestPredicates::equals(1100))
    ->assert('so does the already-revoked middle link', fn(CTGTestState $state) => $state->getSubject()['r2'], CTGTestPredicates::equals(1200))
    ->assert('and the descendant is revoked at this call\'s instant', fn(CTGTestState $state) => $state->getSubject()['r3'], CTGTestPredicates::equals(2000))
    ;

$pipelines[] = CTGStagingTest::init('revokeChain returns the number of rows THIS call revoked: a wholly live chain returns its full length, and revoking it a second time returns 0')
    ->stage('revoke a live three-link chain twice', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $t1 = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1')]));
            $t2 = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt2'), 'parent_id' => $t1]));
            $t3 = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt3'), 'parent_id' => $t2]));
            $world['t1'] = $t1;
            $world['t3'] = $t3;
            $world['first']  = $world['refresh_tokens']->revokeChain($t1, 2000);
            $world['second'] = $world['refresh_tokens']->revokeChain($t3, 3000);
            $world['live']   = Staging::scalar('SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL');
            $world['stamps'] = array_map(
                static fn(array $row): int => (int) $row['revoked_at'],
                Staging::rows('SELECT revoked_at FROM refresh_tokens ORDER BY token_hash')
            );
            return $world;
        })
    ->assert('the first call revoked all three', fn(CTGTestState $state) => $state->getSubject()['first'], CTGTestPredicates::equals(3))
    ->assert('the second call revoked none — chain membership is not the same as being revoked by this call', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(0))
    ->assert('no token is live', fn(CTGTestState $state) => (int) $state->getSubject()['live'], CTGTestPredicates::equals(0))
    ->assert('and the second call did not restamp the first call\'s instant', fn(CTGTestState $state) => array_values(array_unique($state->getSubject()['stamps'])), CTGTestPredicates::equals([2000]))
    ;

$pipelines[] = CTGStagingTest::init('revokeChain touches only its own chain, and returns 0 for a token that is not stored')
    ->stage('revoke one of two independent chains, then an absent id', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $a1 = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'a1')]));
            $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'a2'), 'parent_id' => $a1]));
            $world['b1'] = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'b1')]));
            $world['revoked'] = $world['refresh_tokens']->revokeChain($a1, 2000);
            $world['absent']  = $world['refresh_tokens']->revokeChain(str_repeat('0', 32), 2000);
            $world['other']   = $world['refresh_tokens']->findById($world['b1'])['revoked_at'];
            return $world;
        })
    ->assert('the chain of two was revoked', fn(CTGTestState $state) => $state->getSubject()['revoked'], CTGTestPredicates::equals(2))
    ->assert('the unrelated token is still live', fn(CTGTestState $state) => $state->getSubject()['other'], CTGTestPredicates::isNull())
    ->assert('and a token that is not there revokes nothing', fn(CTGTestState $state) => $state->getSubject()['absent'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('revokeAllForUser revokes every live token of one user, counts only what it changed, honours exceptId, and leaves other users alone')
    ->stage('revoke a user\'s sessions except the current one', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world, 'a@example.com');
            $other = $rtUser($world, 'b@example.com');
            $keep = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'keep')]));
            $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'drop1')]));
            $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'drop2')]));
            $dead = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'dead')]));
            $world['refresh_tokens']->revoke($dead, 1500);
            $world['stranger'] = $world['refresh_tokens']->insert(Staging::refreshRecord($other, ['token_hash' => hash('sha256', 'stranger')]));
            $world['keep']    = $keep;
            $world['revoked'] = $world['refresh_tokens']->revokeAllForUser($user, 2000, $keep);
            $world['kept']     = $world['refresh_tokens']->findById($keep)['revoked_at'];
            $world['stranger_state'] = $world['refresh_tokens']->findById($world['stranger'])['revoked_at'];
            $world['dead_state']     = $world['refresh_tokens']->findById($dead)['revoked_at'];
            $world['again']          = $world['refresh_tokens']->revokeAllForUser($user, 3000, $keep);
            return $world;
        })
    ->assert('the two live tokens were revoked, and the already-revoked one was not recounted', fn(CTGTestState $state) => $state->getSubject()['revoked'], CTGTestPredicates::equals(2))
    ->assert('the excepted token is still live', fn(CTGTestState $state) => $state->getSubject()['kept'], CTGTestPredicates::isNull())
    ->assert('the already-revoked token keeps its original instant', fn(CTGTestState $state) => $state->getSubject()['dead_state'], CTGTestPredicates::equals(1500))
    ->assert('the other user\'s token is untouched', fn(CTGTestState $state) => $state->getSubject()['stranger_state'], CTGTestPredicates::isNull())
    ->assert('and a second sweep finds nothing left to revoke', fn(CTGTestState $state) => $state->getSubject()['again'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGStagingTest::init('revokeAllForUser with no exception revokes the whole set, including the token the caller is holding')
    ->stage('revoke every session of a user', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            foreach (['rt1', 'rt2'] as $seed) {
                $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', $seed)]));
            }
            $world['revoked'] = $world['refresh_tokens']->revokeAllForUser($user, 2000);
            $world['active']  = $world['refresh_tokens']->listActiveByUser($user, 2000);
            return $world;
        })
    ->assert('both were revoked', fn(CTGTestState $state) => $state->getSubject()['revoked'], CTGTestPredicates::equals(2))
    ->assert('and nothing is active afterwards', fn(CTGTestState $state) => $state->getSubject()['active'], CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGStagingTest::init('bindAccessJTI writes the session identity binding on the real column and findByAccessJTI reads it back over the whole table — unbound records carry NULL, an unknown jti finds nothing, and a re-bind is a no-op rather than a write failure')
    ->stage('insert two tokens, bind one, then re-bind it', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $world['first']  = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1')]));
            $world['second'] = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt2')]));
            $world['jtiA']   = str_repeat('a', 32);
            $world['jtiB']   = str_repeat('b', 32);
            $world['refresh_tokens']->bindAccessJTI($world['first'], $world['jtiA']);
            $world['bound']    = $world['refresh_tokens']->findByAccessJTI($world['jtiA']);
            $world['unbound']  = $world['refresh_tokens']->findById($world['second']);
            $world['unknown']  = $world['refresh_tokens']->findByAccessJTI(str_repeat('c', 32));
            $world['rebind']   = Staging::threw(fn() => $world['refresh_tokens']->bindAccessJTI($world['first'], $world['jtiB']));
            $world['rebound']  = $world['refresh_tokens']->findByAccessJTI($world['jtiB']);
            $world['stale']    = $world['refresh_tokens']->findByAccessJTI($world['jtiA']);
            $world['ghost']    = Staging::threw(fn() => $world['refresh_tokens']->bindAccessJTI(str_repeat('0', 32), str_repeat('d', 32)));
            return $world;
        })
    ->assert('the bound record comes back', fn(CTGTestState $state) => $state->getSubject()['bound'], CTGTestPredicates::isNotNull())
    ->assert('and it is the record that was bound', fn(CTGTestState $state) => $state->getSubject()['bound']['id'] === $state->getSubject()['first'], CTGTestPredicates::isTrue())
    ->assert('carrying the jti on the column', fn(CTGTestState $state) => $state->getSubject()['bound']['access_jti'] === $state->getSubject()['jtiA'], CTGTestPredicates::isTrue())
    ->assert('an unbound record carries NULL', fn(CTGTestState $state) => $state->getSubject()['unbound']['access_jti'], CTGTestPredicates::isNull())
    ->assert('a jti nothing was bound to finds nothing', fn(CTGTestState $state) => $state->getSubject()['unknown'], CTGTestPredicates::isNull())
    ->assert('a re-bind raises nothing', fn(CTGTestState $state) => $state->getSubject()['rebind'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and moves the binding forward', fn(CTGTestState $state) => $state->getSubject()['rebound']['id'] === $state->getSubject()['first'], CTGTestPredicates::isTrue())
    ->assert('leaving the old jti naming nothing', fn(CTGTestState $state) => $state->getSubject()['stale'], CTGTestPredicates::isNull())
    ->assert('and binding an id nothing minted raises nothing', fn(CTGTestState $state) => $state->getSubject()['ghost'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGStagingTest::init('findByAccessJTI applies no revoked_at or expires_at predicate — a revoked record still answers which record a token named')
    ->stage('bind a token, then revoke it', function (CTGTestState $state) use ($rtUser) {
            $world = Staging::storages();
            $user  = $rtUser($world);
            $world['id']  = $world['refresh_tokens']->insert(Staging::refreshRecord($user, ['token_hash' => hash('sha256', 'rt1')]));
            $world['jti'] = str_repeat('e', 32);
            $world['refresh_tokens']->bindAccessJTI($world['id'], $world['jti']);
            $world['refresh_tokens']->revoke($world['id'], 1600);
            $world['found'] = $world['refresh_tokens']->findByAccessJTI($world['jti']);
            return $world;
        })
    ->assert('the revoked record still comes back', fn(CTGTestState $state) => $state->getSubject()['found'], CTGTestPredicates::isNotNull())
    ->assert('and it is the one that was bound', fn(CTGTestState $state) => $state->getSubject()['found']['id'] === $state->getSubject()['id'], CTGTestPredicates::isTrue())
    ->assert('carrying its revocation', fn(CTGTestState $state) => $state->getSubject()['found']['revoked_at'], CTGTestPredicates::equals(1600))
    ;

return $pipelines;

<?php
declare(strict_types=1);

// Conformance: JWT — Issue.
//
// Design doc "Conformance Test Cases" -> "JWT — Issue". One pipeline per
// case, in doc order. The signer signs what it is handed: it does not
// resolve roles, does not read groups, and does not enforce the two
// permission lists' disjointness.
//
// All-fakes: fixed clock at 1000, scripted random so the jti is exact.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Services\CTGJWTService;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGScriptedRandom;

$pipelines = [];

// The sixteen octets every jti in this file is derived from, and the
// lowercase hex encoding the service must produce from them.
$jiOctets = "\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xAA\xBB\xCC\xDD\xEE\xFF";
$jiJTI    = '00112233445566778899aabbccddeeff';

// A configured signer at clock 1000, whose random source yields the
// sixteen octets above and then a distinguishable second draw.
$jiService = static function (array $overrides = []) use ($jiOctets): CTGJWTService {
    return CTGJWTService::init(array_merge([
        'algorithm'      => 'HS256',
        'keyring'        => ['v1' => str_repeat('k', 32)],
        'active_key_id'  => 'v1',
        'issuer'         => 'ctg-userbase',
        'audience'       => 'ctg-userbase-api',
        'leeway_seconds' => 30,
        'clock'          => CTGFixedClock::init(['now' => 1000]),
        'random'         => CTGScriptedRandom::init(['octets' => $jiOctets . str_repeat("\x01", 256)]),
    ], $overrides));
};

// The decoded JOSE header of an issued token.
$jiHeader = static function (string $token): array {
    $segment = explode('.', $token)[0] ?? '';
    $json = base64_decode(strtr($segment, '-_', '+/') . str_repeat('=', (4 - strlen($segment) % 4) % 4), true);
    return is_string($json) ? (array) json_decode($json, true) : [];
};

// The type an issue() call threw, or 'NO_THROW'.
$jiType = static function (callable $call): string {
    try {
        $call();
        return 'NO_THROW';
    } catch (CTGUserbaseError $e) {
        return $e->type;
    }
};

$jiFullGrants = ['permissions' => ['posts:read'], 'scoped_permissions' => ['posts:write'], 'group_ids' => [7]];
$jiEmptyGrants = ['permissions' => [], 'scoped_permissions' => [], 'group_ids' => []];

// ── The canonical issue ────────────────────────────────────────

$pipelines[] = CTGTest::init('issue("u1", {permissions, scoped_permissions, group_ids}, "full", 900) at clock 1000 — the claim map and the header')
    ->stage('issue', fn(CTGTestState $state) => $jiService()->issue('u1', $jiFullGrants, 'full', 900))
    ->assert('the result carries a token and the claims that were signed', fn(CTGTestState $state) => array_keys($state->getSubject()), CTGTestPredicates::equals(['token', 'claims']))
    ->assert('the claim map is exactly the ten claims, in shape order', fn(CTGTestState $state) => $state->getSubject()['claims'], CTGTestPredicates::equals([
            'iss'                => 'ctg-userbase',
            'aud'                => 'ctg-userbase-api',
            'sub'                => 'u1',
            'permissions'        => ['posts:read'],
            'scoped_permissions' => ['posts:write'],
            'group_ids'          => [7],
            'scope'              => 'full',
            'iat'                => 1000,
            'exp'                => 1900,
            'jti'                => $jiJTI,
        ]))
    ->assert('exp is iat + ttl', fn(CTGTestState $state) => $state->getSubject()['claims']['exp'] - $state->getSubject()['claims']['iat'], CTGTestPredicates::equals(900))
    ->assert('the jti is 32 hex characters', fn(CTGTestState $state) => $state->getSubject()['claims']['jti'], CTGTestPredicates::matchesPattern('/^[0-9a-f]{32}$/'))
    ->assert('the header carries the configured algorithm', fn(CTGTestState $state) => $jiHeader($state->getSubject()['token'])['alg'] ?? null, CTGTestPredicates::equals('HS256'))
    ->assert('the header carries kid equal to active_key_id', fn(CTGTestState $state) => $jiHeader($state->getSubject()['token'])['kid'] ?? null, CTGTestPredicates::equals('v1'))
    ->assert('the token is three dot-separated segments', fn(CTGTestState $state) => count(explode('.', $state->getSubject()['token'])), CTGTestPredicates::equals(3))
    ;

$pipelines[] = CTGTest::init('the issued claim map contains no `role` key')
    ->stage('issue', fn(CTGTestState $state) => $jiService()->issue('u1', $jiFullGrants, 'full', 900))
    ->assert('no role key in the returned claims', fn(CTGTestState $state) => array_key_exists('role', $state->getSubject()['claims']), CTGTestPredicates::isFalse())
    ->assert('no role key in the signed payload either', function (CTGTestState $state) use ($jiHeader) {
            $segment = explode('.', $state->getSubject()['token'])[1];
            $json = base64_decode(strtr($segment, '-_', '+/') . str_repeat('=', (4 - strlen($segment) % 4) % 4), true);
            return array_key_exists('role', (array) json_decode((string) $json, true));
        }, CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('issue with empty grants and scope "mfa_pending" — all three list claims are present and are empty lists, not absent')
    ->stage('issue', fn(CTGTestState $state) => $jiService()->issue('u1', $jiEmptyGrants, 'mfa_pending', 300))
    ->assert('the permissions key exists', fn(CTGTestState $state) => array_key_exists('permissions', $state->getSubject()['claims']), CTGTestPredicates::isTrue())
    ->assert('the scoped_permissions key exists', fn(CTGTestState $state) => array_key_exists('scoped_permissions', $state->getSubject()['claims']), CTGTestPredicates::isTrue())
    ->assert('the group_ids key exists', fn(CTGTestState $state) => array_key_exists('group_ids', $state->getSubject()['claims']), CTGTestPredicates::isTrue())
    ->assert('each of the three is [], never null', fn(CTGTestState $state) => [
            $state->getSubject()['claims']['permissions'],
            $state->getSubject()['claims']['scoped_permissions'],
            $state->getSubject()['claims']['group_ids'],
        ], CTGTestPredicates::equals([[], [], []]))
    ->assert('the scope claim is mfa_pending', fn(CTGTestState $state) => $state->getSubject()['claims']['scope'], CTGTestPredicates::equals('mfa_pending'))
    ->assert('exp is 1300', fn(CTGTestState $state) => $state->getSubject()['claims']['exp'], CTGTestPredicates::equals(1300))
    ;

// ── Rejections ─────────────────────────────────────────────────

$pipelines[] = CTGTest::init('issue("u1", {permissions: []}, "full", 900) — rejected, INVALID_ARGUMENT; the Grants structure requires all three keys')
    ->assert('permissions alone is rejected', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', ['permissions' => []], 'full', 900)), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('a missing group_ids is rejected', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', ['permissions' => [], 'scoped_permissions' => []], 'full', 900)), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('a missing scoped_permissions is rejected', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', ['permissions' => [], 'group_ids' => []], 'full', 900)), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('all three present is accepted', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, 'full', 900)), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('issue with scope "admin_only" — rejected, TOKEN_SCOPE_INVALID')
    ->assert('an unknown scope is rejected', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, 'admin_only', 900)), CTGTestPredicates::equals('TOKEN_SCOPE_INVALID'))
    ->assert('the empty string is not a scope either', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, '', 900)), CTGTestPredicates::equals('TOKEN_SCOPE_INVALID'))
    ;

$pipelines[] = CTGTest::init('issue with extra claim {sub: "u2"} — rejected, INVALID_ARGUMENT (reserved claim in extras)')
    ->assert('sub in extras is rejected', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, 'full', 900, ['sub' => 'u2'])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('an unreserved extra claim is accepted', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, 'full', 900, ['tenant' => 'acme'])), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('issue with extra claim {permissions: ["x"]} — rejected, INVALID_ARGUMENT (permissions is a reserved claim)')
    ->assert('permissions in extras is rejected', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, 'full', 900, ['permissions' => ['x']])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('issue with extra claim {scoped_permissions: ["x"]}, and the same with {group_ids: [1]} — each rejected, INVALID_ARGUMENT')
    ->assert('scoped_permissions in extras is rejected', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, 'full', 900, ['scoped_permissions' => ['x']])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('group_ids in extras is rejected', fn(CTGTestState $state) => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, 'full', 900, ['group_ids' => [1]])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('every reserved claim name is refused in extras', fn(CTGTestState $state) => array_values(array_unique(array_map(
            fn(string $claim): string => $jiType(fn() => $jiService()->issue('u1', $jiEmptyGrants, 'full', 900, [$claim => 'x'])),
            ['iss', 'aud', 'sub', 'permissions', 'scoped_permissions', 'group_ids', 'scope', 'iat', 'exp', 'jti']
        ))), CTGTestPredicates::equals(['INVALID_ARGUMENT']))
    ;

// ── The deliberate non-enforcement ─────────────────────────────

$pipelines[] = CTGTest::init('issue does not enforce disjointness — handed the same string in both lists, it signs both')
    ->stage('issue overlapping grants', fn(CTGTestState $state) => $jiService()->issue('u1', [
            'permissions'        => ['posts:read', 'posts:write'],
            'scoped_permissions' => ['posts:write'],
            'group_ids'          => [1],
        ], 'full', 900))
    ->assert('the global list is signed as handed', fn(CTGTestState $state) => $state->getSubject()['claims']['permissions'], CTGTestPredicates::equals(['posts:read', 'posts:write']))
    ->assert('the scoped list is signed as handed, overlap and all', fn(CTGTestState $state) => $state->getSubject()['claims']['scoped_permissions'], CTGTestPredicates::equals(['posts:write']))
    ->assert('the overlapping string really is in both', fn(CTGTestState $state) => array_intersect($state->getSubject()['claims']['permissions'], $state->getSubject()['claims']['scoped_permissions']), CTGTestPredicates::satisfies(static fn(mixed $shared): bool => is_array($shared) && array_values($shared) === ['posts:write']))
    ;

// ── The jti is the scripted octets, in lowercase hex ────────────

$pipelines[] = CTGTest::init('with scripted random returning 16 known octets, the issued jti is exactly their lowercase hex encoding — 32 characters')
    ->stage('issue', fn(CTGTestState $state) => $jiService()->issue('u1', $jiEmptyGrants, 'full', 900))
    ->assert('the jti is the hex of the scripted octets', fn(CTGTestState $state) => $state->getSubject()['claims']['jti'], CTGTestPredicates::equals($jiJTI))
    ->assert('it is 32 characters', fn(CTGTestState $state) => strlen($state->getSubject()['claims']['jti']), CTGTestPredicates::equals(32))
    ->assert('it is lowercase', fn(CTGTestState $state) => $state->getSubject()['claims']['jti'] === strtolower($state->getSubject()['claims']['jti']), CTGTestPredicates::isTrue())
    ->assert('exactly 16 octets were drawn for it', function (CTGTestState $state) use ($jiOctets) {
            $random = CTGScriptedRandom::init(['octets' => $jiOctets . str_repeat("\x01", 256)]);
            CTGJWTService::init([
                'algorithm' => 'HS256', 'keyring' => ['v1' => str_repeat('k', 32)],
                'active_key_id' => 'v1', 'issuer' => 'ctg-userbase',
                'audience' => 'ctg-userbase-api', 'leeway_seconds' => 30,
                'clock' => CTGFixedClock::init(['now' => 1000]), 'random' => $random,
            ])->issue('u1', ['permissions' => [], 'scoped_permissions' => [], 'group_ids' => []], 'full', 900);
            return $random->consumed();
        }, CTGTestPredicates::equals(16))
    ;

// ── Construction, restated under Issue ─────────────────────────

$pipelines[] = CTGTest::init('Construction with algorithm: "RS256" — rejected, SIGNING_KEY_INVALID')
    ->assert('rejected at construction', fn(CTGTestState $state) => $jiType(fn() => $jiService(['algorithm' => 'RS256'])), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ;

$pipelines[] = CTGTest::init('Construction with active_key_id absent from the keyring — rejected, SIGNING_KEY_INVALID')
    ->assert('rejected at construction', fn(CTGTestState $state) => $jiType(fn() => $jiService(['active_key_id' => 'v9'])), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ;

$pipelines[] = CTGTest::init('Construction with a 16-octet keyring secret — rejected, SIGNING_KEY_INVALID')
    ->assert('rejected at construction', fn(CTGTestState $state) => $jiType(fn() => $jiService(['keyring' => ['v1' => str_repeat('k', 16)]])), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ;

// ── activeKeyId ────────────────────────────────────────────────

$pipelines[] = CTGTest::init('activeKeyId returns the key id used for signing')
    ->stage('construct over a two-key keyring', fn(CTGTestState $state) => $jiService([
            'keyring' => ['v1' => str_repeat('k', 32), 'v2' => str_repeat('j', 32)],
            'active_key_id' => 'v2',
        ]))
    ->assert('activeKeyId is v2', fn(CTGTestState $state) => $state->getSubject()->activeKeyId(), CTGTestPredicates::equals('v2'))
    ->assert('and the header kid agrees with it', fn(CTGTestState $state) => $jiHeader($state->getSubject()->issue('u1', ['permissions' => [], 'scoped_permissions' => [], 'group_ids' => []], 'full', 900)['token'])['kid'] ?? null, CTGTestPredicates::equals('v2'))
    ;

return $pipelines;

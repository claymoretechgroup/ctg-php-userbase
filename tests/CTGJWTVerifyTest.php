<?php
declare(strict_types=1);

// Conformance: JWT — Verify.
//
// Design doc "Conformance Test Cases" -> "JWT — Verify". One pipeline
// per case, in doc order, against verify()'s ordered steps: algorithm
// before key selection, key selection before signature, signature before
// any claim is read.
//
// Tokens that must be MALFORMED in a specific way — alg none, alg HS512,
// no kid, a missing claim, a tampered signature — are forged here rather
// than issued, because issue() cannot produce them. The forge is a
// test-side HS256 signer over the same keyring secret; nothing in it
// depends on the implementation under test.
//
// All-fakes: fixed clock, scripted random, leeway 30.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Services\CTGJWTService;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGScriptedRandom;

$pipelines = [];

$jvSecret   = str_repeat('k', 32);
$jvSecret2  = str_repeat('j', 32);
$jvIssuer   = 'ctg-userbase';
$jvAudience = 'ctg-userbase-api';

// base64url, no padding — the JWS encoding.
$jvB64 = static function (string $raw): string {
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
};

// A forged token: header and payload as given, signed HS256 with
// $secret, or left with an empty signature when $secret is null.
$jvForge = static function (array $header, array $payload, ?string $secret) use ($jvB64): string {
    $signing = $jvB64(json_encode($header, JSON_UNESCAPED_SLASHES))
        . '.' . $jvB64(json_encode($payload, JSON_UNESCAPED_SLASHES));
    $signature = $secret === null ? '' : $jvB64(hash_hmac('sha256', $signing, $secret, true));
    return $signing . '.' . $signature;
};

// The full ten-claim payload, before a case removes or rewrites one key.
$jvClaims = static function (array $overrides = []) use ($jvIssuer, $jvAudience): array {
    return array_merge([
        'iss'                => $jvIssuer,
        'aud'                => $jvAudience,
        'sub'                => 'u1',
        'permissions'        => ['posts:read'],
        'scoped_permissions' => [],
        'group_ids'          => [],
        'scope'              => 'full',
        'iat'                => 1000,
        'exp'                => 1900,
        'jti'                => str_repeat('a', 32),
    ], $overrides);
};

// A verifier at the given clock, over the given keyring.
$jvService = static function (int $now, array $overrides = []) use ($jvSecret, $jvIssuer, $jvAudience): CTGJWTService {
    return CTGJWTService::init(array_merge([
        'algorithm'      => 'HS256',
        'keyring'        => ['v1' => $jvSecret],
        'active_key_id'  => 'v1',
        'issuer'         => $jvIssuer,
        'audience'       => $jvAudience,
        'leeway_seconds' => 30,
        'clock'          => CTGFixedClock::init(['now' => $now]),
        'random'         => CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 256)]),
    ], $overrides));
};

// The type a verify() call threw, or 'NO_THROW'.
$jvType = static function (callable $call): string {
    try {
        $call();
        return 'NO_THROW';
    } catch (CTGUserbaseError $e) {
        return $e->type;
    }
};

// ── The happy path ─────────────────────────────────────────────

$pipelines[] = CTGTest::init('token issued at clock 1000 with ttl 900, verified at clock 1500 with required_scope "full" — returns the claim map')
    ->stage('issue at 1000, verify at 1500', function (CTGTestState $state) use ($jvService) {
            $issued = $jvService(1000)->issue('u1', ['permissions' => ['posts:read'], 'scoped_permissions' => [], 'group_ids' => []], 'full', 900);
            return $jvService(1500)->verify($issued['token'], 'full');
        })
    ->assert('the claim map comes back', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isType('array'))
    ->assert('sub survives the round trip', fn(CTGTestState $state) => $state->getSubject()['sub'], CTGTestPredicates::equals('u1'))
    ->assert('the ten claim keys are all present', fn(CTGTestState $state) => array_values(array_diff(
            ['iss', 'aud', 'sub', 'permissions', 'scoped_permissions', 'group_ids', 'scope', 'iat', 'exp', 'jti'],
            array_keys($state->getSubject())
        )), CTGTestPredicates::equals([]))
    ->assert('iat and exp are the issued values', fn(CTGTestState $state) => [$state->getSubject()['iat'], $state->getSubject()['exp']], CTGTestPredicates::equals([1000, 1900]))
    ;

// ── Expiry, with the leeway ────────────────────────────────────

$pipelines[] = CTGTest::init('token verified at clock 1930 (30s past expiry, leeway 30) — passes; at 1931 — rejected, TOKEN_EXPIRED')
    ->stage('forge a token expiring at 1900', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), $jvSecret
        ))
    ->assert('at 1900 it passes', fn(CTGTestState $state) => $jvType(fn() => $jvService(1900)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('NO_THROW'))
    ->assert('at 1930 — exactly the leeway — it passes', fn(CTGTestState $state) => $jvType(fn() => $jvService(1930)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('NO_THROW'))
    ->assert('at 1931 it is TOKEN_EXPIRED', fn(CTGTestState $state) => $jvType(fn() => $jvService(1931)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_EXPIRED'))
    ->assert('long past expiry it is still TOKEN_EXPIRED, not TOKEN_MALFORMED', fn(CTGTestState $state) => $jvType(fn() => $jvService(9999999)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_EXPIRED'))
    ;

// ── Signature ──────────────────────────────────────────────────

$pipelines[] = CTGTest::init('token with one byte of the signature altered — rejected, TOKEN_SIGNATURE_INVALID')
    ->stage('forge and flip one signature character', function (CTGTestState $state) use ($jvForge, $jvClaims, $jvSecret) {
            $token = $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), $jvSecret);
            $parts = explode('.', $token);
            $parts[2][0] = $parts[2][0] === 'A' ? 'B' : 'A';
            return implode('.', $parts);
        })
    ->assert('rejected as TOKEN_SIGNATURE_INVALID', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_SIGNATURE_INVALID'))
    ;

$pipelines[] = CTGTest::init('token with the payload altered and the signature left intact — rejected, TOKEN_SIGNATURE_INVALID')
    ->stage('forge, then swap the payload for one signed by nothing', function (CTGTestState $state) use ($jvForge, $jvClaims, $jvSecret, $jvB64) {
            $token = $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), $jvSecret);
            $parts = explode('.', $token);
            $parts[1] = $jvB64(json_encode($jvClaims(['sub' => 'someone-else']), JSON_UNESCAPED_SLASHES));
            return implode('.', $parts);
        })
    ->assert('rejected as TOKEN_SIGNATURE_INVALID', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_SIGNATURE_INVALID'))
    ;

// ── Algorithm pinning, before key selection and before the signature ──

$pipelines[] = CTGTest::init('token whose header says alg: none with an empty signature — rejected, TOKEN_ALGORITHM_MISMATCH, and the signature is never checked')
    ->stage('forge an unsigned token', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'none', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), null
        ))
    ->assert('rejected as TOKEN_ALGORITHM_MISMATCH', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_ALGORITHM_MISMATCH'))
    ->assert('the signature was never the reason — not TOKEN_SIGNATURE_INVALID', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::notEquals('TOKEN_SIGNATURE_INVALID'))
    ->assert('an alg: none token with an unknown kid still fails on the algorithm first', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify(
            $jvForge(['alg' => 'none', 'typ' => 'JWT', 'kid' => 'v9'], $jvClaims(), null), 'full'
        )), CTGTestPredicates::equals('TOKEN_ALGORITHM_MISMATCH'))
    ;

$pipelines[] = CTGTest::init('token whose header says alg: HS512 — rejected, TOKEN_ALGORITHM_MISMATCH')
    ->stage('forge an HS512-labelled token', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS512', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), $jvSecret
        ))
    ->assert('rejected as TOKEN_ALGORITHM_MISMATCH', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_ALGORITHM_MISMATCH'))
    ;

// ── Key selection ──────────────────────────────────────────────

$pipelines[] = CTGTest::init('token with no kid header — rejected, TOKEN_KEY_UNKNOWN')
    ->stage('forge a token without kid', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT'], $jvClaims(), $jvSecret
        ))
    ->assert('rejected as TOKEN_KEY_UNKNOWN', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_KEY_UNKNOWN'))
    ;

$pipelines[] = CTGTest::init('token with kid: "v9" against a keyring of {v1, v2} — rejected, TOKEN_KEY_UNKNOWN')
    ->stage('forge a token naming an absent key', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v9'], $jvClaims(), $jvSecret
        ))
    ->assert('rejected as TOKEN_KEY_UNKNOWN', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500, [
            'keyring' => ['v1' => $jvSecret, 'v2' => $jvSecret2], 'active_key_id' => 'v2',
        ])->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_KEY_UNKNOWN'))
    ;

$pipelines[] = CTGTest::init('token signed under kid v1 verified against a keyring containing v1 and v2 with active_key_id v2 — passes (rotation keeps old tokens valid)')
    ->stage('forge a v1-signed token', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), $jvSecret
        ))
    ->assert('the rotated verifier accepts it', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500, [
            'keyring' => ['v1' => $jvSecret, 'v2' => $jvSecret2], 'active_key_id' => 'v2',
        ])->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('NO_THROW'))
    ->assert('and returns the claims', fn(CTGTestState $state) => $jvService(1500, [
            'keyring' => ['v1' => $jvSecret, 'v2' => $jvSecret2], 'active_key_id' => 'v2',
        ])->verify($state->getSubject(), 'full')['sub'], CTGTestPredicates::equals('u1'))
    ->assert('a v1 token signed with the v2 secret is still a signature failure', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500, [
            'keyring' => ['v1' => $jvSecret, 'v2' => $jvSecret2], 'active_key_id' => 'v2',
        ])->verify($jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), $jvSecret2), 'full')), CTGTestPredicates::equals('TOKEN_SIGNATURE_INVALID'))
    ;

// ── Malformed ──────────────────────────────────────────────────

$pipelines[] = CTGTest::init('"not.a.token" — rejected, TOKEN_MALFORMED')
    ->assert('rejected as TOKEN_MALFORMED', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify('not.a.token', 'full')), CTGTestPredicates::equals('TOKEN_MALFORMED'))
    ->assert('the empty string is malformed too', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify('', 'full')), CTGTestPredicates::equals('TOKEN_MALFORMED'))
    ->assert('two segments are malformed', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify('aGVhZGVy.cGF5bG9hZA', 'full')), CTGTestPredicates::equals('TOKEN_MALFORMED'))
    ;

// ── Claim presence ─────────────────────────────────────────────

$pipelines[] = CTGTest::init('token missing the jti claim — rejected, TOKEN_CLAIM_MISSING')
    ->stage('forge without jti', function (CTGTestState $state) use ($jvForge, $jvClaims, $jvSecret) {
            $claims = $jvClaims();
            unset($claims['jti']);
            return $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $claims, $jvSecret);
        })
    ->assert('rejected as TOKEN_CLAIM_MISSING', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_CLAIM_MISSING'))
    ;

$pipelines[] = CTGTest::init('token missing the permissions claim — rejected, TOKEN_CLAIM_MISSING')
    ->stage('forge without permissions', function (CTGTestState $state) use ($jvForge, $jvClaims, $jvSecret) {
            $claims = $jvClaims();
            unset($claims['permissions']);
            return $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $claims, $jvSecret);
        })
    ->assert('rejected as TOKEN_CLAIM_MISSING', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_CLAIM_MISSING'))
    ;

$pipelines[] = CTGTest::init('token missing the scoped_permissions claim — rejected, TOKEN_CLAIM_MISSING')
    ->stage('forge without scoped_permissions', function (CTGTestState $state) use ($jvForge, $jvClaims, $jvSecret) {
            $claims = $jvClaims();
            unset($claims['scoped_permissions']);
            return $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $claims, $jvSecret);
        })
    ->assert('rejected as TOKEN_CLAIM_MISSING', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_CLAIM_MISSING'))
    ;

$pipelines[] = CTGTest::init('token missing the group_ids claim — rejected, TOKEN_CLAIM_MISSING')
    ->stage('forge without group_ids', function (CTGTestState $state) use ($jvForge, $jvClaims, $jvSecret) {
            $claims = $jvClaims();
            unset($claims['group_ids']);
            return $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $claims, $jvSecret);
        })
    ->assert('rejected as TOKEN_CLAIM_MISSING', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_CLAIM_MISSING'))
    ->assert('every one of the ten claims is required by presence', fn(CTGTestState $state) => array_values(array_unique(array_map(
            function (string $claim) use ($jvForge, $jvClaims, $jvSecret, $jvService, $jvType): string {
                $claims = $jvClaims();
                unset($claims[$claim]);
                $token = $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $claims, $jvSecret);
                return $jvType(fn() => $jvService(1500)->verify($token, 'full'));
            },
            ['sub', 'permissions', 'scoped_permissions', 'group_ids', 'scope', 'iat', 'exp', 'jti']
        ))), CTGTestPredicates::equals(['TOKEN_CLAIM_MISSING']))
    ;

$pipelines[] = CTGTest::init('token carrying all three list claims as empty lists — accepted; empty is present')
    ->stage('forge with three empty lists', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'],
            $jvClaims(['permissions' => [], 'scoped_permissions' => [], 'group_ids' => []]),
            $jvSecret
        ))
    ->assert('accepted', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the three come back as []', fn(CTGTestState $state) => array_intersect_key(
            $jvService(1500)->verify($state->getSubject(), 'full'),
            array_flip(['permissions', 'scoped_permissions', 'group_ids'])
        ), CTGTestPredicates::satisfies(static fn(mixed $claims): bool => is_array($claims)
            && $claims['permissions'] === [] && $claims['scoped_permissions'] === [] && $claims['group_ids'] === []))
    ;

$pipelines[] = CTGTest::init('token whose jti is present but is not 32 hex characters — accepted when the signature is valid; verify checks presence, not format')
    ->stage('forge with a nonsense jti', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(['jti' => 'not-a-hex-jti']), $jvSecret
        ))
    ->assert('accepted', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('NO_THROW'))
    ->assert('the jti comes back exactly as signed', fn(CTGTestState $state) => $jvService(1500)->verify($state->getSubject(), 'full')['jti'], CTGTestPredicates::equals('not-a-hex-jti'))
    ->assert('a single-character jti is accepted too', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify(
            $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(['jti' => 'x']), $jvSecret), 'full'
        )), CTGTestPredicates::equals('NO_THROW'))
    ;

// ── Issuer and audience ────────────────────────────────────────

$pipelines[] = CTGTest::init('token whose iss is "other" — rejected, TOKEN_ISSUER_INVALID')
    ->stage('forge with a foreign issuer', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(['iss' => 'other']), $jvSecret
        ))
    ->assert('rejected as TOKEN_ISSUER_INVALID', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_ISSUER_INVALID'))
    ;

$pipelines[] = CTGTest::init('token whose aud is "other" — rejected, TOKEN_AUDIENCE_INVALID')
    ->stage('forge with a foreign audience', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(['aud' => 'other']), $jvSecret
        ))
    ->assert('rejected as TOKEN_AUDIENCE_INVALID', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_AUDIENCE_INVALID'))
    ;

$pipelines[] = CTGTest::init('token whose aud is the list ["other", <configured>] — passes')
    ->stage('forge with a list audience', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(['aud' => ['other', $jvAudience]]), $jvSecret
        ))
    ->assert('accepted — membership is enough', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('NO_THROW'))
    ->assert('a list without the configured audience is rejected', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify(
            $jvForge(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(['aud' => ['other', 'another']]), $jvSecret), 'full'
        )), CTGTestPredicates::equals('TOKEN_AUDIENCE_INVALID'))
    ;

// ── Not yet valid ──────────────────────────────────────────────

$pipelines[] = CTGTest::init('token with iat 1000 verified at clock 900 (leeway 30) — rejected, TOKEN_NOT_YET_VALID; verified at clock 971 — passes')
    ->stage('forge with iat 1000', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), $jvSecret
        ))
    ->assert('at 900 it is TOKEN_NOT_YET_VALID', fn(CTGTestState $state) => $jvType(fn() => $jvService(900)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_NOT_YET_VALID'))
    ->assert('at 969 — one second short of the leeway — it is still rejected', fn(CTGTestState $state) => $jvType(fn() => $jvService(969)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_NOT_YET_VALID'))
    ->assert('at 970 — exactly the leeway — it passes', fn(CTGTestState $state) => $jvType(fn() => $jvService(970)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('NO_THROW'))
    ->assert('at 971 it passes', fn(CTGTestState $state) => $jvType(fn() => $jvService(971)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('NO_THROW'))
    ;

// ── Scope ──────────────────────────────────────────────────────

$pipelines[] = CTGTest::init('token with scope "mfa_pending" verified with required_scope "full" — rejected, TOKEN_SCOPE_INVALID')
    ->stage('forge an mfa_pending token', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(['scope' => 'mfa_pending']), $jvSecret
        ))
    ->assert('rejected as TOKEN_SCOPE_INVALID', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'full')), CTGTestPredicates::equals('TOKEN_SCOPE_INVALID'))
    ->assert('it passes when mfa_pending is what was required', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'mfa_pending')), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('token with scope "full" verified with required_scope "mfa_pending" — rejected, TOKEN_SCOPE_INVALID')
    ->stage('forge a full token', fn(CTGTestState $state) => $jvForge(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'v1'], $jvClaims(), $jvSecret
        ))
    ->assert('rejected as TOKEN_SCOPE_INVALID', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), 'mfa_pending')), CTGTestPredicates::equals('TOKEN_SCOPE_INVALID'))
    ->assert('with no required scope it passes', fn(CTGTestState $state) => $jvType(fn() => $jvService(1500)->verify($state->getSubject(), null)), CTGTestPredicates::equals('NO_THROW'))
    ;

return $pipelines;

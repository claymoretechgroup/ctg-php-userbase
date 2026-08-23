<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — the second factor.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer": the
// Authorization predicates cases that name /auth/mfa/verify, and the
// Cookie behavior case for a succeeding verification.
//
// The scope split is the subject: `mfa_pending` is accepted at
// /auth/mfa/verify and nowhere else, and a `full` token is refused
// there. The verifier is server-wide, so the two halves are two servers
// — which is exactly the deployment shape, one entry point per path.
//
// All-fakes: CTGUserbaseFixture::world with a TOTP-enabled user, fixed
// clock at 1000, and the RFC 6238 Appendix B secret so codes are derived
// test-side.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogin;
use CTG\Userbase\Endpoints\CTGUserbaseAuthMFAVerify;
use CTG\Userbase\Endpoints\CTGUserbaseMFASetup;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// A world holding one active user with TOTP enabled
$mfWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users' => [Fixture::mfaUserRecord()],
], $options));

// :: ARRAY -> ?STRING
// The challenge token a login against a TOTP-enabled user hands back
$mfChallenge = static function (array $world): ?string {
    $response = Endpoints::serve([
        'world'     => $world,
        'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
        'method'    => 'POST',
        'body'      => ['email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD],
    ]);
    return (Endpoints::result($response) ?? [])['mfa_token'] ?? null;
};

// :: ARRAY, ARRAY -> ARRAY
// POST /auth/mfa/verify — the ONE path whose server asks for the other
// scope by name, per buildServerConfig's second argument
$mfVerify = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseAuthMFAVerify::class, 'POST']],
    'scope'     => 'mfa_pending',
    'method'    => 'POST',
    'body'      => ['code' => Fixture::codeAt()],
], $options));


// ═══════════════════════════════════════════════════════════════
// AUTHORIZATION PREDICATES — THE SCOPE SPLIT
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /auth/mfa/verify with a full-scope token — 401')
    ->stage('present a full-scope access token at the mfa_pending path', function (CTGTestState $state) use ($mfWorld, $mfVerify) {
            $world = $mfWorld();
            return ['response' => $mfVerify($world, ['token' => Fixture::userToken($world)]), 'world' => $world];
        })
    ->assert('the status is 401', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(401))
    ->assert('with the plain-STRING authorization envelope', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals('Authorization token required'))
    ->assert('success is false', fn(CTGTestState $state) => Endpoints::success($state->getSubject()['response']), CTGTestPredicates::isFalse())
    ->assert('and the operation never ran — no JTI was consumed', fn(CTGTestState $state) => $state->getSubject()['world']['used_jtis']->calls('markConsumed'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /auth/mfa/verify with a valid mfa_pending token — reaches the operation')
    ->stage('log in, then present the challenge token with a correct code', function (CTGTestState $state) use ($mfWorld, $mfChallenge, $mfVerify) {
            $world = $mfWorld();
            $token = $mfChallenge($world);
            return ['response' => $mfVerify($world, ['token' => $token]), 'world' => $world];
        })
    ->assert('the response is not the 401 the gate emits', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::notEquals(401))
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(200))
    ->assert('and the operation really ran — the challenge JTI was consumed', fn(CTGTestState $state) => $state->getSubject()['world']['used_jtis']->calls('markConsumed'), CTGTestPredicates::greaterThan(0))
    ;

$pipelines[] = CTGTest::init('An mfa_pending token at a full-scope path — 401. Scope is a property of the path: mfa_pending is accepted at /auth/mfa/verify and nowhere else.')
    ->stage('present the challenge token at /mfa/setup', function (CTGTestState $state) use ($mfWorld, $mfChallenge) {
            $world = $mfWorld();
            $token = $mfChallenge($world);
            return Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseMFASetup::class, 'POST']],
                'method'    => 'POST',
                'token'     => $token,
            ]);
        })
    ->assert('the status is 401', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(401))
    ->assert('and the body is the plain-STRING authorization envelope', fn(CTGTestState $state) => Endpoints::result($state->getSubject()), CTGTestPredicates::equals('Authorization token required'))
    ;


// ═══════════════════════════════════════════════════════════════
// COOKIE BEHAVIOR — A SUCCEEDING VERIFICATION
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /auth/mfa/verify succeeding — sets the cookie; the body carries user, access_token and access_expires_at, and no mfa_required field')
    ->stage('log in, then complete the second factor', function (CTGTestState $state) use ($mfWorld, $mfChallenge, $mfVerify) {
            $world = $mfWorld();
            return $mfVerify($world, ['token' => $mfChallenge($world)]);
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('exactly one Set-Cookie directive went out', fn(CTGTestState $state) => count($state->getSubject()['cookies']), CTGTestPredicates::equals(1))
    ->assert('marked HttpOnly', fn(CTGTestState $state) => Endpoints::hasAttribute(Endpoints::cookie($state->getSubject()) ?? '', 'HttpOnly'), CTGTestPredicates::isTrue())
    ->assert('marked Secure', fn(CTGTestState $state) => Endpoints::hasAttribute(Endpoints::cookie($state->getSubject()) ?? '', 'Secure'), CTGTestPredicates::isTrue())
    ->assert('marked SameSite=Strict', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()) ?? '', 'SameSite'), CTGTestPredicates::equals('Strict'))
    ->assert('scoped to the refresh path', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()) ?? '', 'Path'), CTGTestPredicates::equals('/auth/refresh'))
    ->assert('with the refresh token\'s remaining lifetime as its Max-Age', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()) ?? '', 'Max-Age'), CTGTestPredicates::equals((string) Fixture::SCALARS['refresh_ttl']))
    ->assert('the body carries user', fn(CTGTestState $state) => array_key_exists('user', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isTrue())
    ->assert('the body carries access_token', fn(CTGTestState $state) => array_key_exists('access_token', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isTrue())
    ->assert('the body carries access_expires_at', fn(CTGTestState $state) => array_key_exists('access_expires_at', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isTrue())
    ->assert('it carries NO mfa_required field — the challenge is over', fn(CTGTestState $state) => array_key_exists('mfa_required', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isFalse())
    ->assert('and the body does not contain refresh_token', fn(CTGTestState $state) => Endpoints::mentionsRefreshToken($state->getSubject()), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The access token /auth/mfa/verify hands back verifies with scope full')
    ->stage('complete the second factor and verify the token in the body', function (CTGTestState $state) use ($mfWorld, $mfChallenge, $mfVerify) {
            $world    = $mfWorld();
            $response = $mfVerify($world, ['token' => $mfChallenge($world)]);
            $token    = (Endpoints::result($response) ?? [])['access_token'] ?? null;
            return [
                'response' => $response,
                'claims'   => $token === null ? null : $world['jwt']->verify($token, 'full'),
            ];
        })
    ->assert('the token verifies under scope full', fn(CTGTestState $state) => $state->getSubject()['claims'], CTGTestPredicates::isNotNull())
    ->assert('and its scope claim is exactly full, not mfa_pending', fn(CTGTestState $state) => ($state->getSubject()['claims'] ?? [])['scope'] ?? null, CTGTestPredicates::equals('full'))
    ;

return $pipelines;

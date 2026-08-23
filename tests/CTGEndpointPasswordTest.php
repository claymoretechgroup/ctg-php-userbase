<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — the password endpoints.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer": the
// /password/forgot enumeration case, the /me/password cookie case, and
// the PASSWORD_POLICY_VIOLATION detail-exposure case, bound end to end
// through the endpoint rather than against toHTTPError — the mapping's
// own cases live in CTGEndpointMappingTest.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogin;
use CTG\Userbase\Endpoints\CTGUserbaseAuthRefresh;
use CTG\Userbase\Endpoints\CTGUserbaseMePassword;
use CTG\Userbase\Endpoints\CTGUserbasePasswordForgot;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$pwWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users' => [Fixture::userRecord()],
], $options));

// :: ARRAY, STRING -> ARRAY
// POST /password/forgot
$pwForgot = static fn(array $world, string $email): array => Endpoints::serve([
    'world'     => $world,
    'producers' => [[CTGUserbasePasswordForgot::class, 'POST']],
    'method'    => 'POST',
    'body'      => ['email' => $email],
]);

// :: ARRAY, ARRAY -> ARRAY
// POST /me/password
$pwChange = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseMePassword::class, 'POST']],
    'method'    => 'POST',
    'token'     => Fixture::userToken($world),
    'body'      => [
        'current_password' => Fixture::PASSWORD,
        'new_password'     => Fixture::NEW_PASSWORD,
    ],
], $options));

// ═══════════════════════════════════════════════════════════════
// /password/forgot — THE ENUMERATION CASE
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /password/forgot for an unknown address — 200, { success: true, result: { status: "reset_sent" } }, byte-identical to the known-address response')
    ->stage('ask for a reset for a known address and for an unknown one', function (CTGTestState $state) use ($pwWorld, $pwForgot) {
            $known   = $pwWorld();
            $unknown = $pwWorld();
            return [
                'known'   => $pwForgot($known, Fixture::EMAIL),
                'unknown' => $pwForgot($unknown, 'nobody@example.com'),
            ];
        })
    ->assert('the unknown address answers 200', fn(CTGTestState $state) => $state->getSubject()['unknown']['status'], CTGTestPredicates::equals(200))
    ->assert('with the reset_sent status shape', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['unknown']), CTGTestPredicates::equals(['status' => 'reset_sent']))
    ->assert('success is true', fn(CTGTestState $state) => Endpoints::success($state->getSubject()['unknown']), CTGTestPredicates::isTrue())
    ->assert('the known address answers with the same status', fn(CTGTestState $state) => $state->getSubject()['known']['status'] === $state->getSubject()['unknown']['status'], CTGTestPredicates::isTrue())
    ->assert('and the two bodies are byte-identical — the endpoint is not an existence oracle', fn(CTGTestState $state) => $state->getSubject()['known']['body'] === $state->getSubject()['unknown']['body'], CTGTestPredicates::isTrue())
    ;


// ═══════════════════════════════════════════════════════════════
// /me/password — THE COOKIE IS UNTOUCHED
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /me/password carrying only the bearer token — succeeds, no Set-Cookie is emitted, the caller\'s next POST /auth/refresh returns 200, and every other session\'s refresh returns 401')
    ->stage('log in three times, change the password from the first session, then refresh each', function (CTGTestState $state) use ($pwWorld, $pwChange) {
            $world  = $pwWorld();
            $logins = [];
            foreach ([1, 2, 3] as $index) {
                $world['clock']->set(Fixture::NOW + $index);
                $logins[] = Endpoints::serve([
                    'world'     => $world,
                    'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
                    'method'    => 'POST',
                    'headers'   => ['user-agent' => 'UA ' . $index],
                    'body'      => ['email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD],
                ]);
            }
            $world['clock']->set(Fixture::NOW + 10);

            // The caller presents the access token its OWN login returned
            // — the only credential /me/password can ever receive, and
            // the one Session Identity resolves the caller's session from.
            $change = $pwChange($world, [
                'token' => (Endpoints::result($logins[0]) ?? [])['access_token'] ?? '',
            ]);

            $refreshes = [];
            foreach ($logins as $login) {
                $refreshes[] = Endpoints::serve([
                    'world'     => $world,
                    'producers' => [[CTGUserbaseAuthRefresh::class, 'POST']],
                    'method'    => 'POST',
                    'cookie'    => Endpoints::cookieValue(Endpoints::cookie($login) ?? ''),
                ]);
            }
            return ['change' => $change, 'refreshes' => $refreshes];
        })
    ->assert('the change succeeded', fn(CTGTestState $state) => $state->getSubject()['change']['status'], CTGTestPredicates::equals(200))
    ->assert('with the password_changed status shape', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['change']), CTGTestPredicates::equals(['status' => 'password_changed']))
    ->assert('no Set-Cookie directive went out — the cookie is untouched', fn(CTGTestState $state) => count($state->getSubject()['change']['cookies']), CTGTestPredicates::equals(0))
    ->assert('the caller\'s own refresh returns 200', fn(CTGTestState $state) => $state->getSubject()['refreshes'][0]['status'], CTGTestPredicates::equals(200))
    ->assert('the second session\'s refresh returns 401', fn(CTGTestState $state) => $state->getSubject()['refreshes'][1]['status'], CTGTestPredicates::equals(401))
    ->assert('and so does the third\'s', fn(CTGTestState $state) => $state->getSubject()['refreshes'][2]['status'], CTGTestPredicates::equals(401))
    ;


// ═══════════════════════════════════════════════════════════════
// DETAIL EXPOSURE ON A POLICY VIOLATION
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('A PASSWORD_POLICY_VIOLATION with expose_error_details: false — 422 with no details, so the failed requirement list stays server-side')
    ->stage('submit a new password that violates the policy, under both exposure settings', function (CTGTestState $state) use ($pwWorld, $pwChange) {
            $hidden = $pwWorld(['config' => ['password_require_digit' => true]]);
            $shown  = $pwWorld(['config' => ['password_require_digit' => true]]);
            return [
                'hidden' => $pwChange($hidden, [
                    'expose' => false,
                    'body'   => ['current_password' => Fixture::PASSWORD, 'new_password' => Fixture::NEW_PASSWORD],
                ]),
                'shown' => $pwChange($shown, [
                    'expose' => true,
                    'body'   => ['current_password' => Fixture::PASSWORD, 'new_password' => Fixture::NEW_PASSWORD],
                ]),
            ];
        })
    ->assert('the hidden case is 422', fn(CTGTestState $state) => $state->getSubject()['hidden']['status'], CTGTestPredicates::equals(422))
    ->assert('carrying the type', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['hidden']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PASSWORD_POLICY_VIOLATION'))
    ->assert('and NO details key anywhere in the response', fn(CTGTestState $state) => str_contains($state->getSubject()['hidden']['body'] ?? '', 'details'), CTGTestPredicates::isFalse())
    ->assert('while the exposed case is the same 422', fn(CTGTestState $state) => $state->getSubject()['shown']['status'], CTGTestPredicates::equals(422))
    ->assert('and carries the failed requirement list', fn(CTGTestState $state) => array_key_exists('failed', (Endpoints::result($state->getSubject()['shown']) ?? [])['details'] ?? []), CTGTestPredicates::isTrue())
    ;

return $pipelines;

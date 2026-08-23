<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — /me and the email endpoints.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer",
// Authorization predicates: the five 401 forms on one gated endpoint,
// the two halves of /me gated separately, and the rule that an
// authenticated endpoint takes its actor from `sub` and never from the
// body. The /me/email/revert cookie behavior is the doc's cookie table
// (Endpoint Layer -> The Refresh Cookie) rather than a numbered
// conformance case; it is bound here because nothing else reaches it.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogin;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogout;
use CTG\Userbase\Endpoints\CTGUserbaseMe;
use CTG\Userbase\Endpoints\CTGUserbaseMeEmail;
use CTG\Userbase\Endpoints\CTGUserbaseMeEmailConfirm;
use CTG\Userbase\Endpoints\CTGUserbaseMeEmailRevert;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$prWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users' => [Fixture::userRecord()],
], $options));

// :: ARRAY, ARRAY -> ARRAY
// GET /me — the whole path is composed, so PATCH is present and unused
$prGet = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseMe::class, 'GET'], [CTGUserbaseMe::class, 'PATCH']],
    'method'    => 'GET',
], $options));

// :: ARRAY, ARRAY -> ARRAY
// PATCH /me
$prPatch = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseMe::class, 'GET'], [CTGUserbaseMe::class, 'PATCH']],
    'method'    => 'PATCH',
    'body'      => ['name' => 'Renamed'],
], $options));


// ═══════════════════════════════════════════════════════════════
// AUTHENTICATION — THE FIVE FORMS OF 401
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('GET /me with a valid full-scope token — 200 with the profile')
    ->stage('read the profile', function (CTGTestState $state) use ($prWorld, $prGet) {
            $world = $prWorld();
            return $prGet($world, ['token' => Fixture::userToken($world)]);
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('success is true', fn(CTGTestState $state) => Endpoints::success($state->getSubject()), CTGTestPredicates::isTrue())
    ->assert('and the result is the profile of the token\'s own subject', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['id'] ?? null, CTGTestPredicates::equals('u1'))
    ->assert('carrying no password hash', fn(CTGTestState $state) => array_key_exists('password_hash', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('GET /me with an mfa_pending-scope token — 401, { success: false, result: "Authorization token required" }')
    ->stage('present a token of the wrong scope', function (CTGTestState $state) use ($prWorld, $prGet) {
            $world = $prWorld();
            return $prGet($world, [
                'token' => Fixture::accessToken($world, ['permissions' => Fixture::USER_PERMISSIONS], 'mfa_pending'),
            ]);
        })
    ->assert('the status is 401', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(401))
    ->assert('success is false', fn(CTGTestState $state) => Endpoints::success($state->getSubject()), CTGTestPredicates::isFalse())
    ->assert('and the result is the plain STRING, not a map', fn(CTGTestState $state) => Endpoints::result($state->getSubject()), CTGTestPredicates::equals('Authorization token required'))
    ->assert('the result really is a STRING', fn(CTGTestState $state) => Endpoints::result($state->getSubject()), CTGTestPredicates::isType('string'))
    ;

$pipelines[] = CTGTest::init('GET /me with no token, a bad signature, or an expired token — 401 byte-identical to the mfa_pending case; four requests, one response')
    ->stage('present nothing, garbage, an expired token, and a wrong-scope token', function (CTGTestState $state) use ($prWorld, $prGet) {
            $missing = $prGet($prWorld());
            $garbage = $prGet($prWorld(), ['token' => Fixture::garbageToken()]);

            $expiredWorld = $prWorld();
            $expiredToken = Fixture::userToken($expiredWorld);
            $expiredWorld['clock']->advance(
                Fixture::SCALARS['access_ttl'] + Fixture::SCALARS['leeway_seconds'] + 1
            );
            $expired = $prGet($expiredWorld, ['token' => $expiredToken]);

            $scopeWorld = $prWorld();
            $wrongScope = $prGet($scopeWorld, [
                'token' => Fixture::accessToken($scopeWorld, ['permissions' => Fixture::USER_PERMISSIONS], 'mfa_pending'),
            ]);

            return ['missing' => $missing, 'garbage' => $garbage, 'expired' => $expired, 'scope' => $wrongScope];
        })
    ->assert('the missing-token response is 401', fn(CTGTestState $state) => $state->getSubject()['missing']['status'], CTGTestPredicates::equals(401))
    ->assert('the invalid-signature response is 401', fn(CTGTestState $state) => $state->getSubject()['garbage']['status'], CTGTestPredicates::equals(401))
    ->assert('the expired-token response is 401', fn(CTGTestState $state) => $state->getSubject()['expired']['status'], CTGTestPredicates::equals(401))
    ->assert('and all four bodies are byte-identical', function (CTGTestState $state) {
            $subject = $state->getSubject();
            $bodies = [
                $subject['missing']['body'],
                $subject['garbage']['body'],
                $subject['expired']['body'],
                $subject['scope']['body'],
            ];
            return count(array_unique($bodies, SORT_REGULAR)) === 1;
        }, CTGTestPredicates::isTrue())
    ->assert('nothing distinguishes them — get a valid token is the whole message', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['garbage']), CTGTestPredicates::equals('Authorization token required'))
    ;


// ═══════════════════════════════════════════════════════════════
// PERMISSION — THE TWO HALVES OF /me ARE GATED SEPARATELY
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('GET /me with a valid token whose permissions lack profile:read — 403. Self-service is permission-gated like everything else.')
    ->stage('read the profile with every user permission except profile:read', function (CTGTestState $state) use ($prWorld, $prGet) {
            $world = $prWorld();
            return $prGet($world, [
                'token' => Fixture::accessToken($world, [
                    'permissions' => array_values(array_filter(
                        Fixture::USER_PERMISSIONS,
                        static fn(string $one): bool => $one !== 'profile:read'
                    )),
                ]),
            ]);
        })
    ->assert('the status is 403, not 401', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(403))
    ->assert('the result is the operation failure shape', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('with the generic message', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['message'] ?? null, CTGTestPredicates::equals('Insufficient permissions'))
    ;

$pipelines[] = CTGTest::init('GET /me with a token carrying profile:read — 200')
    ->stage('read the profile with only that one permission', function (CTGTestState $state) use ($prWorld, $prGet) {
            $world = $prWorld();
            return $prGet($world, ['token' => Fixture::accessToken($world, ['permissions' => ['profile:read']])]);
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('and the profile came back', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['id'] ?? null, CTGTestPredicates::equals('u1'))
    ;

$pipelines[] = CTGTest::init('PATCH /me with a token carrying profile:read but not profile:update — 403; the two halves of /me are gated separately')
    ->stage('update the profile with the read permission only', function (CTGTestState $state) use ($prWorld, $prGet, $prPatch) {
            $world = $prWorld();
            $token = Fixture::accessToken($world, ['permissions' => ['profile:read']]);
            return ['read' => $prGet($world, ['token' => $token]), 'write' => $prPatch($world, ['token' => $token])];
        })
    ->assert('the read half answers 200', fn(CTGTestState $state) => $state->getSubject()['read']['status'], CTGTestPredicates::equals(200))
    ->assert('the write half answers 403', fn(CTGTestState $state) => $state->getSubject()['write']['status'], CTGTestPredicates::equals(403))
    ->assert('with PERMISSION_DENIED — one path, two permissions', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['write']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ;


// ═══════════════════════════════════════════════════════════════
// THE ACTOR COMES FROM THE TOKEN
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('An authenticated endpoint given a user_id in the request body that differs from the token\'s sub — the body value is ignored and the operation acts on sub')
    ->stage('rename the profile while naming another account in the body', function (CTGTestState $state) use ($prWorld, $prPatch) {
            $world = $prWorld(['users' => [
                Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com', 'name' => 'One']),
                Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com', 'name' => 'Two']),
            ]]);
            $response = $prPatch($world, [
                'token' => Fixture::userToken($world, ['sub' => 'u1']),
                'body'  => ['name' => 'Renamed', 'user_id' => 'u2'],
            ]);
            return [
                'response' => $response,
                'u1'       => $world['users']->findById('u1'),
                'u2'       => $world['users']->findById('u2'),
            ];
        })
    ->assert('the update succeeded', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(200))
    ->assert('the token\'s own subject was renamed', fn(CTGTestState $state) => $state->getSubject()['u1']['name'], CTGTestPredicates::equals('Renamed'))
    ->assert('the account named in the body was not touched', fn(CTGTestState $state) => $state->getSubject()['u2']['name'], CTGTestPredicates::equals('Two'))
    ->assert('and the returned profile is the caller\'s own', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['id'] ?? null, CTGTestPredicates::equals('u1'))
    ;


// ═══════════════════════════════════════════════════════════════
// /me/email/confirm AND /me/email/revert CLEAR THE COOKIE
// ═══════════════════════════════════════════════════════════════

// :: ARRAY -> ARRAY
// Log in, stage an email change, and hand back the world plus the
// EMAIL_CHANGE_VERIFY token — the state both clearing cases start from.
$prStaged = static function (array $world): array {
    Endpoints::serve([
        'world'     => $world,
        'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
        'method'    => 'POST',
        'body'      => ['email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD],
    ]);
    Endpoints::serve([
        'world'     => $world,
        'producers' => [[CTGUserbaseMeEmail::class, 'POST']],
        'method'    => 'POST',
        'token'     => Fixture::userToken($world),
        'body'      => ['new_email' => 'moved@example.com', 'password' => Fixture::PASSWORD],
    ]);
    return [
        'world' => $world,
        'token' => Fixture::events($world['mailer'], 'EMAIL_CHANGE_VERIFY')[0]['data']['token'],
    ];
};

$pipelines[] = CTGTest::init('POST /me/email/confirm succeeding — the response carries a clearing cookie directive whose name, path and attributes match the setting directive exactly, and every one of the account sessions is revoked. The request carries NO cookie, which is what a browser actually sends here.')
    ->stage('log in, stage an address change, then confirm it with no cookie on the request', function (CTGTestState $state) use ($prWorld, $prStaged) {
            $staged = $prStaged($prWorld());
            $response = Endpoints::serve([
                'world'     => $staged['world'],
                'producers' => [[CTGUserbaseMeEmailConfirm::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['token' => $staged['token']],
            ]);
            return ['world' => $staged['world'], 'response' => $response];
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(200))
    ->assert('the request carried no cookie and a clearing directive went out anyway', fn(CTGTestState $state) => Endpoints::cookieValue(Endpoints::cookie($state->getSubject()['response']) ?? ''), CTGTestPredicates::equals(''))
    ->assert('with Max-Age=0', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()['response']) ?? '', 'Max-Age'), CTGTestPredicates::equals('0'))
    ->assert('the same path as the setting directive', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()['response']) ?? '', 'Path'), CTGTestPredicates::equals('/auth/refresh'))
    ->assert('carrying HttpOnly', fn(CTGTestState $state) => Endpoints::hasAttribute(Endpoints::cookie($state->getSubject()['response']) ?? '', 'HttpOnly'), CTGTestPredicates::isTrue())
    ->assert('carrying Secure', fn(CTGTestState $state) => Endpoints::hasAttribute(Endpoints::cookie($state->getSubject()['response']) ?? '', 'Secure'), CTGTestPredicates::isTrue())
    ->assert('carrying SameSite=Strict', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()['response']) ?? '', 'SameSite'), CTGTestPredicates::equals('Strict'))
    ->assert('and every one of the account sessions is revoked', fn(CTGTestState $state) => $state->getSubject()['world']['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('POST /me/email/confirm, POST /me/email/revert and POST /auth/logout emit BYTE-IDENTICAL clearing directives — the rule is "every session revoked, so clear the cookie", not a per-endpoint special case')
    ->stage('collect the three directives', function (CTGTestState $state) use ($prWorld, $prStaged) {
            $staged  = $prStaged($prWorld());
            $confirm = Endpoints::serve([
                'world'     => $staged['world'],
                'producers' => [[CTGUserbaseMeEmailConfirm::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['token' => $staged['token']],
            ]);
            $revertToken = Fixture::events($staged['world']['mailer'], 'EMAIL_CHANGE_NOTICE')[0]['data']['revert_token'] ?? null;
            $revert = Endpoints::serve([
                'world'     => $staged['world'],
                'producers' => [[CTGUserbaseMeEmailRevert::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['token' => $revertToken],
            ]);

            $logoutWorld = $prWorld();
            $login = Endpoints::serve([
                'world'     => $logoutWorld,
                'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD],
            ]);
            $logout = Endpoints::serve([
                'world'     => $logoutWorld,
                'producers' => [[CTGUserbaseAuthLogout::class, 'POST']],
                'method'    => 'POST',
                'cookie'    => Endpoints::cookieValue(Endpoints::cookie($login) ?? ''),
            ]);

            return [
                'confirm' => Endpoints::cookie($confirm),
                'revert'  => Endpoints::cookie($revert),
                'logout'  => Endpoints::cookie($logout),
            ];
        })
    ->assert('all three emitted exactly one Set-Cookie', fn(CTGTestState $state) => array_values(array_filter(array_values($state->getSubject()), static fn(?string $one): bool => $one === null)), CTGTestPredicates::equals([]))
    ->assert('/me/email/confirm is byte-identical to /auth/logout', fn(CTGTestState $state) => $state->getSubject()['confirm'] === $state->getSubject()['logout'], CTGTestPredicates::isTrue())
    ->assert('/me/email/revert is byte-identical to /auth/logout', fn(CTGTestState $state) => $state->getSubject()['revert'] === $state->getSubject()['logout'], CTGTestPredicates::isTrue())
    ->assert('and the directive really is a clearing one', fn(CTGTestState $state) => Endpoints::attribute((string) $state->getSubject()['logout'], 'Max-Age'), CTGTestPredicates::equals('0'))
    ;


$pipelines[] = CTGTest::init('POST /me/email/revert clears the cookie — every session was revoked, so the stored value is worthless')
    ->stage('log in, change the address, then revert it with the emailed revert token', function (CTGTestState $state) use ($prWorld) {
            $world = $prWorld();
            Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD],
            ]);
            Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseMeEmail::class, 'POST']],
                'method'    => 'POST',
                'token'     => Fixture::userToken($world),
                'body'      => ['new_email' => 'moved@example.com', 'password' => Fixture::PASSWORD],
            ]);
            Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseMeEmailConfirm::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['token' => Fixture::events($world['mailer'], 'EMAIL_CHANGE_VERIFY')[0]['data']['token']],
            ]);
            $notice = Fixture::events($world['mailer'], 'EMAIL_CHANGE_NOTICE');
            $token  = $notice[0]['data']['revert_token'] ?? null;
            return Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseMeEmailRevert::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['token' => $token],
            ]);
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('with the reverted status shape', fn(CTGTestState $state) => Endpoints::result($state->getSubject()), CTGTestPredicates::equals(['status' => 'reverted']))
    ->assert('a clearing directive went out', fn(CTGTestState $state) => Endpoints::cookieValue(Endpoints::cookie($state->getSubject()) ?? ''), CTGTestPredicates::equals(''))
    ->assert('with Max-Age=0', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()) ?? '', 'Max-Age'), CTGTestPredicates::equals('0'))
    ->assert('and the same path as the setting directive', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()) ?? '', 'Path'), CTGTestPredicates::equals('/auth/refresh'))
    ;

return $pipelines;

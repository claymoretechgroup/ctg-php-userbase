<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — the authentication lifecycle.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer", the
// Envelopes and parameters cases that name /auth/*, and the whole
// Cookie behavior block for login, mfa/verify's sibling, refresh and
// logout. One pipeline per case, in doc order within each block.
//
// Every case is request-shape-in / response-shape-out: a request is fed
// to a CTGAPIServer whose seams are captured (tests/CTGUserbaseTestServer.php)
// and composed with the producers of exactly one path, over an all-fakes
// world.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000, scripted
// random, and CTGUserbaseHTTP over the pair of operation classes.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogin;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogout;
use CTG\Userbase\Endpoints\CTGUserbaseAuthRefresh;
use CTG\Userbase\Endpoints\CTGUserbaseAuthRegister;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// A world holding one active, verified, non-MFA user
$auWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users' => [Fixture::userRecord()],
], $options));

// A world holding one active user with TOTP enabled
$auMFAWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users' => [Fixture::mfaUserRecord()],
], $options));

// :: ARRAY, ARRAY -> ARRAY
// POST /auth/login
$auLogin = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
    'method'    => 'POST',
    'body'      => ['email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD],
], $options));

// :: ARRAY, ARRAY -> ARRAY
// POST /auth/refresh
$auRefresh = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseAuthRefresh::class, 'POST']],
    'method'    => 'POST',
], $options));

// :: ARRAY, ARRAY -> ARRAY
// POST /auth/logout
$auLogout = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseAuthLogout::class, 'POST']],
    'method'    => 'POST',
], $options));

// :: ARRAY -> ?STRING
// The refresh cookie value a login handed back
$auCookieOf = static function (array $response): ?string {
    $directive = Endpoints::cookie($response);
    return $directive === null ? null : Endpoints::cookieValue($directive);
};

// :: STRING, STRING -> BOOL
// The browser's path-matching rule: is a cookie carrying this Path attached to a request for this path?
// Exactly as a conforming user agent applies it — equal, or a prefix ending at a segment boundary
$auPathMatches = static function (string $cookiePath, string $requestPath): bool {
    if ($cookiePath === $requestPath) {
        return true;
    }
    if (!str_starts_with($requestPath, $cookiePath)) {
        return false;
    }
    return str_ends_with($cookiePath, '/') || $requestPath[strlen($cookiePath)] === '/';
};


// ═══════════════════════════════════════════════════════════════
// ENVELOPES AND PARAMETERS
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /auth/login with a body missing password — 400, { success: false, result: { password: "Required" } }; the operation never runs')
    ->stage('post a body carrying only the email', function (CTGTestState $state) use ($auWorld, $auLogin) {
            $world = $auWorld();
            return ['response' => $auLogin($world, ['body' => ['email' => Fixture::EMAIL]]), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('success is false', fn(CTGTestState $state) => Endpoints::success($state->getSubject()['response']), CTGTestPredicates::isFalse())
    ->assert('and result is exactly the one-key parameter failure map', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['password' => 'Required']))
    ->assert('the operation never ran — no user was looked up', fn(CTGTestState $state) => $state->getSubject()['world']['users']->calls('findByEmail'), CTGTestPredicates::equals(0))
    ->assert('and no login attempt was recorded either', fn(CTGTestState $state) => $state->getSubject()['world']['login_attempts']->calls('record'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /auth/login with a malformed email and a missing password — 400 with BOTH keys present in result; violations are reported together')
    ->stage('post a malformed email and no password', function (CTGTestState $state) use ($auWorld, $auLogin) {
            $world = $auWorld();
            return ['response' => $auLogin($world, ['body' => ['email' => 'not-an-email']]), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('email is reported', fn(CTGTestState $state) => array_key_exists('email', Endpoints::result($state->getSubject()['response']) ?? []), CTGTestPredicates::isTrue())
    ->assert('password is reported in the same response', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['password'] ?? null, CTGTestPredicates::equals('Required'))
    ->assert('and the map carries exactly those two keys — one round trip, not two', fn(CTGTestState $state) => array_keys(Endpoints::result($state->getSubject()['response']) ?? []), CTGTestPredicates::equals(['email', 'password']))
    ;

$pipelines[] = CTGTest::init('POST /auth/login with a non-JSON body — 400 with the operation failure shape; no parameter is read and the operation never runs')
    ->stage('post a form-encoded body', function (CTGTestState $state) use ($auWorld, $auLogin) {
            $world = $auWorld();
            return ['response' => $auLogin($world, [
                'body'        => 'email=' . rawurlencode(Fixture::EMAIL) . '&password=' . rawurlencode(Fixture::PASSWORD),
                'contentType' => 'application/x-www-form-urlencoded',
            ]), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('the result is the operation failure shape, not a parameter map', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['type'] ?? null, CTGTestPredicates::equals('INVALID_CONTENT_TYPE'))
    ->assert('carrying the unsupported-content-type message', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['message'] ?? null, CTGTestPredicates::equals('Unsupported content type'))
    ->assert('no parameter failure is reported — nothing was read', fn(CTGTestState $state) => array_key_exists('password', Endpoints::result($state->getSubject()['response']) ?? []), CTGTestPredicates::isFalse())
    ->assert('and the operation never ran', fn(CTGTestState $state) => $state->getSubject()['world']['users']->calls('findByEmail'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /auth/register with a valid body — 200, { success: true, result: { status: "verification_sent" } }')
    ->stage('register a new address', function (CTGTestState $state) use ($auWorld) {
            $world = $auWorld(['users' => []]);
            return ['response' => Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseAuthRegister::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['email' => 'new@example.com', 'password' => Fixture::PASSWORD],
            ]), 'world' => $world];
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(200))
    ->assert('success is true', fn(CTGTestState $state) => Endpoints::success($state->getSubject()['response']), CTGTestPredicates::isTrue())
    ->assert('and the result is the status shape', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['status' => 'verification_sent']))
    ->assert('the account really was created', fn(CTGTestState $state) => $state->getSubject()['world']['users']->calls('insert'), CTGTestPredicates::equals(1))
    ;


// ═══════════════════════════════════════════════════════════════
// COOKIE BEHAVIOR — LOGIN
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /auth/login succeeding with mfa_required: false — sets the refresh_token cookie, script-inaccessible, TLS-only, cross-site-withheld and scoped to the authentication path; the body carries user, access_token and access_expires_at and NOT refresh_token')
    ->stage('log in', function (CTGTestState $state) use ($auWorld, $auLogin) {
            $world = $auWorld();
            return $auLogin($world);
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('exactly one Set-Cookie directive went out', fn(CTGTestState $state) => count($state->getSubject()['cookies']), CTGTestPredicates::equals(1))
    ->assert('it is the refresh_token cookie and carries a value', fn(CTGTestState $state) => Endpoints::cookieValue(Endpoints::cookie($state->getSubject()) ?? ''), CTGTestPredicates::isNotNull())
    ->assert('marked HttpOnly — script-inaccessible', fn(CTGTestState $state) => Endpoints::hasAttribute(Endpoints::cookie($state->getSubject()) ?? '', 'HttpOnly'), CTGTestPredicates::isTrue())
    ->assert('marked Secure — TLS-only', fn(CTGTestState $state) => Endpoints::hasAttribute(Endpoints::cookie($state->getSubject()) ?? '', 'Secure'), CTGTestPredicates::isTrue())
    ->assert('marked SameSite=Strict — cross-site-withheld', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()) ?? '', 'SameSite'), CTGTestPredicates::equals('Strict'))
    ->assert('and scoped to the authentication path', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()) ?? '', 'Path'), CTGTestPredicates::equals('/auth'))
    ->assert('its Max-Age is the refresh token\'s remaining lifetime, off the fixed clock', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()) ?? '', 'Max-Age'), CTGTestPredicates::equals((string) Fixture::SCALARS['refresh_ttl']))
    ->assert('the body carries user', fn(CTGTestState $state) => array_key_exists('user', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isTrue())
    ->assert('the body carries access_token', fn(CTGTestState $state) => array_key_exists('access_token', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isTrue())
    ->assert('the body carries access_expires_at', fn(CTGTestState $state) => array_key_exists('access_expires_at', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isTrue())
    ->assert('and the body does NOT contain refresh_token', fn(CTGTestState $state) => Endpoints::mentionsRefreshToken($state->getSubject()), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('The access_token in that body verifies with scope full and carries the user\'s resolved permissions — the token the client is told to hold is actually present in the response')
    ->stage('log in, then verify the token the body handed back', function (CTGTestState $state) use ($auWorld, $auLogin) {
            $world    = $auWorld();
            $response = $auLogin($world);
            $token    = (Endpoints::result($response) ?? [])['access_token'] ?? null;
            return [
                'response' => $response,
                'claims'   => $token === null ? null : $world['jwt']->verify($token, 'full'),
            ];
        })
    ->assert('the token verifies under scope full', fn(CTGTestState $state) => $state->getSubject()['claims'], CTGTestPredicates::isNotNull())
    ->assert('its scope claim is exactly full', fn(CTGTestState $state) => ($state->getSubject()['claims'] ?? [])['scope'] ?? null, CTGTestPredicates::equals('full'))
    ->assert('its sub is the logged-in user', fn(CTGTestState $state) => ($state->getSubject()['claims'] ?? [])['sub'] ?? null, CTGTestPredicates::equals('u1'))
    ->assert('and it carries the six permissions the reserved user role confers', function (CTGTestState $state) {
            $permissions = ($state->getSubject()['claims'] ?? [])['permissions'] ?? null;
            if (!is_array($permissions)) {
                return false;
            }
            sort($permissions);
            $expected = Fixture::USER_PERMISSIONS;
            sort($expected);
            return $permissions === $expected;
        }, CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('The credential\'s path covers every endpoint that reads it — the login Set-Cookie attaches to POST /auth/refresh and POST /auth/logout, the two endpoints specified as reading it, and to no path outside /auth')
    ->stage('log in, then take the browser\'s view of the directive it set', function (CTGTestState $state) use ($auWorld, $auLogin) {
            return Endpoints::attribute(Endpoints::cookie($auLogin($auWorld())) ?? '', 'Path');
        })
    ->assert('the Path component is exactly /auth — the narrowest prefix containing both readers', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::equals('/auth'))
    ->assert('it is attached to POST /auth/refresh', fn(CTGTestState $state) => $auPathMatches((string) $state->getSubject(), '/auth/refresh'), CTGTestPredicates::isTrue())
    ->assert('it is attached to POST /auth/logout — a Path narrow enough to exclude this one fails here, which is the point of the case', fn(CTGTestState $state) => $auPathMatches((string) $state->getSubject(), '/auth/logout'), CTGTestPredicates::isTrue())
    ->assert('and to nothing outside /auth: /me, /me/password, /me/sessions, /me/email/confirm, /password/reset and /admin receive no cookie', function (CTGTestState $state) use ($auPathMatches) {
            $outside = ['/me', '/me/password', '/me/sessions', '/me/email/confirm', '/password/reset', '/admin/users'];
            foreach ($outside as $path) {
                if ($auPathMatches((string) $state->getSubject(), $path)) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('the rule is segment-wise, not string-prefix — a sibling like /authorize is outside /auth too', fn(CTGTestState $state) => $auPathMatches((string) $state->getSubject(), '/authorize'), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('POST /auth/login returning mfa_required: true — the body carries mfa_token and mfa_expires_at, carries no user and no access_token, and NO cookie is set')
    ->stage('log in as a user with TOTP enabled', function (CTGTestState $state) use ($auMFAWorld, $auLogin) {
            return $auLogin($auMFAWorld());
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('mfa_required is true', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['mfa_required'] ?? null, CTGTestPredicates::isTrue())
    ->assert('the body carries mfa_token', fn(CTGTestState $state) => array_key_exists('mfa_token', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isTrue())
    ->assert('the body carries mfa_expires_at', fn(CTGTestState $state) => array_key_exists('mfa_expires_at', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isTrue())
    ->assert('it carries no user', fn(CTGTestState $state) => array_key_exists('user', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isFalse())
    ->assert('it carries no access_token', fn(CTGTestState $state) => array_key_exists('access_token', Endpoints::result($state->getSubject()) ?? []), CTGTestPredicates::isFalse())
    ->assert('and no cookie was set — no refresh token exists yet', fn(CTGTestState $state) => count($state->getSubject()['cookies']), CTGTestPredicates::equals(0))
    ;


// ═══════════════════════════════════════════════════════════════
// COOKIE BEHAVIOR — REFRESH
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /auth/refresh with a valid cookie — 200, a new cookie value, and a body carrying user, access_token and access_expires_at')
    ->stage('log in, then refresh with the cookie the login set', function (CTGTestState $state) use ($auWorld, $auLogin, $auRefresh, $auCookieOf) {
            $world = $auWorld();
            $first = $auCookieOf($auLogin($world));
            $world['clock']->advance(60);
            $response = $auRefresh($world, ['cookie' => $first]);
            return ['first' => $first, 'response' => $response, 'second' => $auCookieOf($response)];
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(200))
    ->assert('a cookie was set', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::isNotNull())
    ->assert('and its value is new — the token rotated', fn(CTGTestState $state) => $state->getSubject()['second'] !== $state->getSubject()['first'], CTGTestPredicates::isTrue())
    ->assert('the body carries user', fn(CTGTestState $state) => array_key_exists('user', Endpoints::result($state->getSubject()['response']) ?? []), CTGTestPredicates::isTrue())
    ->assert('the body carries access_token', fn(CTGTestState $state) => array_key_exists('access_token', Endpoints::result($state->getSubject()['response']) ?? []), CTGTestPredicates::isTrue())
    ->assert('the body carries access_expires_at', fn(CTGTestState $state) => array_key_exists('access_expires_at', Endpoints::result($state->getSubject()['response']) ?? []), CTGTestPredicates::isTrue())
    ->assert('and the body does not contain refresh_token', fn(CTGTestState $state) => Endpoints::mentionsRefreshToken($state->getSubject()['response']), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('POST /auth/refresh with no cookie — 401 with the authentication failure envelope, byte-identical to a missing bearer token elsewhere; the operation never runs')
    ->stage('refresh with no cookie, and read a gated endpoint with no bearer token', function (CTGTestState $state) use ($auWorld, $auRefresh) {
            $world    = $auWorld();
            $response = $auRefresh($world);
            $gated    = Endpoints::serve([
                'world'     => $auWorld(),
                'producers' => [[\CTG\Userbase\Endpoints\CTGUserbaseMe::class, 'GET']],
                'method'    => 'GET',
            ]);
            return ['response' => $response, 'gated' => $gated, 'world' => $world];
        })
    ->assert('the status is 401', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(401))
    ->assert('the result is the plain STRING envelope', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals('Authorization token required'))
    ->assert('and the whole body is byte-identical to the missing-bearer-token response', fn(CTGTestState $state) => $state->getSubject()['response']['body'] === $state->getSubject()['gated']['body'], CTGTestPredicates::isTrue())
    ->assert('as is the status', fn(CTGTestState $state) => $state->getSubject()['response']['status'] === $state->getSubject()['gated']['status'], CTGTestPredicates::isTrue())
    ->assert('the operation never ran — no refresh token was looked up', fn(CTGTestState $state) => $state->getSubject()['world']['refresh_tokens']->calls('findByHash'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /auth/refresh with an unknown refresh token — 401')
    ->stage('present a cookie value no session ever issued', function (CTGTestState $state) use ($auWorld, $auRefresh) {
            return $auRefresh($auWorld(), ['cookie' => 'a-token-nobody-issued']);
        })
    ->assert('the status is 401', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(401))
    ->assert('and the result is the plain STRING envelope', fn(CTGTestState $state) => Endpoints::result($state->getSubject()), CTGTestPredicates::equals('Authorization token required'))
    ;

$pipelines[] = CTGTest::init('POST /auth/refresh with an expired refresh token — 401')
    ->stage('log in, let the refresh token expire, then present it', function (CTGTestState $state) use ($auWorld, $auLogin, $auRefresh, $auCookieOf) {
            $world  = $auWorld();
            $cookie = $auCookieOf($auLogin($world));
            $world['clock']->advance(Fixture::SCALARS['refresh_ttl'] + 1);
            return $auRefresh($world, ['cookie' => $cookie]);
        })
    ->assert('the status is 401', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(401))
    ->assert('and the result is the plain STRING envelope', fn(CTGTestState $state) => Endpoints::result($state->getSubject()), CTGTestPredicates::equals('Authorization token required'))
    ;

$pipelines[] = CTGTest::init('POST /auth/refresh presenting an already-rotated token — 401, byte-identical to the expired and unknown cases, and the response CLEARS the cookie; the chain is revoked and the mailer recorded REFRESH_REUSE_DETECTED')
    ->stage('log in, refresh once, then present the spent token again', function (CTGTestState $state) use ($auWorld, $auLogin, $auRefresh, $auCookieOf) {
            $world   = $auWorld();
            $spent   = $auCookieOf($auLogin($world));
            $auRefresh($world, ['cookie' => $spent]);
            $reuse   = $auRefresh($world, ['cookie' => $spent]);
            $unknown = $auRefresh($auWorld(), ['cookie' => 'a-token-nobody-issued']);
            return ['reuse' => $reuse, 'unknown' => $unknown, 'world' => $world];
        })
    ->assert('the status is 401', fn(CTGTestState $state) => $state->getSubject()['reuse']['status'], CTGTestPredicates::equals(401))
    ->assert('the body is byte-identical to the unknown-token response', fn(CTGTestState $state) => $state->getSubject()['reuse']['body'] === $state->getSubject()['unknown']['body'], CTGTestPredicates::isTrue())
    ->assert('a clearing cookie directive went out', fn(CTGTestState $state) => Endpoints::cookie($state->getSubject()['reuse']), CTGTestPredicates::isNotNull())
    ->assert('with an empty value', fn(CTGTestState $state) => Endpoints::cookieValue(Endpoints::cookie($state->getSubject()['reuse']) ?? ''), CTGTestPredicates::equals(''))
    ->assert('and Max-Age=0', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()['reuse']) ?? '', 'Max-Age'), CTGTestPredicates::equals('0'))
    ->assert('the chain was revoked', fn(CTGTestState $state) => $state->getSubject()['world']['refresh_tokens']->calls('revokeChain'), CTGTestPredicates::greaterThan(0))
    ->assert('and the mailer recorded REFRESH_REUSE_DETECTED', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['world']['mailer'], 'REFRESH_REUSE_DETECTED')), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('POST /auth/refresh for a user holding ["user"] — 200; the renewed token carries the six self-service permissions')
    ->stage('log in, refresh, and verify the renewed access token', function (CTGTestState $state) use ($auWorld, $auLogin, $auRefresh, $auCookieOf) {
            $world    = $auWorld();
            $cookie   = $auCookieOf($auLogin($world));
            $response = $auRefresh($world, ['cookie' => $cookie]);
            $token    = (Endpoints::result($response) ?? [])['access_token'] ?? null;
            return [
                'response' => $response,
                'claims'   => $token === null ? null : $world['jwt']->verify($token, 'full'),
            ];
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(200))
    ->assert('and the renewed token carries the six self-service permissions', function (CTGTestState $state) {
            $permissions = ($state->getSubject()['claims'] ?? [])['permissions'] ?? null;
            if (!is_array($permissions)) {
                return false;
            }
            sort($permissions);
            $expected = Fixture::USER_PERMISSIONS;
            sort($expected);
            return $permissions === $expected;
        }, CTGTestPredicates::isTrue())
    ;


// ═══════════════════════════════════════════════════════════════
// COOKIE BEHAVIOR — LOGOUT
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('POST /auth/logout — 200 { status: "logged_out" } and a clearing cookie directive whose name, path and attributes match the setting directive exactly')
    ->stage('log in, then log out with the cookie the login set', function (CTGTestState $state) use ($auWorld, $auLogin, $auLogout, $auCookieOf) {
            $world  = $auWorld();
            $login  = $auLogin($world);
            $logout = $auLogout($world, ['cookie' => $auCookieOf($login)]);
            return ['login' => $login, 'logout' => $logout];
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['logout']['status'], CTGTestPredicates::equals(200))
    ->assert('the body is the logged_out status shape', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['logout']), CTGTestPredicates::equals(['status' => 'logged_out']))
    ->assert('a clearing directive went out with an empty value', fn(CTGTestState $state) => Endpoints::cookieValue(Endpoints::cookie($state->getSubject()['logout']) ?? ''), CTGTestPredicates::equals(''))
    ->assert('and Max-Age=0', fn(CTGTestState $state) => Endpoints::attribute(Endpoints::cookie($state->getSubject()['logout']) ?? '', 'Max-Age'), CTGTestPredicates::equals('0'))
    ->assert('its name, path and the three flags match the setting directive exactly', function (CTGTestState $state) {
            $setting  = Endpoints::cookie($state->getSubject()['login']) ?? '';
            $clearing = Endpoints::cookie($state->getSubject()['logout']) ?? '';
            if ($setting === '' || $clearing === '') {
                return false;
            }
            $shape = static fn(string $directive): array => [
                Endpoints::attribute($directive, 'Path'),
                Endpoints::hasAttribute($directive, 'Secure'),
                Endpoints::hasAttribute($directive, 'HttpOnly'),
                Endpoints::attribute($directive, 'SameSite'),
                explode('=', trim(explode(';', $directive, 2)[0]), 2)[0],
            ];
            return $shape($setting) === $shape($clearing);
        }, CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('POST /auth/logout carrying the cookie revokes the session it names — the branch a browser can only reach now that the cookie\'s Path is /auth')
    ->stage('log in, log out with the cookie the login set, then present the same cookie to refresh', function (CTGTestState $state) use ($auWorld, $auLogin, $auLogout, $auRefresh, $auCookieOf) {
            $world  = $auWorld();
            $cookie = $auCookieOf($auLogin($world));
            $logout = $auLogout($world, ['cookie' => $cookie]);
            $world['clock']->advance(60);
            return [
                'world'  => $world,
                'cookie' => $cookie,
                'logout' => $logout,
                'after'  => $auRefresh($world, ['cookie' => $cookie]),
            ];
        })
    ->assert('the logout answered 200', fn(CTGTestState $state) => $state->getSubject()['logout']['status'], CTGTestPredicates::equals(200))
    ->assert('the revocation branch really ran — the record was revoked, not merely read', fn(CTGTestState $state) => $state->getSubject()['world']['refresh_tokens']->calls('revoke'), CTGTestPredicates::equals(1))
    ->assert('nothing is left live for that user', fn(CTGTestState $state) => $state->getSubject()['world']['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 60), CTGTestPredicates::equals([]))
    ->assert('and the cookie no longer refreshes — 401', fn(CTGTestState $state) => $state->getSubject()['after']['status'], CTGTestPredicates::equals(401))
    ;

$pipelines[] = CTGTest::init('POST /auth/logout with no cookie — 200 with the identical body; the operation never runs')
    ->stage('log out twice: once with a cookie, once without', function (CTGTestState $state) use ($auWorld, $auLogin, $auLogout, $auCookieOf) {
            $world   = $auWorld();
            $withOne = $auLogout($world, ['cookie' => $auCookieOf($auLogin($world))]);
            $bare    = $auWorld();
            $without = $auLogout($bare);
            return ['with' => $withOne, 'without' => $without, 'world' => $bare];
        })
    ->assert('the status is 200', fn(CTGTestState $state) => $state->getSubject()['without']['status'], CTGTestPredicates::equals(200))
    ->assert('the body is identical to the cookie-bearing logout', fn(CTGTestState $state) => $state->getSubject()['without']['body'] === $state->getSubject()['with']['body'], CTGTestPredicates::isTrue())
    ->assert('and the operation never ran — no refresh token was looked up', fn(CTGTestState $state) => $state->getSubject()['world']['refresh_tokens']->calls('findByHash'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /auth/logout with no token at all — 200. The authentication lifecycle is permission-free, and logout in particular must always be reachable.')
    ->stage('log out with neither a bearer token nor a cookie', function (CTGTestState $state) use ($auWorld, $auLogout) {
            return $auLogout($auWorld());
        })
    ->assert('the status is 200, not 401', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(200))
    ->assert('and the body is the logged_out status shape', fn(CTGTestState $state) => Endpoints::result($state->getSubject()), CTGTestPredicates::equals(['status' => 'logged_out']))
    ;

return $pipelines;

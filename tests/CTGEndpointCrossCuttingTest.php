<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — the suite-wide obligations.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer": the
// refresh-token bullet that says to assert "across the whole endpoint
// suite", and the JSON-only rejection stated under Request and Response
// Shapes. The CORS obligation is the deployment's, supplied through
// buildServerConfig, and is asserted here across every response kind
// because a header emitted in lifecycle step 1 has to survive a failure
// that short-circuits later.
//
// These three are the assertions that are about EVERY response rather
// than about one endpoint, so they are bound once, across a spread of
// paths and status codes, instead of repeated in each group file.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAdminGroup;
use CTG\Userbase\Endpoints\CTGUserbaseAdminGroupMember;
use CTG\Userbase\Endpoints\CTGUserbaseAdminUsers;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogin;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogout;
use CTG\Userbase\Endpoints\CTGUserbaseAuthRefresh;
use CTG\Userbase\Endpoints\CTGUserbaseAuthRegister;
use CTG\Userbase\Endpoints\CTGUserbaseMe;
use CTG\Userbase\Endpoints\CTGUserbaseMeSessions;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// One account belonging to group 1, and a second group nobody is in
$ccWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'users' => [
        Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com', 'group_ids' => [1]]),
        Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com']),
    ],
    'permissions' => [Fixture::permissionRecord('posts:read')],
    'roles'       => [Fixture::roleRecord('user', Fixture::USER_PERMISSIONS)],
    'groups'      => [Fixture::groupRecord('east', []), Fixture::groupRecord('west', [])],
], $options));

// :: VOID -> ARRAY<STRING,ARRAY>
// One response of every kind the suite produces: 200, 201, 204, 400,
// 401, 403 and 404, each from a different path
$ccSpread = static function () use ($ccWorld): array {
    $me = static fn(array $options): array => Endpoints::serve(array_merge([
        'world'     => $ccWorld(),
        'producers' => [[CTGUserbaseMe::class, 'GET'], [CTGUserbaseMe::class, 'PATCH']],
        'method'    => 'GET',
    ], $options));

    $okWorld     = $ccWorld();
    $createWorld = $ccWorld();
    $noneWorld   = $ccWorld();
    $badWorld    = $ccWorld();
    $missWorld   = $ccWorld();
    $memberWorld = $ccWorld();

    return [
        'ok' => $me(['world' => $okWorld, 'token' => Fixture::userToken($okWorld)]),
        'created' => Endpoints::serve([
            'world'     => $createWorld,
            'producers' => [
                [CTGUserbaseAdminUsers::class, 'GET'],
                [CTGUserbaseAdminUsers::class, 'POST'],
            ],
            'method' => 'POST',
            'token'  => Fixture::adminToken($createWorld),
            'body'   => ['email' => 'three@example.com', 'password' => Fixture::PASSWORD],
        ]),
        'no_content' => Endpoints::serve([
            'world'     => $memberWorld,
            'producers' => [
                [CTGUserbaseAdminGroupMember::class, 'POST'],
                [CTGUserbaseAdminGroupMember::class, 'DELETE'],
            ],
            'method' => 'DELETE',
            'token'  => Fixture::adminToken($memberWorld),
            'query'  => ['id' => '1', 'user_id' => 'u1'],
        ]),
        'bad_request' => Endpoints::serve([
            'world'     => $badWorld,
            'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
            'method'    => 'POST',
            'body'      => ['email' => Fixture::EMAIL],
        ]),
        'unauthorized' => $me([]),
        'forbidden'    => $me(['world' => $noneWorld, 'token' => Fixture::accessToken($noneWorld)]),
        'not_found'    => Endpoints::serve([
            'world'     => $missWorld,
            'producers' => [
                [CTGUserbaseAdminGroup::class, 'GET'],
                [CTGUserbaseAdminGroup::class, 'PATCH'],
                [CTGUserbaseAdminGroup::class, 'DELETE'],
            ],
            'method' => 'DELETE',
            'token'  => Fixture::accessToken($missWorld, ['permissions' => ['groups:delete']]),
            'query'  => ['id' => '99'],
        ]),
    ];
};


// ═══════════════════════════════════════════════════════════════
// NO BODY EVER CARRIES A REFRESH TOKEN
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('No response body from any endpoint contains refresh_token — asserted across the endpoint suite, including the three endpoints that set the cookie')
    ->stage('run the cookie-bearing endpoints and a spread of the others', function (CTGTestState $state) use ($ccWorld, $ccSpread) {
            $world = $ccWorld();
            $login = Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseAuthLogin::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['email' => 'one@example.com', 'password' => Fixture::PASSWORD],
            ]);
            $cookie  = Endpoints::cookieValue(Endpoints::cookie($login) ?? '');
            $refresh = Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseAuthRefresh::class, 'POST']],
                'method'    => 'POST',
                'cookie'    => $cookie,
            ]);
            $logout = Endpoints::serve([
                'world'     => $world,
                'producers' => [[CTGUserbaseAuthLogout::class, 'POST']],
                'method'    => 'POST',
                'cookie'    => Endpoints::cookieValue(Endpoints::cookie($refresh) ?? ''),
            ]);
            $sessionWorld = $ccWorld();
            $sessions = Endpoints::serve([
                'world'     => $sessionWorld,
                'producers' => [
                    [CTGUserbaseMeSessions::class, 'GET'],
                    [CTGUserbaseMeSessions::class, 'DELETE'],
                ],
                'method' => 'GET',
                'token'  => Fixture::userToken($sessionWorld),
            ]);
            $registerWorld = $ccWorld();
            $register = Endpoints::serve([
                'world'     => $registerWorld,
                'producers' => [[CTGUserbaseAuthRegister::class, 'POST']],
                'method'    => 'POST',
                'body'      => ['email' => 'four@example.com', 'password' => Fixture::PASSWORD],
            ]);
            return array_merge($ccSpread(), [
                'login'    => $login,
                'refresh'  => $refresh,
                'logout'   => $logout,
                'sessions' => $sessions,
                'register' => $register,
                'cookie'   => $cookie,
            ]);
        })
    ->assert('the login really did hand out a cookie, so this is not vacuous', fn(CTGTestState $state) => $state->getSubject()['cookie'], CTGTestPredicates::isNotNull())
    ->assert('no body anywhere mentions refresh_token', function (CTGTestState $state) {
            foreach ($state->getSubject() as $key => $response) {
                if ($key === 'cookie' || !is_array($response)) {
                    continue;
                }
                if (Endpoints::mentionsRefreshToken($response)) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('and the plaintext token itself never appears in one either', function (CTGTestState $state) {
            $cookie = $state->getSubject()['cookie'];
            if (!is_string($cookie) || $cookie === '') {
                return false;
            }
            foreach ($state->getSubject() as $key => $response) {
                if ($key === 'cookie' || !is_array($response) || $response['body'] === null) {
                    continue;
                }
                if (str_contains($response['body'], $cookie)) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ;


// ═══════════════════════════════════════════════════════════════
// CORS HEADERS ARE ON EVERY RESPONSE
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('The CORS headers the policy earns a request are present on every response — success, created, no-content, and every failure kind alike')
    ->stage('collect one response of every status the suite produces', fn(CTGTestState $state) => $ccSpread())
    ->assert('the spread really covers seven status codes', function (CTGTestState $state) {
            return array_map(
                static fn(array $one): ?int => $one['status'],
                $state->getSubject()
            ) === ['ok' => 200, 'created' => 201, 'no_content' => 204, 'bad_request' => 400,
                   'unauthorized' => 401, 'forbidden' => 403, 'not_found' => 404];
        }, CTGTestPredicates::isTrue())
    ->assert('and every one of them carries the CORS headers', function (CTGTestState $state) {
            foreach ($state->getSubject() as $response) {
                if (!Endpoints::hasCORS($response)) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('including the bodyless 204, whose headers are all there is', fn(CTGTestState $state) => Endpoints::hasCORS($state->getSubject()['no_content']), CTGTestPredicates::isTrue())
    ->assert('and the 401 the auth gate emits before any handler runs', fn(CTGTestState $state) => Endpoints::hasCORS($state->getSubject()['unauthorized']), CTGTestPredicates::isTrue())
    ;


// ═══════════════════════════════════════════════════════════════
// JSON-ONLY BODIES
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('A non-empty body whose content type is not JSON is rejected 400 with the INVALID_CONTENT_TYPE envelope, before any parameter is read and before any flow runs — at every endpoint, not only the ones a form could plausibly target')
    ->stage('post a form-encoded body at three different paths, and an empty body at one', function (CTGTestState $state) use ($ccWorld) {
            $loginWorld    = $ccWorld();
            $registerWorld = $ccWorld();
            $adminWorld    = $ccWorld();
            $emptyWorld    = $ccWorld();
            $form = 'email=' . rawurlencode('one@example.com') . '&password=' . rawurlencode(Fixture::PASSWORD);
            return [
                'login' => Endpoints::serve([
                    'world'       => $loginWorld,
                    'producers'   => [[CTGUserbaseAuthLogin::class, 'POST']],
                    'method'      => 'POST',
                    'body'        => $form,
                    'contentType' => 'application/x-www-form-urlencoded',
                ]),
                'register' => Endpoints::serve([
                    'world'       => $registerWorld,
                    'producers'   => [[CTGUserbaseAuthRegister::class, 'POST']],
                    'method'      => 'POST',
                    'body'        => $form,
                    'contentType' => 'application/x-www-form-urlencoded',
                ]),
                'admin' => Endpoints::serve([
                    'world'     => $adminWorld,
                    'producers' => [
                        [CTGUserbaseAdminUsers::class, 'GET'],
                        [CTGUserbaseAdminUsers::class, 'POST'],
                    ],
                    'method'      => 'POST',
                    'token'       => Fixture::adminToken($adminWorld),
                    'body'        => $form,
                    'contentType' => 'application/x-www-form-urlencoded',
                ]),
                'text' => Endpoints::serve([
                    'world'       => $ccWorld(),
                    'producers'   => [[CTGUserbaseAuthLogin::class, 'POST']],
                    'method'      => 'POST',
                    'body'        => 'email=one@example.com',
                    'contentType' => 'text/plain',
                ]),
                'empty' => Endpoints::serve([
                    'world'     => $emptyWorld,
                    'producers' => [
                        [CTGUserbaseMeSessions::class, 'GET'],
                        [CTGUserbaseMeSessions::class, 'DELETE'],
                    ],
                    'method' => 'GET',
                    'token'  => Fixture::userToken($emptyWorld),
                ]),
                'login_world' => $loginWorld,
            ];
        })
    ->assert('the form body is refused at every path with 400', function (CTGTestState $state) {
            $subject = $state->getSubject();
            return array_map(
                static fn(string $key): ?int => $subject[$key]['status'],
                ['login', 'register', 'admin', 'text']
            ) === [400, 400, 400, 400];
        }, CTGTestPredicates::isTrue())
    ->assert('with the INVALID_CONTENT_TYPE envelope', function (CTGTestState $state) {
            $subject = $state->getSubject();
            foreach (['login', 'register', 'admin', 'text'] as $key) {
                $type = (Endpoints::result($subject[$key]) ?? [])['type'] ?? null;
                if ($type !== 'INVALID_CONTENT_TYPE') {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('carrying the fixed message', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['login']) ?? [])['message'] ?? null, CTGTestPredicates::equals('Unsupported content type'))
    ->assert('no parameter failure is reported — nothing was read', fn(CTGTestState $state) => array_key_exists('password', Endpoints::result($state->getSubject()['login']) ?? []), CTGTestPredicates::isFalse())
    ->assert('and no flow ran', fn(CTGTestState $state) => $state->getSubject()['login_world']['users']->calls('findByEmail'), CTGTestPredicates::equals(0))
    ->assert('while an empty body is untouched by the gate — the rule runs only on a non-empty body', fn(CTGTestState $state) => $state->getSubject()['empty']['status'], CTGTestPredicates::equals(200))
    ;

return $pipelines;

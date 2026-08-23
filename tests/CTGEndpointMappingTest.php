<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — the Error-to-HTTP mapping.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer", the Error
// mapping block. Most of these cases are stated about the mapping
// itself ("a GROUP_NOT_FOUND reaching the mapping"), so they are bound
// against CTGUserbaseHTTP::toHTTPError directly — the pure function the
// doc names, asserted in both expose_error_details settings. The two
// that name an operation (the /password/forgot enumeration case and the
// PASSWORD_POLICY_VIOLATION exposure case) are bound end to end in
// CTGEndpointPasswordTest, and the Subset Rule refusal is bound end to
// end here, because "the response does not name which role tripped it"
// is a statement about a response.
//
// All-fakes: CTGUserbaseFixture::world, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\APIServer\CTGServerError;
use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Endpoints\CTGUserbaseAdminUser;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// The endpoint layer over an otherwise empty world — the mapping reads
// nothing but the error it is handed
$emHTTP = static fn(bool $expose = false) => Fixture::http(Fixture::world(), $expose);

// :: STRING, ?BOOL, ?ARRAY -> ARRAY
// One error through the mapping
$emMap = static fn(string $type, ?bool $expose = null, ?array $data = null): array => $emHTTP($expose ?? false)
    ->toHTTPError(new CTGUserbaseError($type, null, $data), $expose);

// The six statuses the mapping table uses
$emStatuses = [401, 403, 404, 409, 422, 500];

// :: STRING, ?ARRAY, ?ARRAY -> MIXED
// One error through failure(), returning whatever it threw — or the
// SENTINEL string when it returned instead, which is itself a failure
$emThrow = static function (string $type, ?array $headers = null, ?array $data = null) use ($emHTTP): mixed {
    try {
        $emHTTP(true)->failure(new CTGUserbaseError($type, null, $data), $headers ?? []);
    } catch (CTGServerError $thrown) {
        return $thrown;
    }
    return 'RETURNED INSTEAD OF THROWING';
};


// ═══════════════════════════════════════════════════════════════
// THE FAMILIES THAT MUST BE INDISTINGUISHABLE
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('A REFRESH_TOKEN_REUSED reaching the mapping — 401 "Authorization token required", byte-identical to a REFRESH_TOKEN_EXPIRED response')
    ->stage('map the three refresh failures', fn(CTGTestState $state) => [
        'reused'  => $emMap('REFRESH_TOKEN_REUSED'),
        'expired' => $emMap('REFRESH_TOKEN_EXPIRED'),
        'unknown' => $emMap('REFRESH_TOKEN_UNKNOWN'),
    ])
    ->assert('the reuse maps to 401', fn(CTGTestState $state) => $state->getSubject()['reused']['status'], CTGTestPredicates::equals(401))
    ->assert('with the plain-STRING envelope', fn(CTGTestState $state) => $state->getSubject()['reused']['envelope'], CTGTestPredicates::equals('Authorization token required'))
    ->assert('the envelope really is a STRING, not a map', fn(CTGTestState $state) => $state->getSubject()['reused']['envelope'], CTGTestPredicates::isType('string'))
    ->assert('and the three are identical — a dead session credential is a dead session credential', fn(CTGTestState $state) => $state->getSubject()['reused'] === $state->getSubject()['expired']
        && $state->getSubject()['expired'] === $state->getSubject()['unknown'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('A SESSION_NOT_OWNED — 404 "Resource not found", byte-identical to a SESSION_NOT_FOUND response')
    ->stage('map the two session failures', fn(CTGTestState $state) => [
        'not_owned' => $emMap('SESSION_NOT_OWNED'),
        'not_found' => $emMap('SESSION_NOT_FOUND'),
    ])
    ->assert('SESSION_NOT_OWNED maps to 404, not 403', fn(CTGTestState $state) => $state->getSubject()['not_owned']['status'], CTGTestPredicates::equals(404))
    ->assert('with the generic message', fn(CTGTestState $state) => ($state->getSubject()['not_owned']['envelope'] ?? [])['message'] ?? null, CTGTestPredicates::equals('Resource not found'))
    ->assert('the envelope reports SESSION_NOT_FOUND — the wire type collapses', fn(CTGTestState $state) => ($state->getSubject()['not_owned']['envelope'] ?? [])['type'] ?? null, CTGTestPredicates::equals('SESSION_NOT_FOUND'))
    ->assert('and the two are identical, the reported type included — a caller cannot probe for session ids belonging to other accounts', fn(CTGTestState $state) => $state->getSubject()['not_owned'] === $state->getSubject()['not_found'], CTGTestPredicates::isTrue())
    ->assert('while the error itself keeps its precise type for internal consumers', fn(CTGTestState $state) => (new CTGUserbaseError('SESSION_NOT_OWNED'))->type, CTGTestPredicates::equals('SESSION_NOT_OWNED'))
    ;

$pipelines[] = CTGTest::init('A GROUP_NOT_FOUND — 404 "Resource not found", carrying no details in either expose_error_details setting, and identical in status, message and details to a USER_NOT_FOUND response. The two keep their own wire types and are NOT byte-identical: nothing is being hidden between them.')
    ->stage('map both missing-record failures under both exposure settings', fn(CTGTestState $state) => [
        'group_hidden' => $emMap('GROUP_NOT_FOUND', false),
        'user_hidden'  => $emMap('USER_NOT_FOUND', false),
        'group_shown'  => $emMap('GROUP_NOT_FOUND', true),
        'user_shown'   => $emMap('USER_NOT_FOUND', true),
    ])
    ->assert('the group failure maps to 404', fn(CTGTestState $state) => $state->getSubject()['group_hidden']['status'], CTGTestPredicates::equals(404))
    ->assert('so does the user failure', fn(CTGTestState $state) => $state->getSubject()['user_hidden']['status'], CTGTestPredicates::equals(404))
    ->assert('both carry the generic message', fn(CTGTestState $state) => [
            ($state->getSubject()['group_hidden']['envelope'] ?? [])['message'] ?? null,
            ($state->getSubject()['user_hidden']['envelope'] ?? [])['message'] ?? null,
        ], CTGTestPredicates::equals(['Resource not found', 'Resource not found']))
    ->assert('identical in status, message and details with details hidden', fn(CTGTestState $state) => [
            $state->getSubject()['group_hidden']['status'],
            ($state->getSubject()['group_hidden']['envelope'] ?? [])['message'] ?? null,
            ($state->getSubject()['group_hidden']['envelope'] ?? [])['details'] ?? null,
        ] === [
            $state->getSubject()['user_hidden']['status'],
            ($state->getSubject()['user_hidden']['envelope'] ?? [])['message'] ?? null,
            ($state->getSubject()['user_hidden']['envelope'] ?? [])['details'] ?? null,
        ], CTGTestPredicates::isTrue())
    ->assert('and identical the same way with details exposed', fn(CTGTestState $state) => [
            $state->getSubject()['group_shown']['status'],
            ($state->getSubject()['group_shown']['envelope'] ?? [])['message'] ?? null,
            ($state->getSubject()['group_shown']['envelope'] ?? [])['details'] ?? null,
        ] === [
            $state->getSubject()['user_shown']['status'],
            ($state->getSubject()['user_shown']['envelope'] ?? [])['message'] ?? null,
            ($state->getSubject()['user_shown']['envelope'] ?? [])['details'] ?? null,
        ], CTGTestPredicates::isTrue())
    ->assert('each keeps its own wire type', fn(CTGTestState $state) => [
            ($state->getSubject()['group_hidden']['envelope'] ?? [])['type'] ?? null,
            ($state->getSubject()['user_hidden']['envelope'] ?? [])['type'] ?? null,
        ], CTGTestPredicates::equals(['GROUP_NOT_FOUND', 'USER_NOT_FOUND']))
    ->assert('so the two responses are NOT byte-identical — the collapse applies only where the status was chosen to hide something', fn(CTGTestState $state) => $state->getSubject()['group_hidden'] === $state->getSubject()['user_hidden'], CTGTestPredicates::isFalse())
    ->assert('neither carries details when hidden', fn(CTGTestState $state) => array_key_exists('details', $state->getSubject()['group_hidden']['envelope'] ?? []), CTGTestPredicates::isFalse())
    ->assert('nor when exposed — that identity is what makes a scoped 403 and a global 404 the only two outcomes', fn(CTGTestState $state) => array_key_exists('details', $state->getSubject()['group_shown']['envelope'] ?? []), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('A GROUP_ALREADY_EXISTS — 409 "Group already exists"')
    ->stage('map the conflict', fn(CTGTestState $state) => $emMap('GROUP_ALREADY_EXISTS'))
    ->assert('the status is 409', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(409))
    ->assert('with the type', fn(CTGTestState $state) => ($state->getSubject()['envelope'] ?? [])['type'] ?? null, CTGTestPredicates::equals('GROUP_ALREADY_EXISTS'))
    ->assert('and the stated message', fn(CTGTestState $state) => ($state->getSubject()['envelope'] ?? [])['message'] ?? null, CTGTestPredicates::equals('Group already exists'))
    ;

$pipelines[] = CTGTest::init('A PERMISSION_DENIED — 403 with the operation failure shape carrying type PERMISSION_DENIED, not the plain-string authorization shape')
    ->stage('map the refusal, and an authentication failure alongside it', fn(CTGTestState $state) => [
        'denied' => $emMap('PERMISSION_DENIED'),
        'token'  => $emMap('TOKEN_EXPIRED'),
    ])
    ->assert('the status is 403', fn(CTGTestState $state) => $state->getSubject()['denied']['status'], CTGTestPredicates::equals(403))
    ->assert('the envelope is a map', fn(CTGTestState $state) => $state->getSubject()['denied']['envelope'], CTGTestPredicates::isType('array'))
    ->assert('carrying the type', fn(CTGTestState $state) => ($state->getSubject()['denied']['envelope'] ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('and the generic message', fn(CTGTestState $state) => ($state->getSubject()['denied']['envelope'] ?? [])['message'] ?? null, CTGTestPredicates::equals('Insufficient permissions'))
    ->assert('while a token failure is the plain STRING at 401 — 403 is the only authorization outcome that is not', fn(CTGTestState $state) => $state->getSubject()['token']['envelope'], CTGTestPredicates::isType('string'))
    ;


// ═══════════════════════════════════════════════════════════════
// DETAIL EXPOSURE
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('A TOO_MANY_ATTEMPTS with expose_error_details: true — 403 with result.details.retry_after present')
    ->stage('map the throttle with details exposed', fn(CTGTestState $state) => $emMap('TOO_MANY_ATTEMPTS', true, ['retry_after' => 900]))
    ->assert('the status is 403', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(403))
    ->assert('with the stated message', fn(CTGTestState $state) => ($state->getSubject()['envelope'] ?? [])['message'] ?? null, CTGTestPredicates::equals('Too many attempts'))
    ->assert('and details.retry_after present', fn(CTGTestState $state) => (($state->getSubject()['envelope'] ?? [])['details'] ?? [])['retry_after'] ?? null, CTGTestPredicates::equals(900))
    ;

$pipelines[] = CTGTest::init('The same with expose_error_details: false — 403 with NO details key anywhere in the response')
    ->stage('map the throttle with details hidden', fn(CTGTestState $state) => $emMap('TOO_MANY_ATTEMPTS', false, ['retry_after' => 900]))
    ->assert('the status is still 403', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(403))
    ->assert('the message is unchanged', fn(CTGTestState $state) => ($state->getSubject()['envelope'] ?? [])['message'] ?? null, CTGTestPredicates::equals('Too many attempts'))
    ->assert('and there is no details key at all — not one holding null', fn(CTGTestState $state) => array_key_exists('details', $state->getSubject()['envelope'] ?? []), CTGTestPredicates::isFalse())
    ->assert('nor does the encoded envelope mention it', fn(CTGTestState $state) => str_contains(json_encode($state->getSubject()['envelope']) ?: '', 'details'), CTGTestPredicates::isFalse())
    ;


// ═══════════════════════════════════════════════════════════════
// THE SUBSET RULE REFUSAL, AT THE BOUNDARY
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('A Subset Rule refusal from adminUpdateUser — 403 with the same shape as any other PERMISSION_DENIED; the response does not name which role tripped it')
    ->stage('assign a role conferring a permission the actor does not hold', function (CTGTestState $state) {
            $world = Fixture::world([
                'users' => [
                    Fixture::userRecord(['id' => 'u1', 'email' => 'one@example.com']),
                    Fixture::userRecord(['id' => 'u2', 'email' => 'two@example.com']),
                ],
                'permissions' => [Fixture::permissionRecord('posts:write')],
                'roles'       => [
                    Fixture::roleRecord('user', Fixture::USER_PERMISSIONS),
                    Fixture::roleRecord('writer', ['posts:write']),
                ],
            ]);
            $item = static fn(array $options): array => Endpoints::serve(array_merge([
                'world'     => $world,
                'producers' => [
                    [CTGUserbaseAdminUser::class, 'GET'],
                    [CTGUserbaseAdminUser::class, 'PATCH'],
                    [CTGUserbaseAdminUser::class, 'DELETE'],
                ],
                'method' => 'PATCH',
            ], $options));
            return [
                'subset' => $item([
                    'token' => Fixture::accessToken($world, ['sub' => 'u1', 'permissions' => ['users:update']]),
                    'query' => ['id' => 'u2'],
                    'body'  => ['roles' => ['writer']],
                ]),
                'plain' => $item([
                    'token' => Fixture::accessToken($world, ['sub' => 'u1']),
                    'query' => ['id' => 'u2'],
                    'body'  => ['name' => 'Renamed'],
                ]),
                'world' => $world,
            ];
        })
    ->assert('the status is 403', fn(CTGTestState $state) => $state->getSubject()['subset']['status'], CTGTestPredicates::equals(403))
    ->assert('with type PERMISSION_DENIED', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['subset']) ?? [])['type'] ?? null, CTGTestPredicates::equals('PERMISSION_DENIED'))
    ->assert('byte-identical to an ordinary permission refusal', fn(CTGTestState $state) => $state->getSubject()['subset']['body'] === $state->getSubject()['plain']['body'], CTGTestPredicates::isTrue())
    ->assert('and the response does not name the role that tripped it', fn(CTGTestState $state) => str_contains($state->getSubject()['subset']['body'] ?? '', 'writer'), CTGTestPredicates::isFalse())
    ->assert('nor the permission behind it', fn(CTGTestState $state) => str_contains($state->getSubject()['subset']['body'] ?? '', 'posts:write'), CTGTestPredicates::isFalse())
    ->assert('and the target keeps its roles', fn(CTGTestState $state) => $state->getSubject()['world']['users']->findById('u2')['roles'], CTGTestPredicates::equals(['user']))
    ;


// ═══════════════════════════════════════════════════════════════
// NO ERROR TYPE MAPS TO NOTHING
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('toHttpError on every error type in the error table returns a status present in this document\'s mapping — no error type maps to nothing')
    ->stage('walk the whole TYPES map through the mapping', function (CTGTestState $state) use ($emMap) {
            $mapped = [];
            foreach (array_keys(CTGUserbaseError::TYPES) as $type) {
                $mapped[$type] = $emMap($type);
            }
            return $mapped;
        })
    ->assert('every type came back with a status', function (CTGTestState $state) {
            foreach ($state->getSubject() as $one) {
                if (!isset($one['status']) || !is_int($one['status'])) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('and every status is one the mapping table states', function (CTGTestState $state) use ($emStatuses) {
            foreach ($state->getSubject() as $one) {
                if (!in_array($one['status'], $emStatuses, true)) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('every envelope is either the plain STRING or a map carrying type and message', function (CTGTestState $state) {
            foreach ($state->getSubject() as $one) {
                $envelope = $one['envelope'] ?? null;
                if (is_string($envelope)) {
                    continue;
                }
                if (!is_array($envelope)
                    || !isset($envelope['type'])
                    || !array_key_exists('message', $envelope)) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('and the plain-STRING envelope is used by exactly the thirteen authentication types', function (CTGTestState $state) {
            $strings = [];
            foreach ($state->getSubject() as $type => $one) {
                if (is_string($one['envelope'] ?? null)) {
                    $strings[] = $type;
                }
            }
            sort($strings);
            $expected = [
                'REFRESH_TOKEN_EXPIRED', 'REFRESH_TOKEN_REUSED', 'REFRESH_TOKEN_UNKNOWN',
                'TOKEN_ALGORITHM_MISMATCH', 'TOKEN_AUDIENCE_INVALID', 'TOKEN_CLAIM_MISSING',
                'TOKEN_EXPIRED', 'TOKEN_ISSUER_INVALID', 'TOKEN_KEY_UNKNOWN',
                'TOKEN_MALFORMED', 'TOKEN_NOT_YET_VALID', 'TOKEN_SCOPE_INVALID',
                'TOKEN_SIGNATURE_INVALID',
            ];
            sort($expected);
            return $strings === $expected;
        }, CTGTestPredicates::isTrue())
    ;

// ═══════════════════════════════════════════════════════════════
// FAILURE() HAS ONE SHAPE — IT THROWS
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('The userbase 401 family leaves failure() as a thrown CTGServerError carrying api-server 2.1\'s STRING result form — status 401, the message as the whole result, and no type or details on the wire')
    ->stage('throw one of the thirteen authentication types through failure()', fn(CTGTestState $state) => $emThrow('REFRESH_TOKEN_UNKNOWN'))
    ->assert('failure() threw rather than returning', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(CTGServerError::class))
    ->assert('under status 401', fn(CTGTestState $state) => $state->getSubject()->httpStatus, CTGTestPredicates::equals(401))
    ->assert('carrying the STRING result form', fn(CTGTestState $state) => $state->getSubject()->isStringResult(), CTGTestPredicates::isTrue())
    ->assert('whose result IS the message', fn(CTGTestState $state) => $state->getSubject()->toResult(true), CTGTestPredicates::equals('Authorization token required'))
    ->assert('and the exposure flag cannot change it — there is no map to add a key to', fn(CTGTestState $state) => $state->getSubject()->toResult(false), CTGTestPredicates::equals('Authorization token required'))
    ->assert('the result is a STRING, not a map', fn(CTGTestState $state) => $state->getSubject()->toResult(true), CTGTestPredicates::isType('string'))
    ->assert('the wire type is the factory\'s UNAUTHENTICATED, which the envelope never shows', fn(CTGTestState $state) => $state->getSubject()->type, CTGTestPredicates::equals('UNAUTHENTICATED'))
    ->assert('and it carries no details', fn(CTGTestState $state) => $state->getSubject()->details, CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('All thirteen authentication types throw the STRING form and nothing else does — the shape rule is the mapping\'s, asserted at the emission boundary')
    ->stage('throw every mapped type through failure()', function (CTGTestState $state) use ($emThrow) {
            $thrown = [];
            foreach (array_merge(
                \CTG\Userbase\Endpoints\CTGUserbaseHTTP::AUTH_TYPES,
                array_keys(\CTG\Userbase\Endpoints\CTGUserbaseHTTP::MAPPING)
            ) as $type) {
                $thrown[$type] = $emThrow($type);
            }
            return $thrown;
        })
    ->assert('every one of them threw', function (CTGTestState $state) {
            foreach ($state->getSubject() as $one) {
                if (!($one instanceof CTGServerError)) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('and the STRING form is carried by exactly the thirteen authentication types', function (CTGTestState $state) {
            $strings = [];
            foreach ($state->getSubject() as $type => $one) {
                if ($one->isStringResult()) {
                    $strings[] = $type;
                }
            }
            sort($strings);
            $expected = \CTG\Userbase\Endpoints\CTGUserbaseHTTP::AUTH_TYPES;
            sort($expected);
            return $strings === $expected;
        }, CTGTestPredicates::isTrue())
    ->assert('every STRING-form error is a 401, and every map-form one is not', function (CTGTestState $state) {
            foreach ($state->getSubject() as $one) {
                if ($one->isStringResult() !== ($one->httpStatus === 401)) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('A map-shaped failure still throws the map form — the rebind changed which shapes are thrown, not what either one says')
    ->stage('throw a GROUP_NOT_FOUND carrying data through failure()', fn(CTGTestState $state) => $emThrow('GROUP_NOT_FOUND', null, ['group' => 'editors']))
    ->assert('it threw', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(CTGServerError::class))
    ->assert('under status 404', fn(CTGTestState $state) => $state->getSubject()->httpStatus, CTGTestPredicates::equals(404))
    ->assert('and it does NOT carry the STRING form', fn(CTGTestState $state) => $state->getSubject()->isStringResult(), CTGTestPredicates::isFalse())
    ->assert('its result is the type/message map', fn(CTGTestState $state) => $state->getSubject()->toResult(false), CTGTestPredicates::equals(['type' => 'GROUP_NOT_FOUND', 'message' => 'Resource not found']))
    ->assert('with details present only when exposed', fn(CTGTestState $state) => $state->getSubject()->toResult(true), CTGTestPredicates::equals(['type' => 'GROUP_NOT_FOUND', 'message' => 'Resource not found', 'details' => ['group' => 'editors']]))
    ;

$pipelines[] = CTGTest::init('The clearing Set-Cookie on a reuse-detected refresh rides the thrown error\'s header map — the STRING form carries headers in the position every other factory gives to details')
    ->stage('throw REFRESH_TOKEN_REUSED with the clearing directive', fn(CTGTestState $state) => $emThrow(
        'REFRESH_TOKEN_REUSED',
        ['Set-Cookie' => \CTG\Userbase\Endpoints\CTGUserbaseCookie::clearRefreshCookie()]
    ))
    ->assert('it threw', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(CTGServerError::class))
    ->assert('carrying the STRING form', fn(CTGTestState $state) => $state->getSubject()->isStringResult(), CTGTestPredicates::isTrue())
    ->assert('and the clearing directive is on the error, byte for byte', fn(CTGTestState $state) => $state->getSubject()->headers()['Set-Cookie'] ?? null, CTGTestPredicates::equals(\CTG\Userbase\Endpoints\CTGUserbaseCookie::clearRefreshCookie()))
    ->assert('and nothing else was added to the header map', fn(CTGTestState $state) => array_keys($state->getSubject()->headers()), CTGTestPredicates::equals(['Set-Cookie']))
    ;

return $pipelines;

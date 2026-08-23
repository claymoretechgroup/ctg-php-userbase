<?php
declare(strict_types=1);

// Conformance: Error Construction.
//
// Design doc "Conformance Test Cases" -> "Error Construction". One
// pipeline per case, in doc order. The subject is CTGUserbaseError
// itself: bidirectional construction from a type name or an integer
// code, `lookup` in both directions, and the three type names that must
// NOT exist.
//
// The two must-not-exist cases (PASSWORD_BREACHED,
// REFRESH_TOKEN_REVOKED) and the third (GROUP_NAME_INVALID) are
// deliberate guards, not leftovers. Do not delete them when adding error
// types.
//
// All-fakes: nothing is constructed but the error itself.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;

$pipelines = [];

// :: CALLABLE -> \Throwable|NULL
// The throwable a call raised, or NULL when it completed
$ecThrown = static function (callable $call): ?\Throwable {
    try {
        $call();
        return null;
    } catch (\Throwable $thrown) {
        return $thrown;
    }
};

// :: STRING|INT -> ARRAY
// The observable surface of one constructed error
$ecBuild = static fn(string|int $key): array => (static function (CTGUserbaseError $error): array {
    return [
        'type' => $error->type,
        'code' => $error->getCode(),
        'msg'  => $error->msg,
        'data' => $error->data,
    ];
})(new CTGUserbaseError($key));


// ═══════════════════════════════════════════════════════════════
// CONSTRUCTION FROM EITHER HALF OF THE PAIR
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('UserbaseError("TOKEN_EXPIRED") — creates an error with type TOKEN_EXPIRED and code 1007')
    ->stage('construct from the type name', fn(CTGTestState $state) => $ecBuild('TOKEN_EXPIRED'))
    ->assert('the type is TOKEN_EXPIRED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOKEN_EXPIRED'))
    ->assert('the code is 1007', fn(CTGTestState $state) => $state->getSubject()['code'], CTGTestPredicates::equals(1007))
    ->assert('and it is an \Exception, so it can be thrown', fn(CTGTestState $state) => new CTGUserbaseError('TOKEN_EXPIRED'), CTGTestPredicates::isInstanceOf(\Exception::class))
    ;

$pipelines[] = CTGTest::init('UserbaseError(1007) — creates the identical error')
    ->stage('construct from the integer code and from the name', fn(CTGTestState $state) => [
        'from_code' => $ecBuild(1007),
        'from_name' => $ecBuild('TOKEN_EXPIRED'),
    ])
    ->assert('the type recovered from the code is TOKEN_EXPIRED', fn(CTGTestState $state) => $state->getSubject()['from_code']['type'], CTGTestPredicates::equals('TOKEN_EXPIRED'))
    ->assert('the code is 1007', fn(CTGTestState $state) => $state->getSubject()['from_code']['code'], CTGTestPredicates::equals(1007))
    ->assert('and the two are identical in type, code, message and details', fn(CTGTestState $state) => $state->getSubject()['from_code'] === $state->getSubject()['from_name'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('UserbaseError("NOT_A_TYPE") — raises the platform\'s native argument error immediately')
    ->stage('construct from an unknown name', fn(CTGTestState $state) => $ecThrown(fn() => new CTGUserbaseError('NOT_A_TYPE')))
    ->assert('something was raised', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isNotNull())
    ->assert('and it is the native argument error', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(\InvalidArgumentException::class))
    ->assert('not a userbase error — the type table cannot report on a type it does not have', fn(CTGTestState $state) => $state->getSubject() instanceof CTGUserbaseError, CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('UserbaseError(9999) — raises the platform\'s native argument error immediately')
    ->stage('construct from an unknown code', fn(CTGTestState $state) => $ecThrown(fn() => new CTGUserbaseError(9999)))
    ->assert('something was raised', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isNotNull())
    ->assert('and it is the native argument error', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(\InvalidArgumentException::class))
    ;


// ═══════════════════════════════════════════════════════════════
// LOOKUP, IN BOTH DIRECTIONS
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('lookup("TOO_MANY_ATTEMPTS") — returns 5000')
    ->assert('the name resolves to its code', fn(CTGTestState $state) => CTGUserbaseError::lookup('TOO_MANY_ATTEMPTS'), CTGTestPredicates::equals(5000))
    ->assert('and the code is an INT, not its decimal string', fn(CTGTestState $state) => CTGUserbaseError::lookup('TOO_MANY_ATTEMPTS'), CTGTestPredicates::isType('integer'))
    ;

$pipelines[] = CTGTest::init('lookup(5000) — returns "TOO_MANY_ATTEMPTS"')
    ->assert('the code resolves to its name', fn(CTGTestState $state) => CTGUserbaseError::lookup(5000), CTGTestPredicates::equals('TOO_MANY_ATTEMPTS'))
    ->assert('and the name is a STRING', fn(CTGTestState $state) => CTGUserbaseError::lookup(5000), CTGTestPredicates::isType('string'))
    ;


// ═══════════════════════════════════════════════════════════════
// THE TYPES THAT EXIST, AND THE THREE THAT MUST NOT
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('UserbaseError("PASSWORD_POLICY_VIOLATION") — code 4006')
    ->stage('construct', fn(CTGTestState $state) => $ecBuild('PASSWORD_POLICY_VIOLATION'))
    ->assert('the code is 4006', fn(CTGTestState $state) => $state->getSubject()['code'], CTGTestPredicates::equals(4006))
    ->assert('and the type round-trips', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PASSWORD_POLICY_VIOLATION'))
    ;

$pipelines[] = CTGTest::init('UserbaseError("PASSWORD_BREACHED") — raises the platform\'s native argument error; the type does not exist in this version')
    ->stage('construct from a type this version deliberately does not carry', fn(CTGTestState $state) => $ecThrown(fn() => new CTGUserbaseError('PASSWORD_BREACHED')))
    ->assert('the native argument error is raised', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(\InvalidArgumentException::class))
    ->assert('and the name is absent from the TYPES map — breach checking is deferred, not half-present', fn(CTGTestState $state) => array_key_exists('PASSWORD_BREACHED', CTGUserbaseError::TYPES), CTGTestPredicates::isFalse())
    ->assert('and lookup reports it as unknown rather than raising', fn(CTGTestState $state) => CTGUserbaseError::lookup('PASSWORD_BREACHED'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('UserbaseError("REFRESH_TOKEN_REVOKED") — likewise raises; the type does not exist')
    ->stage('construct from a type this version deliberately does not carry', fn(CTGTestState $state) => $ecThrown(fn() => new CTGUserbaseError('REFRESH_TOKEN_REVOKED')))
    ->assert('the native argument error is raised', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(\InvalidArgumentException::class))
    ->assert('and the name is absent from the TYPES map — a spent refresh token is a reuse event, not a softer revocation', fn(CTGTestState $state) => array_key_exists('REFRESH_TOKEN_REVOKED', CTGUserbaseError::TYPES), CTGTestPredicates::isFalse())
    ->assert('while REFRESH_TOKEN_REUSED, which carries that meaning, does exist', fn(CTGTestState $state) => CTGUserbaseError::lookup('REFRESH_TOKEN_REUSED'), CTGTestPredicates::equals(3002))
    ;

$pipelines[] = CTGTest::init('UserbaseError("PERMISSION_DENIED") — code 6000')
    ->stage('construct', fn(CTGTestState $state) => $ecBuild('PERMISSION_DENIED'))
    ->assert('the code is 6000', fn(CTGTestState $state) => $state->getSubject()['code'], CTGTestPredicates::equals(6000))
    ;

$pipelines[] = CTGTest::init('UserbaseError(6004) — type ADMIN_EXISTS')
    ->stage('construct from the code', fn(CTGTestState $state) => $ecBuild(6004))
    ->assert('the type is ADMIN_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ADMIN_EXISTS'))
    ->assert('and the code survives the round trip', fn(CTGTestState $state) => $state->getSubject()['code'], CTGTestPredicates::equals(6004))
    ;

$pipelines[] = CTGTest::init('UserbaseError("GROUP_NOT_FOUND") — code 6008')
    ->stage('construct', fn(CTGTestState $state) => $ecBuild('GROUP_NOT_FOUND'))
    ->assert('the code is 6008', fn(CTGTestState $state) => $state->getSubject()['code'], CTGTestPredicates::equals(6008))
    ;

$pipelines[] = CTGTest::init('UserbaseError(6009) — type GROUP_ALREADY_EXISTS')
    ->stage('construct from the code', fn(CTGTestState $state) => $ecBuild(6009))
    ->assert('the type is GROUP_ALREADY_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('GROUP_ALREADY_EXISTS'))
    ;

$pipelines[] = CTGTest::init('UserbaseError("GROUP_NAME_INVALID") — raises; there is no group-name error type, and a bad group name is INVALID_ARGUMENT')
    ->stage('construct from a type that must not exist', fn(CTGTestState $state) => $ecThrown(fn() => new CTGUserbaseError('GROUP_NAME_INVALID')))
    ->assert('the native argument error is raised', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(\InvalidArgumentException::class))
    ->assert('the name is absent from the TYPES map', fn(CTGTestState $state) => array_key_exists('GROUP_NAME_INVALID', CTGUserbaseError::TYPES), CTGTestPredicates::isFalse())
    ->assert('and INVALID_ARGUMENT, which a bad group name raises instead, is 4009', fn(CTGTestState $state) => CTGUserbaseError::lookup('INVALID_ARGUMENT'), CTGTestPredicates::equals(4009))
    ;


// ═══════════════════════════════════════════════════════════════
// THE WHOLE 6xxx RANGE, NOT ONLY THE TWO NEW ENTRIES
// ═══════════════════════════════════════════════════════════════

// The 6xxx block as the doc states it, including the two group entries
// appended at the end. Asserting the whole range is what catches a
// renumbering that shifted the pre-existing codes to make room.
$ecAuthorizationCodes = [
    6000 => 'PERMISSION_DENIED',
    6001 => 'ROLE_NOT_FOUND',
    6002 => 'ROLE_ALREADY_EXISTS',
    6003 => 'ROLE_RESERVED',
    6004 => 'ADMIN_EXISTS',
    6005 => 'PERMISSION_NOT_FOUND',
    6006 => 'PERMISSION_RESERVED',
    6007 => 'PERMISSION_ALREADY_EXISTS',
    6008 => 'GROUP_NOT_FOUND',
    6009 => 'GROUP_ALREADY_EXISTS',
];

$pipelines[] = CTGTest::init('Every code from 6000 to 6007 still resolves to the type it did before the group types were added — the whole 6xxx range, not only the two new entries')
    ->stage('resolve every 6xxx code in both directions', fn(CTGTestState $state) => array_map(
        static fn(int $code): array => [
            'code'      => $code,
            'name'      => CTGUserbaseError::lookup($code),
            'roundtrip' => CTGUserbaseError::lookup((string) CTGUserbaseError::lookup($code)),
        ],
        array_keys($ecAuthorizationCodes)
    ))
    ->assert('every code resolves to the type the doc states', function (CTGTestState $state) use ($ecAuthorizationCodes) {
            $actual = [];
            foreach ($state->getSubject() as $one) {
                $actual[$one['code']] = $one['name'];
            }
            return $actual === $ecAuthorizationCodes;
        }, CTGTestPredicates::isTrue())
    ->assert('and every name resolves back to the same code', function (CTGTestState $state) {
            foreach ($state->getSubject() as $one) {
                if ($one['roundtrip'] !== $one['code']) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ->assert('the 6xxx block holds exactly ten types', function (CTGTestState $state) {
            $sixes = array_filter(
                CTGUserbaseError::TYPES,
                static fn(int $code): bool => $code >= 6000 && $code < 7000
            );
            return count($sixes);
        }, CTGTestPredicates::equals(10))
    ->assert('and constructing from each of the ten yields its own type', function (CTGTestState $state) use ($ecAuthorizationCodes) {
            foreach ($ecAuthorizationCodes as $code => $name) {
                if ((new CTGUserbaseError($code))->type !== $name) {
                    return false;
                }
                if ((new CTGUserbaseError($name))->getCode() !== $code) {
                    return false;
                }
            }
            return true;
        }, CTGTestPredicates::isTrue())
    ;

return $pipelines;

<?php
declare(strict_types=1);

// Conformance: Eager Construction Validation.
//
// Design doc "Conformance Test Cases" -> "Eager Construction
// Validation". Every one of these fails AT CONSTRUCTION, before any
// operation is called: a case passes only if the throw happens while
// building the service, not on first use. So every pipeline builds the
// service and nothing else — no operation is invoked after it, except
// where the doc's case is that construction SUCCEEDS and the filled-in
// default is only observable through one call.
//
// All-fakes: fixed clock, scripted random, in-memory storages.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Services\CTGAuthOps;
use CTG\Userbase\Services\CTGJWTService;
use CTG\Userbase\Services\CTGPermissionService;
use CTG\Userbase\Services\CTGRecoveryCodeService;
use CTG\Userbase\Services\CTGTOTPService;
use CTG\Userbase\Services\CTGTokenLifecycle;
use CTG\Userbase\Testing\CTGCountingHasher;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGIdentityCipher;
use CTG\Userbase\Testing\CTGMemoryGroupStorage;
use CTG\Userbase\Testing\CTGMemoryLoginAttemptStorage;
use CTG\Userbase\Testing\CTGMemoryOneTimeTokenStorage;
use CTG\Userbase\Testing\CTGMemoryPermissionStorage;
use CTG\Userbase\Testing\CTGMemoryRecoveryCodeStorage;
use CTG\Userbase\Testing\CTGMemoryRefreshTokenStorage;
use CTG\Userbase\Testing\CTGMemoryRoleStorage;
use CTG\Userbase\Testing\CTGMemoryUsedJTIStorage;
use CTG\Userbase\Testing\CTGMemoryUserStorage;
use CTG\Userbase\Testing\CTGRecordingMailer;
use CTG\Userbase\Testing\CTGScriptedRandom;
use CTG\Userbase\Util\CTGBase32Codec;

$pipelines = [];

// Sentinel for "remove this key", so NULL stays usable as a real value.
if (!defined('CTG_UNSET')) {
    define('CTG_UNSET', '__CTG_UNSET__');
}

// The type a construction threw, or 'NO_THROW' when it did not.
// NOTE: Only CTGUserbaseError is caught — an \Error from a class that
//       does not exist yet is left to surface as an ERROR result.
$ecType = static function (callable $build): string {
    try {
        $build();
        return 'NO_THROW';
    } catch (CTGUserbaseError $e) {
        return $e->type;
    }
};

// The message a construction threw with, or '' when it did not throw.
$ecMessage = static function (callable $build): string {
    try {
        $build();
        return '';
    } catch (CTGUserbaseError $e) {
        return $e->msg;
    }
};

// A valid JWT configuration, before the case breaks one key of it.
$ecJWTConfig = static function (array $overrides = []): array {
    return array_merge([
        'algorithm'      => 'HS256',
        'keyring'        => ['v1' => str_repeat('k', 32)],
        'active_key_id'  => 'v1',
        'issuer'         => 'ctg-userbase',
        'audience'       => 'ctg-userbase-api',
        'leeway_seconds' => 30,
        'clock'          => CTGFixedClock::init(['now' => 1000]),
        'random'         => CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 256)]),
    ], $overrides);
};

// A valid TOTP configuration, before the case breaks one key of it.
$ecTOTPConfig = static function (array $overrides = []): array {
    return array_merge([
        'totp_digits'       => 6,
        'totp_period'       => 30,
        'totp_algorithm'    => 'SHA1',
        'totp_window'       => 1,
        'totp_issuer_label' => 'Acme',
        'clock'             => CTGFixedClock::init(['now' => 1000]),
        'random'            => CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 256)]),
        'base32'            => new CTGBase32Codec(),
    ], $overrides);
};

// A valid recovery-code configuration.
$ecRecoveryConfig = static function (array $overrides = []): array {
    return array_merge([
        'recovery_code_count' => 10,
        'recovery_code_bytes' => 8,
        'recovery_codes'      => CTGMemoryRecoveryCodeStorage::init(),
        'clock'               => CTGFixedClock::init(['now' => 1000]),
        'random'              => CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 256)]),
    ], $overrides);
};

// A valid token-lifecycle configuration.
$ecLifecycleConfig = static function (array $overrides = []): array {
    return array_merge([
        'refresh_ttl'        => 1209600,
        'one_time_ttl'       => [
            'email_verify' => 86400, 'password_reset' => 1800,
            'email_change' => 86400, 'email_change_revert' => 604800,
        ],
        'opaque_token_bytes' => 32,
        'mfa_max_failures'   => 5,
        'refresh_tokens'     => CTGMemoryRefreshTokenStorage::init(),
        'one_time_tokens'    => CTGMemoryOneTimeTokenStorage::init(),
        'used_jtis'          => CTGMemoryUsedJTIStorage::init(),
        'clock'              => CTGFixedClock::init(['now' => 1000]),
        'random'             => CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 4096)]),
    ], $overrides);
};

// The whole shared configuration map plus every contract and service, as
// CTGAuthOps consumes it. Overrides break one key; the sentinel
// CTG_UNSET removes the key entirely, which is how the unbound-port
// cases are expressed — NULL has to stay available as a real value,
// because "bootstrap_secret_hash: null" is itself one of the cases.
$ecAuthConfig = static function (array $overrides = []) use ($ecJWTConfig, $ecTOTPConfig, $ecRecoveryConfig, $ecLifecycleConfig): array {
    $clock  = CTGFixedClock::init(['now' => 1000]);
    $random = CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 4096)]);
    $roles       = CTGMemoryRoleStorage::init();
    $groups      = CTGMemoryGroupStorage::init();
    $permissions = CTGMemoryPermissionStorage::init(['roles' => $roles]);
    $recoveryCodes = CTGMemoryRecoveryCodeStorage::init();

    $config = [
        'issuer'                     => 'ctg-userbase',
        'audience'                   => 'ctg-userbase-api',
        'algorithm'                  => 'HS256',
        'keyring'                    => ['v1' => str_repeat('k', 32)],
        'active_key_id'              => 'v1',
        'leeway_seconds'             => 30,
        'access_ttl'                 => 900,
        'mfa_pending_ttl'            => 300,
        'refresh_ttl'                => 1209600,
        'one_time_ttl'               => [
            'email_verify' => 86400, 'password_reset' => 1800,
            'email_change' => 86400, 'email_change_revert' => 604800,
        ],
        'totp_digits'                => 6,
        'totp_period'                => 30,
        'totp_algorithm'             => 'SHA1',
        'totp_window'                => 1,
        'totp_issuer_label'          => 'Acme',
        'recovery_code_count'        => 10,
        'recovery_code_bytes'        => 8,
        'opaque_token_bytes'         => 32,
        'password_min_length'        => 12,
        'password_max_length'        => 256,
        'password_require_uppercase' => false,
        'password_require_lowercase' => false,
        'password_require_digit'     => false,
        'password_require_special'   => false,
        'mfa_max_failures'           => 5,
        'attempt_window_seconds'     => 3600,
        'attempt_free_failures'      => 3,
        'attempt_retry_delay'        => 900,
        'bootstrap_secret_hash'      => str_repeat('a', 64),
        'expose_error_details'       => false,

        'clock'            => $clock,
        'random'           => $random,
        'hasher'           => CTGCountingHasher::init(),
        'cipher'           => CTGIdentityCipher::init(),
        'base32'           => new CTGBase32Codec(),
        'mailer'           => CTGRecordingMailer::init(),
        'users'            => CTGMemoryUserStorage::init(),
        'roles'            => $roles,
        'groups'           => $groups,
        'permissions'      => $permissions,
        'refresh_tokens'   => CTGMemoryRefreshTokenStorage::init(),
        'one_time_tokens'  => CTGMemoryOneTimeTokenStorage::init(),
        'recovery_codes'   => $recoveryCodes,
        'login_attempts'   => CTGMemoryLoginAttemptStorage::init(),
        'used_jtis'        => CTGMemoryUsedJTIStorage::init(),
    ];

    $config['jwt']   = CTGJWTService::init($ecJWTConfig([
        'clock' => $clock, 'random' => $random,
    ]));
    $config['totp']  = CTGTOTPService::init($ecTOTPConfig([
        'clock' => $clock, 'random' => $random, 'base32' => $config['base32'],
    ]));
    $config['permission_service'] = CTGPermissionService::init([
        'roles' => $roles, 'groups' => $groups, 'permissions' => $permissions,
    ]);
    $config['recovery'] = CTGRecoveryCodeService::init($ecRecoveryConfig([
        'clock' => $clock, 'random' => $random, 'recovery_codes' => $recoveryCodes,
    ]));
    $config['token_lifecycle'] = CTGTokenLifecycle::init($ecLifecycleConfig([
        'clock' => $clock, 'random' => $random,
        'refresh_tokens' => $config['refresh_tokens'],
        'one_time_tokens' => $config['one_time_tokens'],
        'used_jtis' => $config['used_jtis'],
    ]));

    foreach ($overrides as $key => $value) {
        if ($value === CTG_UNSET) {
            unset($config[$key]);
            continue;
        }
        $config[$key] = $value;
    }
    return $config;
};

// ── Jwt ────────────────────────────────────────────────────────

$pipelines[] = CTGTest::init('Jwt with algorithm: "RS256" — SIGNING_KEY_INVALID')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGJWTService::init($ecJWTConfig(['algorithm' => 'RS256']))), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ;

$pipelines[] = CTGTest::init('Jwt with active_key_id absent from the keyring — SIGNING_KEY_INVALID')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGJWTService::init($ecJWTConfig(['active_key_id' => 'v9']))), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ;

$pipelines[] = CTGTest::init('Jwt with an empty keyring — SIGNING_KEY_INVALID')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGJWTService::init($ecJWTConfig(['keyring' => []]))), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ;

$pipelines[] = CTGTest::init('Jwt with a 16-octet keyring secret — SIGNING_KEY_INVALID')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGJWTService::init($ecJWTConfig(['keyring' => ['v1' => str_repeat('k', 16)]]))), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ->assert('a 31-octet secret is short too', fn(CTGTestState $state) => $ecType(fn() => CTGJWTService::init($ecJWTConfig(['keyring' => ['v1' => str_repeat('k', 31)]]))), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ->assert('one short secret among several still rejects', fn(CTGTestState $state) => $ecType(fn() => CTGJWTService::init($ecJWTConfig([
            'keyring' => ['v1' => str_repeat('k', 32), 'v2' => str_repeat('j', 16)],
        ]))), CTGTestPredicates::equals('SIGNING_KEY_INVALID'))
    ;

// ── Totp ───────────────────────────────────────────────────────

$pipelines[] = CTGTest::init('Totp with totp_digits: 5 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGTOTPService::init($ecTOTPConfig(['totp_digits' => 5]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Totp with totp_period: 0 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGTOTPService::init($ecTOTPConfig(['totp_period' => 0]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Totp with totp_algorithm: "MD5" — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGTOTPService::init($ecTOTPConfig(['totp_algorithm' => 'MD5']))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Totp with totp_window: -1 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGTOTPService::init($ecTOTPConfig(['totp_window' => -1]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('totp_window: 0 is legal — it is only the exact step', fn(CTGTestState $state) => $ecType(fn() => CTGTOTPService::init($ecTOTPConfig(['totp_window' => 0]))), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('Totp with an empty totp_issuer_label — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGTOTPService::init($ecTOTPConfig(['totp_issuer_label' => '']))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

// ── Recovery codes ─────────────────────────────────────────────

$pipelines[] = CTGTest::init('Recovery codes with recovery_code_count: 0 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGRecoveryCodeService::init($ecRecoveryConfig(['recovery_code_count' => 0]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Recovery codes with recovery_code_bytes: 2 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGRecoveryCodeService::init($ecRecoveryConfig(['recovery_code_bytes' => 2]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('4 octets is the floor and is accepted', fn(CTGTestState $state) => $ecType(fn() => CTGRecoveryCodeService::init($ecRecoveryConfig(['recovery_code_bytes' => 4]))), CTGTestPredicates::equals('NO_THROW'))
    ;

// ── Token lifecycle ────────────────────────────────────────────

$pipelines[] = CTGTest::init('Token lifecycle with refresh_ttl: 0 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGTokenLifecycle::init($ecLifecycleConfig(['refresh_ttl' => 0]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Token lifecycle with opaque_token_bytes: 8 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGTokenLifecycle::init($ecLifecycleConfig(['opaque_token_bytes' => 8]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('16 octets is the floor and is accepted', fn(CTGTestState $state) => $ecType(fn() => CTGTokenLifecycle::init($ecLifecycleConfig(['opaque_token_bytes' => 16]))), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('Token lifecycle with one_time_ttl containing the key mfa_pending — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGTokenLifecycle::init($ecLifecycleConfig(['one_time_ttl' => [
            'email_verify' => 86400, 'password_reset' => 1800,
            'email_change' => 86400, 'email_change_revert' => 604800,
            'mfa_pending' => 300,
        ]]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('any other unrecognized key throws the same way', fn(CTGTestState $state) => $ecType(fn() => CTGTokenLifecycle::init($ecLifecycleConfig(['one_time_ttl' => [
            'email_verify' => 86400, 'password_reset' => 1800,
            'email_change' => 86400, 'email_change_revert' => 604800,
            'nonsense' => 60,
        ]]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Token lifecycle with one_time_ttl omitting password_reset — succeeds, with the documented default of 1800 filled in')
    ->stage('construct with password_reset absent', fn(CTGTestState $state) => CTGTokenLifecycle::init($ecLifecycleConfig(['one_time_ttl' => [
            'email_verify' => 86400, 'email_change' => 86400, 'email_change_revert' => 604800,
        ]])))
    ->assert('construction succeeded', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isInstanceOf(CTGTokenLifecycle::class))
    ->assert('the filled-in default is 1800 — expires_at is now + 1800', fn(CTGTestState $state) => $state->getSubject()->issueOneTimeToken('u1', 'password_reset')['record']['expires_at'], CTGTestPredicates::equals(1000 + 1800))
    ;

// ── Auth flows ─────────────────────────────────────────────────

$pipelines[] = CTGTest::init('Auth flows with any port unbound — INVALID_ARGUMENT naming the missing binding')
    ->assert('every unbound port throws INVALID_ARGUMENT', fn(CTGTestState $state) => array_values(array_unique(array_map(
            fn(string $binding): string => $ecType(fn() => CTGAuthOps::init($ecAuthConfig([$binding => CTG_UNSET]))),
            ['clock', 'random', 'hasher', 'cipher', 'mailer', 'users', 'roles', 'groups',
             'permissions', 'refresh_tokens', 'one_time_tokens', 'recovery_codes',
             'login_attempts', 'used_jtis']
        ))), CTGTestPredicates::equals(['INVALID_ARGUMENT']))
    ->assert('the message names the absent binding, for every one of them', fn(CTGTestState $state) => array_values(array_filter(
            ['clock', 'random', 'hasher', 'cipher', 'mailer', 'users', 'roles', 'groups',
             'permissions', 'refresh_tokens', 'one_time_tokens', 'recovery_codes',
             'login_attempts', 'used_jtis'],
            fn(string $binding): bool => !str_contains($ecMessage(fn() => CTGAuthOps::init($ecAuthConfig([$binding => CTG_UNSET]))), $binding)
        )), CTGTestPredicates::equals([]))
    ->assert('a fully bound map constructs', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig())), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('Auth flows with an empty issuer — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['issuer' => '']))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Auth flows with access_ttl: 0 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['access_ttl' => 0]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Auth flows with attempt_free_failures: -1 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['attempt_free_failures' => -1]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('0 free failures is legal', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['attempt_free_failures' => 0]))), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('Auth flows with password_min_length: 300 — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['password_min_length' => 300]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Auth flows with bootstrap_secret_hash: "xyz" — INVALID_ARGUMENT (not 64 hex characters)')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['bootstrap_secret_hash' => 'xyz']))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('64 characters that are not hex are rejected too', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['bootstrap_secret_hash' => str_repeat('z', 64)]))), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('64 lowercase hex characters are accepted', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['bootstrap_secret_hash' => hash('sha256', 'a secret')]))), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('Auth flows with bootstrap_secret_hash: null — succeeds; bootstrap is simply unavailable')
    ->assert('construction does not throw', fn(CTGTestState $state) => $ecType(fn() => CTGAuthOps::init($ecAuthConfig(['bootstrap_secret_hash' => null]))), CTGTestPredicates::equals('NO_THROW'))
    ->assert('and it really is NULL in the map, not merely absent', fn(CTGTestState $state) => $ecAuthConfig(['bootstrap_secret_hash' => null])['bootstrap_secret_hash'], CTGTestPredicates::isNull())
    ;

// ── Permission service ─────────────────────────────────────────

$pipelines[] = CTGTest::init('Permission service with no role storage bound — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGPermissionService::init([
            'groups' => CTGMemoryGroupStorage::init(), 'permissions' => CTGMemoryPermissionStorage::init(),
        ])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Permission service with no group storage bound — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGPermissionService::init([
            'roles' => CTGMemoryRoleStorage::init(), 'permissions' => CTGMemoryPermissionStorage::init(),
        ])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ;

$pipelines[] = CTGTest::init('Permission service with no permission storage bound — INVALID_ARGUMENT')
    ->assert('throws at construction', fn(CTGTestState $state) => $ecType(fn() => CTGPermissionService::init([
            'roles' => CTGMemoryRoleStorage::init(), 'groups' => CTGMemoryGroupStorage::init(),
        ])), CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('all three bound constructs', fn(CTGTestState $state) => $ecType(fn() => CTGPermissionService::init([
            'roles' => CTGMemoryRoleStorage::init(), 'groups' => CTGMemoryGroupStorage::init(),
            'permissions' => CTGMemoryPermissionStorage::init(),
        ])), CTGTestPredicates::equals('NO_THROW'))
    ;

return $pipelines;

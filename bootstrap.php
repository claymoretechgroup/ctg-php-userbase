<?php
declare(strict_types=1);

// Deployment wiring for ctg-php-userbase.
//
// This file sits ONE DIRECTORY ABOVE the document root, so it is never
// servable, and every entry point under public/ reaches it with a single
// `require`. It returns a two-element list:
//
//     [ CTG\Userbase\Endpoints\CTGUserbaseHTTP, ARRAY $deployment ]
//
// $deployment carries the two values this library does not own — `cors`
// and `max_body_size`. buildServerConfig() supplies the other three, so
// no entry point states acceptedContentTypes, expose_error_details or
// onAuth, and no entry point can get one of them wrong.
//
// Everything below is deployment configuration. It is a TEMPLATE: the
// values come from the environment, the three ports a deployment must
// own are the database connection, the secret-box key, and the Mailer,
// and nothing here is read by the library itself — the library reads one
// configuration ARRAY and the bindings in it.
//
// NOTE: Requiring this file more than once in a request returns the same
//       list; PHP caches a `require`d file's return value per path only
//       for `require_once`, so entry points use `require` exactly once.

require_once __DIR__ . '/vendor/autoload.php';

use CTG\DB\CTGDB;
use CTG\Userbase\Endpoints\CTGUserbaseHTTP;
use CTG\Userbase\Interfaces;
use CTG\Userbase\Services\CTGAdminOps;
use CTG\Userbase\Services\CTGAuthOps;
use CTG\Userbase\Services\CTGJWTService;
use CTG\Userbase\Services\CTGPermissionService;
use CTG\Userbase\Services\CTGRecoveryCodeService;
use CTG\Userbase\Services\CTGTOTPService;
use CTG\Userbase\Services\CTGTokenLifecycle;
use CTG\Userbase\Storage\CTGMySQLGroupStorage;
use CTG\Userbase\Storage\CTGMySQLLoginAttemptStorage;
use CTG\Userbase\Storage\CTGMySQLOneTimeTokenStorage;
use CTG\Userbase\Storage\CTGMySQLPermissionStorage;
use CTG\Userbase\Storage\CTGMySQLRecoveryCodeStorage;
use CTG\Userbase\Storage\CTGMySQLRefreshTokenStorage;
use CTG\Userbase\Storage\CTGMySQLRoleStorage;
use CTG\Userbase\Storage\CTGMySQLUsedJTIStorage;
use CTG\Userbase\Storage\CTGMySQLUserStorage;
use CTG\Userbase\Util\CTGBase32Codec;
use CTG\Userbase\Util\CTGPasswordHasher;
use CTG\Userbase\Util\CTGSodiumSecretCipher;
use CTG\Userbase\Util\CTGSystemClock;
use CTG\Userbase\Util\CTGSystemRandom;

// :: STRING, ?STRING -> STRING
// One required deployment value out of the environment
$env = static function (string $name, ?string $default = null): string {
    $value = getenv($name);
    if ($value === false || $value === '') {
        if ($default === null) {
            throw new \RuntimeException('ctg-php-userbase: ' . $name . ' is not configured');
        }
        return $default;
    }
    return $value;
};

/* The three platform ports */

$clock  = CTGSystemClock::init();
$random = CTGSystemRandom::init();
// NOT a storage: the hasher's construction shape is {random, algo?, options?} and it reads no clock.
// The 2026-08-23 clock ruling binds the NINE STORAGES; passing one here would declare a dependency
// the class does not have and silently ignores.
$hasher = CTGPasswordHasher::init(['random' => $random]);
$cipher = CTGSodiumSecretCipher::init([
    // 32 raw octets, base64-encoded in the environment
    'key'    => (string) base64_decode($env('USERBASE_SECRETBOX_KEY'), true),
    'random' => $random,
]);
$base32 = new CTGBase32Codec();

// The one binding a deployment is expected to replace outright: delivery
// is the application's, and this library renders no message bodies. The
// default records every dispatch through the SAPI error log so that a
// fresh deployment is complete rather than half-wired.
//
// WARNING: this default DELIVERS NOTHING. A deployment that leaves it in
// place has a working reset flow that no user can complete, because the
// token never reaches an inbox. Replace it before serving real traffic.
//
// It logs the event, the recipient and the payload's KEYS — never the
// payload's values. Release Gate 2 is "no plaintext refresh token, reset
// token, recovery code, or TOTP secret is written to any log", and the
// four token-bearing events (EMAIL_VERIFICATION, PASSWORD_RESET_LINK,
// EMAIL_CHANGE_VERIFY, EMAIL_CHANGE_NOTICE) carry a single-use credential
// in `token` / `revert_token`. A log line is not the "one result object
// specified for it", and log files outlive the thirty-minute window a
// reset token is good for, so the values are redacted rather than
// serialized. A real Mailer receives the whole payload, which is what the
// gate's carve-out is for.
$mailer = new class implements Interfaces\Mailer {
    // The payload keys whose VALUE is a single-use credential
    private const SECRET_KEYS = ['token', 'revert_token', 'secret', 'recovery_codes'];

    // :: STRING, STRING, ARRAY<STRING,MIXED> -> VOID
    public function send(string $event, string $recipient, array $data): void {
        $safe = [];
        foreach ($data as $key => $value) {
            $safe[$key] = in_array((string) $key, self::SECRET_KEYS, true) ? '[redacted]' : $value;
        }
        error_log(sprintf(
            'ctg-php-userbase mail %s -> %s %s',
            $event,
            $recipient,
            (string) json_encode($safe)
        ));
    }
};

/* Storage */

$db = CTGDB::init([
    'host'     => $env('DB_HOST', 'db'),
    'database' => $env('DB_NAME'),
    'username' => $env('DB_USER'),
    'password' => $env('DB_PASSWORD'),
]);

$roles       = CTGMySQLRoleStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]);
$groups      = CTGMySQLGroupStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]);
$permissions = CTGMySQLPermissionStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]);

/* The one configuration map both operation classes consume */

$config = [
    'issuer'                => $env('USERBASE_ISSUER'),
    'audience'              => $env('USERBASE_AUDIENCE'),
    'algorithm'             => 'HS256',
    'keyring'               => [$env('USERBASE_ACTIVE_KEY_ID') => $env('USERBASE_SIGNING_KEY')],
    'active_key_id'         => $env('USERBASE_ACTIVE_KEY_ID'),
    'totp_issuer_label'     => $env('USERBASE_TOTP_LABEL'),
    'bootstrap_secret_hash' => getenv('USERBASE_BOOTSTRAP_SECRET_HASH') ?: null,
    'expose_error_details'  => getenv('USERBASE_EXPOSE_ERROR_DETAILS') === 'true',

    'clock'           => $clock,
    'random'          => $random,
    'hasher'          => $hasher,
    'cipher'          => $cipher,
    'base32'          => $base32,
    'mailer'          => $mailer,
    'users'           => CTGMySQLUserStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]),
    'roles'           => $roles,
    'groups'          => $groups,
    'permissions'     => $permissions,
    'refresh_tokens'  => CTGMySQLRefreshTokenStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]),
    'one_time_tokens' => CTGMySQLOneTimeTokenStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]),
    'recovery_codes'  => CTGMySQLRecoveryCodeStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]),
    'login_attempts'  => CTGMySQLLoginAttemptStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]),
    'used_jtis'       => CTGMySQLUsedJTIStorage::init(['db' => $db, 'random' => $random, 'clock' => $clock]),
];

/* The five core services, over that same map */

$config['jwt'] = CTGJWTService::init([
    'algorithm'     => $config['algorithm'],
    'keyring'       => $config['keyring'],
    'active_key_id' => $config['active_key_id'],
    'issuer'        => $config['issuer'],
    'audience'      => $config['audience'],
    'clock'         => $clock,
    'random'        => $random,
]);
$config['totp'] = CTGTOTPService::init([
    'totp_issuer_label' => $config['totp_issuer_label'],
    'clock'             => $clock,
    'random'            => $random,
    'base32'            => $base32,
]);
$config['permission_service'] = CTGPermissionService::init([
    'roles' => $roles, 'groups' => $groups, 'permissions' => $permissions,
]);
$config['recovery'] = CTGRecoveryCodeService::init([
    'recovery_codes' => $config['recovery_codes'],
    'clock'          => $clock,
    'random'         => $random,
]);
$config['token_lifecycle'] = CTGTokenLifecycle::init([
    'refresh_tokens'  => $config['refresh_tokens'],
    'one_time_tokens' => $config['one_time_tokens'],
    'used_jtis'       => $config['used_jtis'],
    'clock'           => $clock,
    'random'          => $random,
]);

/* The two operation classes and the endpoint layer over them */

$auth  = CTGAuthOps::init($config);
$admin = CTGAdminOps::init(array_merge($config, ['auth_operations' => $auth]));

$http = CTGUserbaseHTTP::init([
    'auth_operations'      => $auth,
    'admin_operations'     => $admin,
    'jwt'                  => $config['jwt'],
    'clock'                => $clock,
    'expose_error_details' => $config['expose_error_details'],
]);

// The two values this library does not own. The CORS policy is the
// deployment's: this document fixes no origin values and no CORS
// mechanism, and CTGAPIServer requires a policy.
$origins = array_values(array_filter(array_map('trim', explode(',', $env('USERBASE_CORS_ORIGINS')))));

// CTGCORSPolicy refuses the wildcard combined with credentials, but its guard tests
// `$origins === '*'` — the STRING form. A one-element LIST carrying '*' slips past it and
// then matches no real Origin at all, so the policy silently allows nothing and every
// browser call fails with no error naming the cause. The refresh cookie makes credentials
// non-negotiable here, so the wildcard is refused outright, loudly, at wiring time.
if (in_array('*', $origins, true)) {
    throw new \RuntimeException(
        'ctg-php-userbase: USERBASE_CORS_ORIGINS cannot be "*" — this API sends credentials '
        . '(the refresh cookie), and a wildcard origin cannot be combined with them. '
        . 'List the exact origins, comma-separated.'
    );
}

$deployment = [
    'cors' => \CTG\APIServer\CTGCORSPolicy::init()
        ->origins($origins)
        ->methods(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
        ->headers(['Content-Type', 'Authorization'])
        ->credentials(true)
        ->export(),
    'max_body_size' => (int) $env('USERBASE_MAX_BODY_SIZE', '1048576'),
];

return [$http, $deployment];

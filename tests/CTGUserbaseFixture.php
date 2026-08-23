<?php
declare(strict_types=1);

// Shared fixture for the Auth Flows conformance batch.
//
// Every batch-2 file needs the same thing: the whole bound world —
// fourteen ports, five services, and a CTGAuthOps over them — built from
// one shared configuration map, with a fixed clock and a deterministic
// random stream. Assembling that by hand in each file would be ~60 lines
// of duplicated construction per file and one omitted binding away from
// a case that fails for the wrong reason, so it is assembled once here.
//
// This file is NOT globbed by tests/run.php (the pattern is *Test.php);
// each test file requires it explicitly.
//
// NOTE: nothing in here is called at file scope by a test file. Every
//       build happens inside a stage or assert closure, so a service
//       class that does not exist yet produces one red pipeline rather
//       than a whole-file abort.

namespace CTG\Userbase\Tests;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Endpoints\CTGUserbaseHTTP;
use CTG\Userbase\Services\CTGAdminOps;
use CTG\Userbase\Services\CTGAuthOps;
use CTG\Userbase\Services\CTGJWTService;
use CTG\Userbase\Services\CTGPermissionService;
use CTG\Userbase\Services\CTGRecoveryCodeService;
use CTG\Userbase\Services\CTGTOTPService;
use CTG\Userbase\Services\CTGTokenLifecycle;
use CTG\Userbase\Testing\CTGCountingHasher;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGFixedGrants;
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

final class CTGUserbaseFixture {

    /* Constants */

    // The clock every case starts at, unless it sets its own
    public const NOW = 1000;

    // The TOTP secret seeded onto an MFA-enabled user. It is the RFC 6238
    // Appendix B secret ("12345678901234567890" in base32), so the codes
    // this fixture derives are checkable against a published table.
    public const TOTP_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    // A password that passes the default policy (25 code points, no
    // composition requirement enabled)
    public const PASSWORD     = 'correcthorsebatterystaple';
    public const NEW_PASSWORD = 'anotherlongenoughsecret';

    public const EMAIL = 'user@example.com';

    // The console setup secret, and its SHA-256 hex — what
    // `bootstrap_secret_hash` is configured with when a case needs
    // bootstrapAdmin to be reachable
    public const BOOTSTRAP_SECRET = 'bootstrap-console-secret';

    // The scalar half of the shared configuration map, at its documented
    // defaults. Contract and service bindings are added by world().
    public const SCALARS = [
        'issuer'                     => 'ctg-userbase',
        'audience'                   => 'ctg-userbase-api',
        'algorithm'                  => 'HS256',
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
        'bootstrap_secret_hash'      => null,
        'expose_error_details'       => false,
    ];

    // The six reserved `user` permissions, for building a self-service actor
    public const USER_PERMISSIONS = [
        'profile:read', 'profile:update', 'password:change',
        'email:change', 'mfa:manage', 'sessions:manage',
    ];

    // The sixteen reserved `admin` permissions, in their stated order.
    // `groups:*` is LAST because it was appended; the order is what the
    // Reserved Roles cases assert, so it must not be resorted.
    public const ADMIN_PERMISSIONS = [
        'users:read', 'users:create', 'users:update', 'users:delete',
        'roles:read', 'roles:create', 'roles:update', 'roles:delete',
        'permissions:read', 'permissions:create', 'permissions:update', 'permissions:delete',
        'groups:read', 'groups:create', 'groups:update', 'groups:delete',
    ];

    // Every contract method each storage double carries, so a case that
    // says "every storage double configured to throw on any method" can
    // arm the whole surface instead of naming methods by hand.
    public const STORAGE_METHODS = [
        'users'           => ['findById', 'findByEmail', 'insert', 'update', 'list',
                              'listByGroups', 'delete', 'existsWithRole',
                              'removeRoleFromAll', 'removeGroupFromAll'],
        'roles'           => ['findByName', 'list', 'insert', 'update', 'delete'],
        'groups'          => ['findById', 'findByName', 'list', 'listByIds', 'insert',
                              'update', 'delete', 'removeRoleFromAll'],
        'permissions'     => ['findByName', 'findById', 'list', 'insert', 'rename',
                              'delete', 'renameInRoles', 'removeFromRoles'],
        'refresh_tokens'  => ['insert', 'findByHash', 'findById', 'findByAccessJTI',
                              'bindAccessJTI', 'markUsed', 'revoke',
                              'listActiveByUser', 'revokeChain', 'revokeAllForUser'],
        'one_time_tokens' => ['insert', 'findByHash', 'markUsed', 'invalidateAllForUser'],
        'recovery_codes'  => ['replaceAllForUser', 'findByHash', 'markUsed',
                              'countUnused', 'deleteAllForUser'],
        'login_attempts'  => ['record', 'countFailuresSince', 'lastAttemptAt'],
        'used_jtis'       => ['find', 'insert', 'markConsumed', 'incrementFailure'],
    ];

    /**
     *
     * Static Methods
     *
     */

    // :: INT -> STRING
    // A deterministic octet stream for CTGScriptedRandom.
    // NOTE: a repeated byte would make every opaque token, every jti and
    //       every recovery code identical, which several cases have to
    //       tell apart. Digests of a counter are distinct per draw and
    //       still fixed across runs, so nothing here is random.
    public static function stream(int $blocks = 1024): string {
        $out = '';
        for ($index = 0; $index < $blocks; $index++) {
            $out .= hash('sha256', 'ctg-userbase-fixture:' . $index, true);
        }
        return $out;
    }

    // :: ARRAY -> ARRAY
    // One user record in the Data Shapes shape, active and non-MFA by
    // default. `password_hash` matches CTGUserbaseFixture::PASSWORD under
    // the counting hasher, so a case can log the seeded user in.
    public static function userRecord(array $overrides = []): array {
        return array_merge([
            'id'                => 'u1',
            'email'             => self::EMAIL,
            'password_hash'     => CTGCountingHasher::PREFIX . self::PASSWORD,
            'name'              => null,
            'roles'             => ['user'],
            'group_ids'         => [],
            'status'            => 'active',
            'email_verified_at' => 900,
            'totp_secret_enc'   => null,
            'totp_enabled'      => false,
            'totp_last_step'    => null,
            'pending_email'     => null,
            'created_at'        => 900,
            'updated_at'        => 900,
        ], $overrides);
    }

    // :: ARRAY -> ARRAY
    // The same record with TOTP enabled and the fixture secret staged.
    // The identity cipher means the stored ciphertext IS the base32
    // secret, so a case can derive codes for it.
    public static function mfaUserRecord(array $overrides = []): array {
        return self::userRecord(array_merge([
            'totp_secret_enc' => self::TOTP_SECRET,
            'totp_enabled'    => true,
            'totp_last_step'  => null,
        ], $overrides));
    }

    // :: {now?:INT, users?:[ARRAY], config?:ARRAY} -> ARRAY
    // The whole bound world: every double under its binding key, the five
    // services, the shared config map, and the CTGAuthOps over them.
    // `config` overrides scalars; `users` seeds the user storage.
    public static function world(array $options = []): array {
        $now    = $options['now'] ?? self::NOW;
        $clock  = CTGFixedClock::init(['now' => $now]);
        $random = CTGScriptedRandom::init(['octets' => self::stream()]);

        $roles       = CTGMemoryRoleStorage::init(['records' => $options['roles'] ?? []]);
        $groups      = CTGMemoryGroupStorage::init(['records' => $options['groups'] ?? []]);
        $permissions = CTGMemoryPermissionStorage::init([
            'roles' => $roles, 'records' => $options['permissions'] ?? [],
        ]);

        $world = [
            'clock'           => $clock,
            'random'          => $random,
            'hasher'          => CTGCountingHasher::init(),
            'cipher'          => CTGIdentityCipher::init(),
            'base32'          => new CTGBase32Codec(),
            'mailer'          => CTGRecordingMailer::init(),
            'users'           => CTGMemoryUserStorage::init(['records' => $options['users'] ?? []]),
            'roles'           => $roles,
            'groups'          => $groups,
            'permissions'     => $permissions,
            'refresh_tokens'  => CTGMemoryRefreshTokenStorage::init(),
            'one_time_tokens' => CTGMemoryOneTimeTokenStorage::init(),
            'recovery_codes'  => CTGMemoryRecoveryCodeStorage::init(),
            'login_attempts'  => CTGMemoryLoginAttemptStorage::init(),
            'used_jtis'       => CTGMemoryUsedJTIStorage::init(),
        ];

        $config = array_merge(self::SCALARS, [
            'keyring' => ['v1' => str_repeat('k', 32)],
        ], $options['config'] ?? [], $world);

        $config['jwt'] = CTGJWTService::init([
            'algorithm'      => $config['algorithm'],
            'keyring'        => $config['keyring'],
            'active_key_id'  => $config['active_key_id'],
            'issuer'         => $config['issuer'],
            'audience'       => $config['audience'],
            'leeway_seconds' => $config['leeway_seconds'],
            'clock'          => $clock,
            'random'         => $random,
        ]);
        $config['totp'] = CTGTOTPService::init([
            'totp_digits'       => $config['totp_digits'],
            'totp_period'       => $config['totp_period'],
            'totp_algorithm'    => $config['totp_algorithm'],
            'totp_window'       => $config['totp_window'],
            'totp_issuer_label' => $config['totp_issuer_label'],
            'clock'             => $clock,
            'random'            => $random,
            'base32'            => $world['base32'],
        ]);
        $config['permission_service'] = CTGPermissionService::init([
            'roles' => $roles, 'groups' => $groups, 'permissions' => $permissions,
        ]);
        $config['recovery'] = CTGRecoveryCodeService::init([
            'recovery_code_count' => $config['recovery_code_count'],
            'recovery_code_bytes' => $config['recovery_code_bytes'],
            'recovery_codes'      => $world['recovery_codes'],
            'clock'               => $clock,
            'random'              => $random,
        ]);
        $config['token_lifecycle'] = CTGTokenLifecycle::init([
            'refresh_ttl'        => $config['refresh_ttl'],
            'one_time_ttl'       => $config['one_time_ttl'],
            'opaque_token_bytes' => $config['opaque_token_bytes'],
            'mfa_max_failures'   => $config['mfa_max_failures'],
            'refresh_tokens'     => $world['refresh_tokens'],
            'one_time_tokens'    => $world['one_time_tokens'],
            'used_jtis'          => $world['used_jtis'],
            'clock'              => $clock,
            'random'             => $random,
        ]);

        $world['config']  = $config;
        $world['jwt']     = $config['jwt'];
        $world['totp']    = $config['totp'];
        $world['recovery'] = $config['recovery'];
        $world['token_lifecycle'] = $config['token_lifecycle'];
        $world['permission_service'] = $config['permission_service'];
        $world['auth'] = CTGAuthOps::init($config);

        return $world;
    }

    // :: VOID -> STRING
    // The SHA-256 hex of the console setup secret
    public static function bootstrapSecretHash(): string {
        return hash('sha256', self::BOOTSTRAP_SECRET);
    }

    // :: ARRAY -> CTGAdminOps
    // The administration operations over an already-built world. It takes
    // the same shared configuration map plus the one binding that crosses
    // between the two classes.
    public static function adminOps(array $world): CTGAdminOps {
        return CTGAdminOps::init(array_merge($world['config'], [
            'auth_operations' => $world['auth'],
        ]));
    }

    // :: ARRAY, BOOL -> CTGUserbaseHTTP
    // The endpoint layer over an already-built world. Only the cases that
    // are stated about an HTTP response reach for this — the flow cases
    // never do.
    public static function http(array $world, bool $expose = false): CTGUserbaseHTTP {
        return new CTGUserbaseHTTP([
            'auth_operations'      => $world['auth'],
            'admin_operations'     => self::adminOps($world),
            'jwt'                  => $world['jwt'],
            'clock'                => $world['clock'],
            'expose_error_details' => $expose,
        ]);
    }

    // :: CALLABLE -> STRING
    // The userbase error type a call threw, or 'NO_THROW'
    // NOTE: only CTGUserbaseError is caught — an \Error from a class that
    //       does not exist yet is left to surface as an ERROR result
    public static function type(callable $call): string {
        try {
            $call();
            return 'NO_THROW';
        } catch (CTGUserbaseError $error) {
            return $error->type;
        }
    }

    // :: CALLABLE -> CTGUserbaseError|NULL
    public static function error(callable $call): ?CTGUserbaseError {
        try {
            $call();
            return null;
        } catch (CTGUserbaseError $error) {
            return $error;
        }
    }

    // :: CALLABLE -> MIXED
    // The call's return value, or null when it threw a userbase error
    public static function result(callable $call): mixed {
        try {
            return $call();
        } catch (CTGUserbaseError) {
            return null;
        }
    }

    // :: CTGRecordingMailer, ?STRING -> [ARRAY]
    // Every dispatch, or only those of one event, in call order
    public static function events(CTGRecordingMailer $mailer, ?string $event = null): array {
        if ($event === null) {
            return $mailer->sent();
        }
        return array_values(array_filter(
            $mailer->sent(),
            static fn(array $one): bool => $one['event'] === $event
        ));
    }

    // :: CTGRecordingMailer -> [STRING]
    public static function eventNames(CTGRecordingMailer $mailer): array {
        return array_column($mailer->sent(), 'event');
    }

    // :: {sub?:STRING, permissions?:[STRING], scoped_permissions?:[STRING], group_ids?:[INT]} -> ARRAY
    // A self-service actor claim array. Defaults to all six reserved
    // `user` permissions, which is what a logged-in self-service caller
    // actually carries.
    public static function actor(array $parts = []): array {
        return CTGFixedGrants::init()->claims(array_merge([
            'sub'         => 'u1',
            'permissions' => self::USER_PERMISSIONS,
        ], $parts));
    }

    // :: ARRAY, ?STRING, ARRAY -> {state:ARRAY, actor:ARRAY, token:STRING, jti:STRING, record:ARRAY}
    // One live session for a seeded user, started the way `login` starts
    // one — through `startSession`, which is the only operation besides
    // `renewSession` that binds the access token's `jti` to the refresh
    // record. `actor` is the claim array that access token actually
    // carries, verified through the world's own JWT service, so a case
    // hands an operation exactly what an endpoint would hand it.
    // NOTE: Session Identity is unreachable from a hand-built actor —
    //       CTGFixedGrants' filler `jti` names no record — so every case
    //       about "mine" versus "the rest" has to come through here.
    public static function session(array $world, ?string $userId = null, array $device = []): array {
        $user  = $world['users']->findById($userId ?? 'u1');
        $state = $world['auth']->startSession($user, $device);
        $claims = $world['jwt']->verify($state['access_token'], 'full');
        return [
            'state'  => $state,
            'actor'  => $claims,
            'token'  => $state['refresh_token'],
            'jti'    => $claims['jti'],
            'record' => $world['refresh_tokens']->findByHash(hash('sha256', $state['refresh_token'])),
        ];
    }

    // :: ARRAY, INT, ?STRING -> [ARRAY]
    // `$count` live sessions on one user, minted a second apart so
    // `created_at` ascending is a real order and not a tie, each from its
    // own device. Every element is what session() returns.
    public static function sessions(array $world, int $count = 3, ?string $userId = null): array {
        $out = [];
        for ($index = 0; $index < $count; $index++) {
            $world['clock']->set(self::NOW + $index);
            $out[] = self::session($world, $userId, [
                'ip'         => ($index + 1) . '.' . ($index + 1) . '.' . ($index + 1) . '.' . ($index + 1),
                'user_agent' => 'UA ' . ($index + 1),
            ]);
        }
        $world['clock']->set(self::NOW + 10);
        return $out;
    }

    // :: [STRING] -> ARRAY
    // An actor holding every reserved `user` permission except the named ones
    public static function actorWithout(array $permissions, string $sub = 'u1'): array {
        return self::actor([
            'sub'         => $sub,
            'permissions' => array_values(array_filter(
                self::USER_PERMISSIONS,
                static fn(string $one): bool => !in_array($one, $permissions, true)
            )),
        ]);
    }

    // :: STRING -> STRING
    // RFC 4648 base32 decode, test-side
    public static function base32Decode(string $base32): string {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = '';
        foreach (str_split(strtoupper(rtrim($base32, '='))) as $character) {
            $index = strpos($alphabet, $character);
            if ($index === false) {
                continue;
            }
            $bits .= str_pad(decbin($index), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr((int) bindec($byte));
            }
        }
        return $out;
    }

    // :: STRING, INT, INT, STRING -> STRING
    // RFC 4226 HOTP over a time step — the correct code for that step.
    // Derived test-side by dynamic truncation, never from the service
    // under test, and proved against the RFC 6238 Appendix B vectors in
    // CTGTOTPVectorsTest.
    public static function totpCode(
        string $base32Secret,
        int $step,
        int $digits = 6,
        string $algorithm = 'sha1'
    ): string {
        $mac = hash_hmac($algorithm, pack('J', $step), self::base32Decode($base32Secret), true);
        $offset = ord($mac[strlen($mac) - 1]) & 0x0F;
        $binary = ((ord($mac[$offset]) & 0x7F) << 24)
            | ((ord($mac[$offset + 1]) & 0xFF) << 16)
            | ((ord($mac[$offset + 2]) & 0xFF) << 8)
            | (ord($mac[$offset + 3]) & 0xFF);
        return str_pad((string) ($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }

    // :: INT, INT -> INT
    // The time step a timestamp falls in
    public static function stepFor(int $now, int $period = 30): int {
        return intdiv($now, $period);
    }

    // :: ?INT -> STRING
    // The correct TOTP code for the fixture secret at a clock value
    public static function codeAt(?int $now = null): string {
        return self::totpCode(self::TOTP_SECRET, self::stepFor($now ?? self::NOW));
    }

    // :: ?INT -> STRING
    // A six-digit code that is wrong at the given clock — it matches no
    // step the window can reach (n-2 through n+1), so it cannot pass by
    // coincidence whatever the derived codes happen to be
    public static function wrongCode(?int $now = null): string {
        $step = self::stepFor($now ?? self::NOW);
        $reachable = [];
        foreach ([-2, -1, 0, 1] as $offset) {
            $reachable[] = self::totpCode(self::TOTP_SECRET, $step + $offset);
        }
        for ($digit = 0; $digit <= 9; $digit++) {
            $candidate = str_repeat((string) $digit, 6);
            if (!in_array($candidate, $reachable, true)) {
                return $candidate;
            }
        }
        throw new \RuntimeException('no wrong code available — the reachable window covered every candidate');
    }


    /* Batch 3 — RBAC helpers */

    // :: {sub?:STRING, permissions?:[STRING], scoped_permissions?:[STRING], group_ids?:[INT]} -> ARRAY
    // An administrator's claim array: all sixteen reserved `admin`
    // permissions in the global form, which is what `admin` resolves to
    public static function admin(array $parts = []): array {
        return self::actor(array_merge(['permissions' => self::ADMIN_PERMISSIONS], $parts));
    }

    // :: STRING, [STRING], BOOL -> ARRAY
    // One role record in the Data Shapes shape
    public static function roleRecord(string $name, array $permissions = [], bool $scoped = false): array {
        return [
            'name' => $name, 'permissions' => $permissions, 'scoped' => $scoped,
            'created_at' => self::NOW, 'updated_at' => self::NOW,
        ];
    }

    // :: STRING, [STRING] -> ARRAY
    // One group record. The id is left to storage — CTGMemoryGroupStorage
    // assigns a counter from 1 in seeding order, so seeding in doc order
    // reproduces the doc's ids.
    public static function groupRecord(string $name, array $roles = []): array {
        return [
            'name' => $name, 'roles' => $roles,
            'created_at' => self::NOW, 'updated_at' => self::NOW,
        ];
    }

    // :: STRING, ?STRING -> ARRAY
    // One registry record; the id is storage-assigned unless one is given
    public static function permissionRecord(string $name, ?string $id = null): array {
        return [
            'id' => $id ?? '', 'name' => $name,
            'created_at' => self::NOW, 'updated_at' => self::NOW,
        ];
    }

    // :: {roles?:[ARRAY], groups?:[ARRAY], permissions?:[ARRAY]} -> ARRAY
    // The three RBAC storages and a CTGPermissionService over them. The
    // resolution and predicate cases are stated against the service
    // directly and need nothing else in the world.
    public static function permissionWorld(array $options = []): array {
        $roles       = CTGMemoryRoleStorage::init(['records' => $options['roles'] ?? []]);
        $groups      = CTGMemoryGroupStorage::init(['records' => $options['groups'] ?? []]);
        $permissions = CTGMemoryPermissionStorage::init([
            'roles' => $roles, 'records' => $options['permissions'] ?? [],
        ]);
        return [
            'roles' => $roles, 'groups' => $groups, 'permissions' => $permissions,
            'service' => CTGPermissionService::init([
                'roles' => $roles, 'groups' => $groups, 'permissions' => $permissions,
            ]),
        ];
    }

    // :: ARRAY -> ARRAY
    // The bound world with CTGAdminOps built over it, under 'admin_ops'
    public static function adminWorld(array $options = []): array {
        $world = self::world($options);
        $world['admin_ops'] = self::adminOps($world);
        return $world;
    }

    // :: ARRAY, ?[STRING] -> ARRAY
    // Arms every contract method on every storage double present in the
    // subject to throw, so "with every storage double configured to
    // throw on any method" is one call. Returns the same array.
    // NOTE: an armed call is COUNTED before it throws, so a case can
    //       still assert that nothing was reached.
    public static function armAll(array $world, ?array $only = null): array {
        foreach (self::STORAGE_METHODS as $binding => $methods) {
            if ($only !== null && !in_array($binding, $only, true)) {
                continue;
            }
            if (!isset($world[$binding])) {
                continue;
            }
            foreach ($methods as $method) {
                $world[$binding]->throwOn($method);
            }
        }
        return $world;
    }

    // :: ARRAY -> [ARRAY]
    // Every stored role, for the "scan every stored role" assertions
    public static function allRoles(array $world): array {
        return $world['roles']->list();
    }

    // :: ARRAY -> [ARRAY]
    // Every stored group, for the "scan every stored group" assertions
    public static function allGroups(array $world): array {
        return $world['groups']->list();
    }

    /* Batch 4 — endpoint layer helpers */

    // :: ARRAY, ARRAY, STRING, ?INT -> STRING
    // A signed access token for the endpoint suite, issued through the
    // world's own CTGJWTService so it verifies under the same verifier the
    // server is configured with.
    // NOTE: `parts` takes sub plus the three GRANTS lists; every absent
    //       list defaults to [], per the Three List Claims rule
    public static function accessToken(
        array   $world,
        array   $parts = [],
        string  $scope = 'full',
        ?int    $ttl = null
    ): string {
        $grants = CTGFixedGrants::init()->grants([
            'permissions'        => $parts['permissions'] ?? [],
            'scoped_permissions' => $parts['scoped_permissions'] ?? [],
            'group_ids'          => $parts['group_ids'] ?? [],
        ]);
        return $world['jwt']->issue(
            $parts['sub'] ?? 'u1',
            $grants,
            $scope,
            $ttl ?? ($scope === 'mfa_pending'
                ? self::SCALARS['mfa_pending_ttl']
                : self::SCALARS['access_ttl'])
        )['token'];
    }

    // :: ARRAY, ARRAY -> STRING
    // A token carrying the six reserved `user` permissions — what a
    // logged-in self-service caller actually holds
    public static function userToken(array $world, array $parts = []): string {
        return self::accessToken($world, array_merge(
            ['permissions' => self::USER_PERMISSIONS],
            $parts
        ));
    }

    // :: ARRAY, ARRAY -> STRING
    // A token carrying all sixteen reserved `admin` permissions globally
    public static function adminToken(array $world, array $parts = []): string {
        return self::accessToken($world, array_merge(
            ['permissions' => self::ADMIN_PERMISSIONS],
            $parts
        ));
    }

    // :: ARRAY, [STRING], ARRAY -> STRING
    // An administrator token holding every reserved `admin` permission
    // EXCEPT the named ones — the shape every 403 case needs
    public static function adminTokenWithout(array $world, array $permissions, array $parts = []): string {
        return self::accessToken($world, array_merge([
            'permissions' => array_values(array_filter(
                self::ADMIN_PERMISSIONS,
                static fn(string $one): bool => !in_array($one, $permissions, true)
            )),
        ], $parts));
    }

    // :: VOID -> STRING
    // A token-shaped string that is not a token — three dot-separated
    // segments, so the failure is verification and not a missing header
    public static function garbageToken(): string {
        return 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.not-a-signature';
    }

}

<?php
declare(strict_types=1);

// Shared fixture for the STAGING suite — the real CTGMySQL*Storage
// classes against a real MySQL 8.0 database.
//
// Testing Posture -> "Staging suite": the storages are real and the
// schema is `schema/mysql.sql`; the clock and the random source stay
// fake so expiry, TOTP and exact-token cases remain assertable, and the
// mailer stays a recording double. Nothing else changes.
//
// This file is NOT globbed by tests/run.php (the pattern is *Test.php);
// each staging file requires it explicitly.
//
// Two things live here:
//
//   CTGStagingTest    a CTGTest whose every stage/assert is gated on the
//                     database being reachable. When it is not, every
//                     operation is SKIPPED rather than run — so the
//                     staging files load and report cleanly on a machine
//                     with no container, and the all-fakes suite stays
//                     meaningful without one.
//   CTGStagingFixture the connection, the truncating reset(), the nine
//                     real storages, and the bound world the flow cases
//                     run through.
//
// NOTE: nothing in here is called at file scope by a test file except
//       CTGStagingTest::init. Every connection use, every storage
//       construction and every reset happens inside a stage or assert
//       closure, so a storage class that does not exist yet produces red
//       pipelines rather than a whole-file abort.

namespace CTG\Userbase\Tests;

// The conformance fixture supplies the scalar configuration map both
// suites share. Requiring it here is the only coupling between them.
require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\DB\CTGDB;
use CTG\DB\CTGDBConn;
use CTG\Test\CTGTest;
use CTG\Test\CTGTestPredicate;
use CTG\Test\Predicates\CTGTestPredicates;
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
use CTG\Userbase\Testing\CTGCountingHasher;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGIdentityCipher;
use CTG\Userbase\Testing\CTGRecordingMailer;
use CTG\Userbase\Testing\CTGScriptedRandom;
use CTG\Userbase\Util\CTGBase32Codec;

// A CTGTest that skips itself when the staging database is unreachable.
//
// `skip` is ctg-php-test's own mechanism: a directive naming the target
// label, with no label of its own. Every builder call therefore appends
// its operation and then, when the gate is closed, a skip for exactly
// that label — the runner reports the pipeline's results as skipped,
// counts none of them as failed, and the file neither aborts nor lies.
//
// NOTE: the gate is read once, at the first builder call, and memoized
//       by CTGStagingFixture::available().
class CTGStagingTest extends CTGTest {

    /* Instance Methods */

    // :: STRING, MIXED -> $this
    public function stage(string $label, mixed $fn): static {
        parent::stage($label, $fn);
        return $this->_gate($label);
    }

    // :: STRING, MIXED, MIXED -> $this
    public function assert(string $label, mixed $fn, mixed $predicate): static {
        parent::assert($label, $fn, $predicate);
        return $this->_gate($label);
    }

    // :: STRING, MIXED -> $this
    public function chain(string $label, mixed $pipeline): static {
        parent::chain($label, $pipeline);
        return $this->_gate($label);
    }

    /* Private Methods */

    // :: STRING -> $this
    // Appends a skip for the operation just appended, when the database
    // is unreachable. `skip` trims its target exactly as the builders
    // trim their labels, so the two always agree.
    private function _gate(string $label): static {
        if (!CTGStagingFixture::available()) {
            parent::skip($label);
        }
        return $this;
    }

}

final class CTGStagingFixture {

    /* Constants */

    // The clock every staging case starts at, unless it sets its own
    public const NOW = 1000;

    // A password that passes the default policy
    public const PASSWORD     = 'correcthorsebatterystaple';
    public const NEW_PASSWORD = 'anotherlongenoughsecret';

    public const EMAIL = 'user@example.com';

    // The console setup secret, and what `bootstrap_secret_hash` is
    // configured with when a case needs bootstrapAdmin to be reachable
    public const BOOTSTRAP_SECRET = 'bootstrap-console-secret';

    // Every table in schema/mysql.sql. Order is FK-safe for truncation
    // read top to bottom — children before parents — but truncation runs
    // with FOREIGN_KEY_CHECKS off anyway, because TRUNCATE is refused
    // outright on a table referenced by a constraint whether or not the
    // referencing table is empty.
    public const TABLES = [
        'user_group_members', 'users', 'user_groups', 'roles', 'permissions',
        'refresh_tokens', 'one_time_tokens', 'recovery_codes',
        'login_attempts', 'used_jtis',
    ];

    // The six reserved `user` permissions
    public const USER_PERMISSIONS = [
        'profile:read', 'profile:update', 'password:change',
        'email:change', 'mfa:manage', 'sessions:manage',
    ];

    // The sixteen reserved `admin` permissions, in their stated order
    public const ADMIN_PERMISSIONS = [
        'users:read', 'users:create', 'users:update', 'users:delete',
        'roles:read', 'roles:create', 'roles:update', 'roles:delete',
        'permissions:read', 'permissions:create', 'permissions:update', 'permissions:delete',
        'groups:read', 'groups:create', 'groups:update', 'groups:delete',
    ];

    /* Static Properties */

    // The one connection every storage in a staging run shares, and the
    // memoized answer to "is there a database at all". `_probed` is what
    // makes a dead container cost one connection attempt for the whole
    // run rather than one per pipeline.
    private static ?CTGDBConn $_conn = null;
    private static bool $_probed = false;

    /**
     *
     * Static Methods
     *
     */

    // :: VOID -> ARRAY
    // The connection parameters, from the container's environment with
    // the compose defaults behind them — the same pattern ctg-php-db's
    // own staging tests use.
    public static function connectionConfig(): array {
        return [
            'host'     => getenv('DB_HOST')     ?: 'db',
            'database' => getenv('DB_NAME')     ?: 'ctg_staging',
            'username' => getenv('DB_USER')     ?: 'ctg_dev',
            'password' => getenv('DB_PASSWORD') ?: 'devpass_change_me',
        ];
    }

    // :: VOID -> BOOL
    // Whether a database answered. Probed once; every failure mode —
    // no container, wrong credentials, driver missing — is one `false`,
    // never a throw, because the whole point is that the staging files
    // stay loadable without a database.
    public static function available(): bool {
        if (!self::$_probed) {
            self::$_probed = true;
            try {
                $conn = CTGDBConn::init(self::connectionConfig());
                (new CTGDB($conn))->run('SELECT 1 AS one');
                self::$_conn = $conn;
            } catch (\Throwable) {
                self::$_conn = null;
            }
        }
        return self::$_conn !== null;
    }

    // :: VOID -> ctgdbConn
    // The shared connection. Only reachable inside a stage or assert,
    // and only when available() said yes — a case never has to guard.
    public static function conn(): CTGDBConn {
        if (!self::available()) {
            throw new \RuntimeException('CTGStagingFixture: no staging database');
        }
        return self::$_conn;
    }

    // :: VOID -> ctgdb
    public static function db(): CTGDB {
        return new CTGDB(self::conn());
    }

    // :: VOID -> VOID
    // Empties every table so a pipeline starts from a known-empty
    // schema. FOREIGN_KEY_CHECKS is off around the loop because TRUNCATE
    // is refused on any table named by a foreign key, and both of this
    // schema's constraints point at tables in the list.
    public static function reset(): void {
        $db = self::db();
        $db->execute('SET FOREIGN_KEY_CHECKS = 0');
        try {
            foreach (self::TABLES as $table) {
                $db->execute("TRUNCATE TABLE {$table}");
            }
        } finally {
            $db->execute('SET FOREIGN_KEY_CHECKS = 1');
        }
    }

    // :: STRING, ARRAY -> [ARRAY]
    // A direct read of the stored rows, bypassing every storage class.
    // This is how a case asserts what is IN the table — an unknown status
    // that must come back verbatim, a junction row that must be gone —
    // rather than what a storage chose to return.
    public static function rows(string $sql, array $values = []): array {
        return self::db()->run($sql, $values);
    }

    // :: STRING, ARRAY -> MIXED
    // The first column of the first row, or null when there is no row
    public static function scalar(string $sql, array $values = []): mixed {
        $rows = self::rows($sql, $values);
        return $rows === [] ? null : array_values($rows[0])[0];
    }

    // :: INT -> STRING
    // The same deterministic octet stream the conformance fixture uses:
    // digests of a counter, so every draw differs and nothing is random.
    // Distinct draws matter more here than in the all-fakes suite —
    // `uq_recovery_user_hash` is a real constraint, and a repeated octet
    // block would make two recovery codes collide on insert.
    public static function stream(int $blocks = 1024): string {
        $out = '';
        for ($index = 0; $index < $blocks; $index++) {
            $out .= hash('sha256', 'ctg-userbase-staging:' . $index, true);
        }
        return $out;
    }

    // :: {now?:INT} -> ARRAY
    // The nine real storages over one shared connection, plus the fake
    // clock, the scripted random and the recording mailer, with every
    // table already empty.
    //
    // NOTE: reset() runs FIRST, so a case never depends on what the
    //       pipeline before it left behind.
    public static function storages(array $options = []): array {
        self::reset();

        $db     = self::db();
        $random = CTGScriptedRandom::init(['octets' => self::stream()]);
        // All nine storages take the clock, uniformly, the ones that
        // never stamp a time included — the 2026-08-23 amendment's
        // construction shape, and what makes Release Gate 1's grep for
        // time() a whole-namespace assertion.
        $clock  = CTGFixedClock::init(['now' => $options['now'] ?? self::NOW]);
        $bind   = ['db' => $db, 'random' => $random, 'clock' => $clock];

        return [
            'db'              => $db,
            'clock'           => $clock,
            'random'          => $random,
            'mailer'          => CTGRecordingMailer::init(),
            'users'           => CTGMySQLUserStorage::init($bind),
            'roles'           => CTGMySQLRoleStorage::init($bind),
            'groups'          => CTGMySQLGroupStorage::init($bind),
            'permissions'     => CTGMySQLPermissionStorage::init($bind),
            'refresh_tokens'  => CTGMySQLRefreshTokenStorage::init($bind),
            'one_time_tokens' => CTGMySQLOneTimeTokenStorage::init($bind),
            'recovery_codes'  => CTGMySQLRecoveryCodeStorage::init($bind),
            'login_attempts'  => CTGMySQLLoginAttemptStorage::init($bind),
            'used_jtis'       => CTGMySQLUsedJTIStorage::init($bind),
        ];
    }

    // :: {now?:INT, config?:ARRAY} -> ARRAY
    // The whole bound world over the REAL storages: the five services,
    // the shared configuration map, CTGAuthOps and CTGAdminOps. It is
    // the conformance fixture's world() with nine bindings swapped and
    // nothing else moved — same scalars, same fake clock and random,
    // same recording mailer, same identity cipher and counting hasher.
    public static function world(array $options = []): array {
        $world = self::storages($options);

        $clock  = $world['clock'];
        $random = $world['random'];

        $world['hasher'] = CTGCountingHasher::init();
        $world['cipher'] = CTGIdentityCipher::init();
        $world['base32'] = new CTGBase32Codec();

        $config = array_merge(self::scalars(), [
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
            'roles'       => $world['roles'],
            'groups'      => $world['groups'],
            'permissions' => $world['permissions'],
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

        $world['config']             = $config;
        $world['jwt']                = $config['jwt'];
        $world['totp']               = $config['totp'];
        $world['recovery']           = $config['recovery'];
        $world['token_lifecycle']    = $config['token_lifecycle'];
        $world['permission_service'] = $config['permission_service'];
        $world['auth']               = CTGAuthOps::init($config);
        $world['admin_ops']          = CTGAdminOps::init(array_merge($config, [
            'auth_operations' => $world['auth'],
        ]));

        return $world;
    }

    // :: VOID -> ARRAY
    // The scalar half of the configuration map, at its documented
    // defaults — the conformance fixture's SCALARS, reused so a flow
    // that behaves differently in staging is behaving differently
    // because of the storage and not because of a configuration drift.
    public static function scalars(): array {
        return array_merge(CTGUserbaseFixture::SCALARS, [
            'bootstrap_secret_hash' => hash('sha256', self::BOOTSTRAP_SECRET),
        ]);
    }

    // :: ARRAY -> ARRAY
    // A user record in the Data Shapes shape, carrying NO id: ids of the
    // random-keyed tables are storage-assigned, so a staging case takes
    // the id insert() returns rather than choosing one.
    public static function userRecord(array $overrides = []): array {
        return array_merge([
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
            'created_at'        => self::NOW,
            'updated_at'        => self::NOW,
        ], $overrides);
    }

    // :: STRING, [STRING], BOOL, INT -> ARRAY
    public static function roleRecord(string $name, array $permissions = [], bool $scoped = false, int $at = self::NOW): array {
        return [
            'name' => $name, 'permissions' => $permissions, 'scoped' => $scoped,
            'created_at' => $at, 'updated_at' => $at,
        ];
    }

    // :: STRING, [STRING], INT -> ARRAY
    public static function groupRecord(string $name, array $roles = [], int $at = self::NOW): array {
        return [
            'name' => $name, 'roles' => $roles,
            'created_at' => $at, 'updated_at' => $at,
        ];
    }

    // :: STRING, INT -> ARRAY
    // No id: permissions are a random-keyed table too
    public static function permissionRecord(string $name, int $at = self::NOW): array {
        return ['name' => $name, 'created_at' => $at, 'updated_at' => $at];
    }

    // :: STRING, ARRAY -> ARRAY
    public static function refreshRecord(string $userId, array $overrides = []): array {
        return array_merge([
            'user_id'        => $userId,
            'token_hash'     => hash('sha256', 'refresh:' . $userId),
            'expires_at'     => self::NOW + 1209600,
            'revoked_at'     => null,
            'replaced_by_id' => null,
            'parent_id'      => null,
            'user_agent'     => 'staging-agent',
            'ip'             => '203.0.113.7',
            'created_at'     => self::NOW,
            'last_used_at'   => null,
        ], $overrides);
    }

    // :: STRING, STRING, ARRAY -> ARRAY
    public static function oneTimeRecord(string $userId, string $purpose, array $overrides = []): array {
        return array_merge([
            'user_id'    => $userId,
            'purpose'    => $purpose,
            'token_hash' => hash('sha256', $purpose . ':' . $userId),
            'payload'    => null,
            'expires_at' => self::NOW + 86400,
            'used_at'    => null,
            'created_at' => self::NOW,
        ], $overrides);
    }

    // :: STRING, STRING, ARRAY -> ARRAY
    public static function jtiRecord(string $jti, string $userId, array $overrides = []): array {
        return array_merge([
            'jti'           => $jti,
            'purpose'       => 'mfa_pending',
            'user_id'       => $userId,
            'failure_count' => 0,
            'consumed_at'   => null,
            'expires_at'    => self::NOW + 300,
        ], $overrides);
    }

    // :: VOID -> ctgTestPredicate
    // The shape of a storage-assigned hex id: 32 lowercase hex
    // characters, `bin2hex` of sixteen octets
    public static function isHexId(): CTGTestPredicate {
        return CTGTestPredicates::matchesPattern('/^[0-9a-f]{32}$/');
    }

    // :: CALLABLE -> STRING
    // The class of the throwable a call raised, or 'NO_THROW'. Storage
    // failures are CTGDBError and are deliberately NOT translated, so a
    // case that asserts one asserts the class.
    public static function threw(callable $call): string {
        try {
            $call();
            return 'NO_THROW';
        } catch (\Throwable $error) {
            return get_class($error);
        }
    }

    // :: CALLABLE -> MIXED
    // The call's return value, or the throwable's class when it threw
    public static function attempt(callable $call): mixed {
        try {
            return $call();
        } catch (\Throwable $error) {
            return get_class($error);
        }
    }

    // :: {sub?:STRING, permissions?:[STRING], scoped_permissions?:[STRING], group_ids?:[INT]} -> ARRAY
    // A self-service actor claim array over a REAL user id
    public static function actor(array $parts = []): array {
        return \CTG\Userbase\Testing\CTGFixedGrants::init()->claims(array_merge([
            'permissions' => self::USER_PERMISSIONS,
        ], $parts));
    }

    // :: ARRAY -> ARRAY
    public static function admin(array $parts = []): array {
        return self::actor(array_merge(['permissions' => self::ADMIN_PERMISSIONS], $parts));
    }

}

# ctg-php-userbase

`ctg-php-userbase` is a complete user-base management library for PHP:
identity, password credentials with TOTP multi-factor authentication,
JWT sessions with rotating refresh tokens, role-based authorization with
scoped roles and groups, administrative operations, and an HTTP endpoint
layer built on `ctg-php-api-server`. Every behavior lives in two
operation classes — `CTGAuthOps` for the account holder and `CTGAdminOps`
for the administrator — that take one configuration map and return plain
arrays. Everything they touch is a substitutable contract: fourteen
interfaces for time, randomness, hashing, encryption, mail, and the nine
storages. The library ships MySQL bindings for production and in-memory
doubles for tests, so the same operations run against a real database or
against nothing at all.

**Key Features:**

* **Two operation classes, one configuration map**: `CTGAuthOps` and
  `CTGAdminOps` consume the same map and validate every binding eagerly
  at construction
* **Sessions that rotate**: a short-lived HS256 access token paired with
  a refresh token that is replaced on every use, with reuse detection
  over the whole rotation chain
* **MFA that is part of the flows, not bolted on**: TOTP enrollment,
  single-use challenge tokens, recovery codes, and a second factor
  required by password reset and email change
* **Scoped authorization**: permissions compose into roles, roles are
  global or scoped, groups confer roles, and a token carries the
  resolved grants — so an authorization check reads no storage
* **Twenty-eight HTTP endpoints**: filesystem-routed entry points over
  `ctg-php-api-server`, with one error-to-HTTP mapping stated once
* **Sixteen shipped test doubles**: in-memory storages, a fixed clock, a
  scripted random source and a recording mailer — shipped in `src/`, not
  dev-only, so consumers test their own applications against them
* **Two dependencies, both protocol engines**: `firebase/php-jwt` and
  `spomky-labs/otphp`, and nothing else

## Install

Add the GitHub repository to your `composer.json`:

```json
{
    "repositories": [
        { "type": "vcs", "url": "https://github.com/claymoretechgroup/ctg-php-userbase" }
    ]
}
```

Then require the package:

```
composer require ctg/php-userbase
```

## Examples

### Wiring the operations against the shipped doubles

Build a complete, working `CTGAuthOps` with nothing but in-memory
bindings, register an account, verify it from the recorded mail, and log
in:

```php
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

$clock       = CTGFixedClock::init(['now' => 1000]);
$random      = CTGScriptedRandom::init(['octets' => random_bytes(65536)]);
$base32      = CTGBase32Codec::init();
$roles       = CTGMemoryRoleStorage::init();
$groups      = CTGMemoryGroupStorage::init();
$permissions = CTGMemoryPermissionStorage::init(['roles' => $roles]);
$mailer      = CTGRecordingMailer::init();

$config = [
    'issuer'          => 'ctg-userbase',
    'audience'        => 'ctg-userbase-api',
    'algorithm'       => 'HS256',
    'keyring'         => ['v1' => str_repeat('k', 32)],
    'active_key_id'   => 'v1',

    'clock'           => $clock,
    'random'          => $random,
    'hasher'          => CTGCountingHasher::init(),
    'cipher'          => CTGIdentityCipher::init(),
    'mailer'          => $mailer,
    'users'           => CTGMemoryUserStorage::init(),
    'roles'           => $roles,
    'groups'          => $groups,
    'permissions'     => $permissions,
    'refresh_tokens'  => CTGMemoryRefreshTokenStorage::init(),
    'one_time_tokens' => CTGMemoryOneTimeTokenStorage::init(),
    'recovery_codes'  => CTGMemoryRecoveryCodeStorage::init(),
    'login_attempts'  => CTGMemoryLoginAttemptStorage::init(),
    'used_jtis'       => CTGMemoryUsedJTIStorage::init(),
];

$config['jwt'] = CTGJWTService::init([
    'algorithm'     => 'HS256',
    'keyring'       => $config['keyring'],
    'active_key_id' => 'v1',
    'issuer'        => $config['issuer'],
    'audience'      => $config['audience'],
    'clock'         => $clock,
    'random'        => $random,
]);
$config['totp'] = CTGTOTPService::init([
    'totp_issuer_label' => 'Acme',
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

$auth = CTGAuthOps::init($config);

$auth->register([
    'email'    => 'ada@example.com',
    'password' => 'correcthorsebatterystaple',
]);
// ['status' => 'verification_sent']

$auth->verifyEmail(['token' => $mailer->sent()[0]['data']['token']]);

$session = $auth->login([
    'email'      => 'ada@example.com',
    'password'   => 'correcthorsebatterystaple',
    'ip'         => '203.0.113.9',
    'user_agent' => 'curl/8.5.0',
]);
// ['mfa_required' => false, 'user' => profile, 'state' => sessionState]
```

### Verifying a token and checking a permission

The access token carries the caller's resolved grants, so an
authorization decision reads the claims and no storage at all:

```php
$claims = $config['jwt']->verify($session['state']['access_token'], 'full');

$config['permission_service']->hasPermission($claims, 'profile:read');
// true — a registered account holds the reserved `user` role

$config['permission_service']->hasPermission($claims, 'users:delete');
// false
```

### Serving one endpoint

An entry-point file builds the server from the deployment wiring,
composes the producers for its path, and runs — this is the whole of
`public/auth/login.php`:

```php
<?php
declare(strict_types=1);

// POST /auth/login

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAuthLogin;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 2) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([CTGUserbaseAuthLogin::POST($http)])
    ->run();
```

### Testing your own application against the doubles

The doubles are shipped library classes, so an application's own tests
drive real operations and assert on what the library did — here, that a
password reset dispatched exactly one `PASSWORD_RESET_LINK` to the
account address:

```php
use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;

CTGTest::init('a forgotten password dispatches exactly one reset link')
    ->stage('ask for a reset', function (CTGTestState $state) use ($auth, $mailer) {
        $auth->forgotPassword(['email' => 'ada@example.com', 'ip' => '203.0.113.9']);
        return $mailer->sent();
    })
    ->assert(
        'one link went out',
        fn(CTGTestState $state) => count(array_filter(
            $state->getSubject(),
            fn(array $one) => $one['event'] === Mailer::PASSWORD_RESET_LINK
        )),
        CTGTestPredicates::equals(1)
    )
    ->start(null);
```

## Documentation

**Guides**

* [Setting up a deployment](docs/guides/setup.md) — `bootstrap.php` key by
  key, the schema, secret generation, staging versus production
* [Authentication workflows](docs/guides/auth-workflows.md) — every flow
  as an HTTP request sequence with real bodies
* [Authorization](docs/guides/authorization.md) — permissions, roles,
  scope, groups, and the worked administrative sequences
* [Testing your application](docs/guides/testing-your-app.md) — the
  doubles as consumer tooling

**Operations**

* [CTGAuthOps](docs/CTGAuthOps.md) — registration, login, MFA, sessions,
  self-service
* [CTGAdminOps](docs/CTGAdminOps.md) — bootstrap, users, roles,
  permissions, groups

**Services**

* [CTGJWTService](docs/CTGJWTService.md) — HS256 issue and verify
* [CTGTokenLifecycle](docs/CTGTokenLifecycle.md) — refresh rotation,
  one-time tokens, the JTI ledger
* [CTGTOTPService](docs/CTGTOTPService.md) — secrets, provisioning URIs,
  code verification
* [CTGRecoveryCodeService](docs/CTGRecoveryCodeService.md) — recovery
  code generation and redemption
* [CTGPermissionService](docs/CTGPermissionService.md) — grant
  resolution and the authorization predicates

**Ports and bindings**

* [Storage](docs/Storage.md) — the nine storage contracts and their MySQL
  bindings
* [Endpoints](docs/Endpoints.md) — `CTGUserbaseHTTP`,
  `CTGUserbaseCookie`, `CTGUserbaseValidators`, and the 28 producers
* [Testing](docs/Testing.md) — the sixteen doubles and their
  observability API

**Utilities and errors**

* [CTGUserbaseError](docs/CTGUserbaseError.md) — the typed error and its
  code table
* [CTGSystemClock](docs/CTGSystemClock.md) — the platform clock binding
* [CTGSystemRandom](docs/CTGSystemRandom.md) — the platform CSPRNG
  binding
* [CTGPasswordHasher](docs/CTGPasswordHasher.md) — Argon2id password
  hashing
* [CTGSodiumSecretCipher](docs/CTGSodiumSecretCipher.md) — TOTP secret
  encryption at rest
* [CTGBase32Codec](docs/CTGBase32Codec.md) — RFC 4648 §6 base32

## Layout

```
composer.json        pinned deps, PSR-4 map plus the Endpoints classmap
docs/spec.md         the specification
schema/mysql.sql     the ten-table DDL, verbatim from spec → MySQL Schema
src/                 library source (Interfaces, Services, Util,
                     Storage, Endpoints, Testing)
tests/               conformance pipelines; run.php is the ctg-php-test
                     basic runner
public/              28 entry-point files
bootstrap.php        deployment wiring template
lib/                 vendored CTG siblings — gitignored
staging/             container fixture — gitignored
```

`src/Endpoints/` is filed in **lowercase route folders that mirror
`public/` one-to-one** — `src/Endpoints/auth/mfa/` holds the producer for
`public/auth/mfa/verify.php`. Class names and the flat
`CTG\Userbase\Endpoints` namespace are unchanged by the folders, which is
why the tree is carried by a composer `classmap` entry rather than PSR-4:
PSR-4 would force the namespace segments to match the folder case. The
consequence is that **adding an endpoint file requires
`composer dump-autoload`**.

`lib/` holds working-tree copies of `ctg-php-db` (2.0.0),
`ctg-php-api-server` (2.1.0) and `ctg-php-test` (2.2.0), mapped by PSR-4
rather than installed from Packagist. It is gitignored, so a fresh clone
must repopulate it before `composer install` will resolve `ctg/php-test`.

## Staging

`staging/` is a copy of `ctg-php-staging` with three local changes: the
`web` service mounts the repository root at `/var/www/html` so `make test`
runs this project's suite; the `db` service is `mysql:8.0` with
`schema/mysql.sql` bind-mounted into `/docker-entrypoint-initdb.d/`; and
`docker/apache/Dockerfile` installs `libzip-dev` + `ext-zip` (and
`libsodium-dev` + `ext-sodium`), without which `composer install` cannot
unpack `firebase/php-jwt` or `spomky-labs/otphp`. Ports, registered in
`staging/.env.example`: **web 8096**, **phpMyAdmin 8097**,
**MySQL 3318**.

```bash
cd staging
cp .env.example .env        # already present in a working clone
make build
make up
make composer CMD="install"
make test
```

`make test` runs `php tests/run.php` in the web container over all 70
test files and reports **834/834 pipelines, 3464 results**. Other
targets: `make shell-web`, `make shell-db`, `make logs`, `make reset`
(wipes the DB volume and re-runs the schema), `make down`. A new endpoint
file needs `make composer CMD="dump-autoload"`.

## Dependencies

The CTG zero-dependency rule is suspended for exactly two packages,
because the design doc mandates delegating both protocols:
`firebase/php-jwt` (**^7.0**, RFC 7519) and `spomky-labs/otphp` (^11.3,
RFC 6238/4226). The JWT pin was `^6.10` in the spec as first written;
CVE-2025-45769 covers all of `<7.0.0`, so the range was withdrawn and the
spec's Engine Bindings section is written against the installed 7.x
source. Nothing else — in particular
`paragonie/constant_time_encoding` arrives transitively via otphp and is
deliberately not used; base32 is `Util\CTGBase32Codec`.

## Deploying

`bootstrap.php` is a **template**, not a finished deployment: the default
`Mailer` delivers nothing (it writes one redacted line to the SAPI error
log), and every `USERBASE_*` value below is required — the file throws at
wiring time if one is missing. The document root is `public/`;
`bootstrap.php` sits one directory above it and is never servable. See
[the setup guide](docs/guides/setup.md) for the walkthrough.

| Variable | Meaning |
|----------|---------|
| `DB_HOST` / `DB_NAME` / `DB_USER` / `DB_PASSWORD` | the MySQL 8.0 connection; `DB_HOST` defaults to `db` |
| `USERBASE_ISSUER` / `USERBASE_AUDIENCE` | the `iss` and `aud` claims the verifier pins |
| `USERBASE_ACTIVE_KEY_ID` / `USERBASE_SIGNING_KEY` | the HS256 keyring; the secret is at least 32 octets |
| `USERBASE_SECRETBOX_KEY` | 32 raw octets, base64-encoded — the TOTP secret cipher's key |
| `USERBASE_TOTP_LABEL` | the issuer label in the `otpauth://` provisioning URI |
| `USERBASE_CORS_ORIGINS` | comma-separated exact origins. **`*` is refused**: this API sends the refresh cookie, and a wildcard origin cannot be combined with credentials |
| `USERBASE_MAX_BODY_SIZE` | request body ceiling in octets; defaults to 1048576 |
| `USERBASE_BOOTSTRAP_SECRET_HASH` | optional, 64 lowercase hex — the SHA-256 of the console setup secret. Absent, `POST /admin/bootstrap` is unreachable |
| `USERBASE_EXPOSE_ERROR_DETAILS` | `true` puts a typed error's `details` map on the wire. Leave it unset in production |

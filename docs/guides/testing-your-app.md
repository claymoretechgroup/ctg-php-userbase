# Testing your application

The sixteen doubles under `CTG\Userbase\Testing` ship in `src/`, not in
`require-dev`. That is deliberate: they are the library's own conformance
tooling, and they are equally yours. An application that builds sign-up,
login or an admin console on this library can drive the **real**
operations — the same `CTGAuthOps` that runs in production — against
in-memory bindings, with no database, no clock and no mail server, and
then assert on what the library actually did.

What that buys you over mocking:

* **You are testing the library's behavior, not your idea of it.** A
  double satisfies the same contract as the MySQL binding, including the
  conditional writes single use depends on.
* **Time and randomness are values.** `CTGFixedClock` does not advance
  unless you advance it; `CTGScriptedRandom` makes every token exact.
* **Mail is a list.** `CTGRecordingMailer` records `{event, recipient,
  data}` in call order, so the token your flow emailed is readable and
  the notification you did *not* expect is visible.

The reference for every double is [Testing](../Testing.md).

## The test framework

Tests are `ctg-php-test` pipelines. Add it as a dev dependency:

```json
{
    "repositories": [
        { "type": "vcs", "url": "https://github.com/claymoretechgroup/ctg-php-test" }
    ],
    "require-dev": { "ctg/php-test": "^2.2" }
}
```

A pipeline is an ordered sequence of `stage` and `assert` steps over a
threaded subject. `stage` transforms the subject; `assert` inspects it
without mutating. A test file returns an array of pipelines, and the
basic runner (`tests/run.php`, copied from the framework) discovers every
`*Test.php` beside it and starts each one.

## A fixture for your own tests

Wiring twenty bindings per test file is not a thing to do twice. Build it
once, in a helper your test files require:

```php
<?php
declare(strict_types=1);

// tests/AppFixture.php

namespace Acme\Tests;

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

final class AppFixture {

    /* Constants */

    public const NOW      = 1000;
    public const EMAIL    = 'ada@example.com';
    public const PASSWORD = 'correcthorsebatterystaple';

    /**
     *
     * Static Methods
     *
     */

    // :: INT -> STRING
    // A deterministic octet stream. A repeated byte would make every token,
    // jti and recovery code identical; digests of a counter are distinct per
    // draw and still fixed across runs, so nothing here is random.
    public static function stream(int $blocks = 1024): string {
        $out = '';
        for ($index = 0; $index < $blocks; $index++) {
            $out .= hash('sha256', 'acme-fixture:' . $index, true);
        }
        return $out;
    }

    // :: {now?:INT, users?:[ARRAY]} -> ARRAY
    // Every double under its binding key, the five services, and the
    // CTGAuthOps over them.
    public static function world(array $options = []): array {
        $clock       = CTGFixedClock::init(['now' => $options['now'] ?? self::NOW]);
        $random      = CTGScriptedRandom::init(['octets' => self::stream()]);
        $base32      = CTGBase32Codec::init();
        $roles       = CTGMemoryRoleStorage::init(['records' => $options['roles'] ?? []]);
        $groups      = CTGMemoryGroupStorage::init(['records' => $options['groups'] ?? []]);
        $permissions = CTGMemoryPermissionStorage::init(['roles' => $roles]);

        $world = [
            'clock'           => $clock,
            'random'          => $random,
            'hasher'          => CTGCountingHasher::init(),
            'cipher'          => CTGIdentityCipher::init(),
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

        $config = array_merge($world, [
            'issuer'        => 'acme',
            'audience'      => 'acme-api',
            'algorithm'     => 'HS256',
            'keyring'       => ['v1' => str_repeat('k', 32)],
            'active_key_id' => 'v1',
        ]);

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
            'recovery_codes' => $world['recovery_codes'],
            'clock'          => $clock,
            'random'         => $random,
        ]);
        $config['token_lifecycle'] = CTGTokenLifecycle::init([
            'refresh_tokens'  => $world['refresh_tokens'],
            'one_time_tokens' => $world['one_time_tokens'],
            'used_jtis'       => $world['used_jtis'],
            'clock'           => $clock,
            'random'          => $random,
        ]);

        $world['config'] = $config;
        $world['jwt']    = $config['jwt'];
        $world['auth']   = CTGAuthOps::init($config);

        return $world;
    }

    // :: CTGRecordingMailer, STRING -> [ARRAY]
    // Every dispatch of one event, in call order
    public static function events(CTGRecordingMailer $mailer, string $event): array {
        return array_values(array_filter(
            $mailer->sent(),
            static fn(array $one): bool => $one['event'] === $event
        ));
    }

}
```

Two things in there are worth copying rather than improvising. The
**scripted octet stream** must not repeat: a repeated byte makes every
opaque token identical, and a test that needs to tell two tokens apart
then fails for a reason that has nothing to do with your application.
And nothing is built at **file scope** — every construction happens
inside `world()`, called from inside a stage, so a wiring mistake
produces one red pipeline rather than a whole file that will not load.

## A worked test: the sign-up flow

The narrative is the one your application performs: a visitor registers,
the verification mail arrives, they follow the link, and they can then log
in — and could not before.

```php
<?php
declare(strict_types=1);

// tests/SignUpTest.php

require_once __DIR__ . '/AppFixture.php';

use Acme\Tests\AppFixture as Fixture;
use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces\Mailer;

$pipelines = [];

$pipelines[] = CTGTest::init('sign-up: register, verify, log in')
    ->stage('register', function (CTGTestState $state) {
        $world = Fixture::world();
        $world['result'] = $world['auth']->register([
            'email'    => Fixture::EMAIL,
            'password' => Fixture::PASSWORD,
        ]);
        return $world;
    })
    ->assert(
        'the answer says nothing about whether the address was free',
        fn(CTGTestState $state) => $state->getSubject()['result'],
        CTGTestPredicates::equals(['status' => 'verification_sent'])
    )
    ->assert(
        'exactly one verification mail went to the submitted address',
        fn(CTGTestState $state) => array_column(
            Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION),
            'recipient'
        ),
        CTGTestPredicates::equals([Fixture::EMAIL])
    )
    ->assert(
        'logging in before verification is refused as pending',
        fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->login([
            'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD,
        ])),
        CTGTestPredicates::equals('ACCOUNT_PENDING')
    )
    ->stage('follow the emailed link', function (CTGTestState $state) {
        $world = $state->getSubject();
        $token = Fixture::events($world['mailer'], Mailer::EMAIL_VERIFICATION)[0]['data']['token'];
        $world['profile'] = $world['auth']->verifyEmail(['token' => $token]);
        return $world;
    })
    ->assert(
        'the account is verified and holds the reserved user role',
        fn(CTGTestState $state) => [
            $state->getSubject()['profile']['email_verified'],
            $state->getSubject()['profile']['roles'],
        ],
        CTGTestPredicates::equals([true, ['user']])
    )
    ->stage('log in', function (CTGTestState $state) {
        $world = $state->getSubject();
        $world['session'] = $world['auth']->login([
            'email'      => Fixture::EMAIL,
            'password'   => Fixture::PASSWORD,
            'ip'         => '203.0.113.9',
            'user_agent' => 'curl/8.5.0',
        ]);
        return $world;
    })
    ->assert(
        'the session carries a full-scope access token',
        fn(CTGTestState $state) => $state->getSubject()['jwt']->verify(
            $state->getSubject()['session']['state']['access_token']
        )['scope'],
        CTGTestPredicates::equals('full')
    )
    ->assert(
        'and the caller can read its own profile',
        fn(CTGTestState $state) => $state->getSubject()['auth']->getProfile([
            'actor' => $state->getSubject()['jwt']->verify(
                $state->getSubject()['session']['state']['access_token']
            ),
        ])['email'],
        CTGTestPredicates::equals(Fixture::EMAIL)
    )
    ->assert(
        'the verification token cannot be spent twice',
        fn(CTGTestState $state) => Fixture::type(function () use ($state) {
            $token = Fixture::events(
                $state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION
            )[0]['data']['token'];
            $state->getSubject()['auth']->verifyEmail(['token' => $token]);
        }),
        CTGTestPredicates::equals('VERIFICATION_TOKEN_INVALID')
    )
    ;

return $pipelines;
```

That leans on one more `AppFixture` method, because a test that asserts
on a failure wants the **type**, not a try/catch in every closure:

```php
    // :: CALLABLE -> STRING
    // The userbase error type a call threw, or 'NO_THROW'
    // NOTE: only CTGUserbaseError is caught — anything else surfaces as an
    //       ERROR result rather than being swallowed as a wrong type
    public static function type(callable $call): string {
        try {
            $call();
            return 'NO_THROW';
        } catch (CTGUserbaseError $error) {
            return $error->type;
        }
    }
```

Read the pipeline top to bottom and it is the story: register, one mail,
refused while pending, follow the link, verified with the reserved role,
log in, full scope, own profile readable, and the link is spent. Nothing
in it names a private method, a SQL statement or an internal field — it
would still pass if every internal in the library were rewritten.

## Patterns worth knowing

### Make time move

`CTGFixedClock` is the only thing that advances, so expiry is a
deliberate act:

```php
->stage('let the access token expire', function (CTGTestState $state) {
    $state->getSubject()['clock']->advance(901);
    return $state->getSubject();
})
->assert(
    'the token is now expired',
    fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['jwt']->verify($token)),
    CTGTestPredicates::equals('TOKEN_EXPIRED')
)
```

Mind the leeway: `verify` tolerates `leeway_seconds` of skew, 30 by
default, so 901 seconds past a 900-second TTL is *not* enough — advance
past `access_ttl + leeway_seconds`.

### Assert on what was *not* sent

The recording mailer makes an absent notification assertable, which is
usually the more interesting half:

```php
->assert(
    'a second login from the same device does not notify again',
    fn(CTGTestState $state) => count(
        Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)
    ),
    CTGTestPredicates::equals(1)
)
```

### Make a storage fail

`throwOn` arms a method to throw on its next and every subsequent call —
and the call is still **counted**, so "the flow tried and the storage
refused" is expressible:

```php
->stage('the mailer is down', function (CTGTestState $state) {
    $state->getSubject()['mailer']->throwOnSend(true);
    return $state->getSubject();
})
->assert(
    'a dispatch failure does not fail the flow',
    fn(CTGTestState $state) => $state->getSubject()['auth']->forgotPassword([
        'email' => Fixture::EMAIL,
    ]),
    CTGTestPredicates::equals(['status' => 'reset_sent'])
)
```

### Reach the lost-a-race branches

Single use is decided by a conditional write's row count, not by the read
before it. `forceUnchanged()` on the one-time token and used-JTI doubles
makes that write report zero rows changed, so the branch is reachable
without actual concurrency:

```php
->stage('another request spends the token first', function (CTGTestState $state) {
    $state->getSubject()['one_time_tokens']->forceUnchanged();
    return $state->getSubject();
})
```

### Build an actor without logging in

`CTGFixedGrants` assembles a claim array so a test of an authorization
rule does not have to run a whole login:

```php
$actor = CTGFixedGrants::init()->claims([
    'sub'                => 'u1',
    'scoped_permissions' => ['users:read'],
    'group_ids'          => [7],
]);
```

One caveat: its `jti` is filler that names no refresh record, so
**Session Identity is unreachable** from such an actor.
`sessionOfActor` returns `NULL`, and every operation that would spare the
caller's own session spares nothing. A test about "mine versus the rest"
has to start a real session with `startSession` and verify its access
token to get the actor:

```php
->stage('start a real session', function (CTGTestState $state) {
    $world  = $state->getSubject();
    $user   = $world['users']->findById('u1');
    $state_ = $world['auth']->startSession($user, ['ip' => '203.0.113.9', 'user_agent' => 'UA']);
    $world['actor'] = $world['jwt']->verify($state_['access_token'], 'full');
    return $world;
})
```

## Running them

Copy `tests/run.php` from `ctg-php-test` into your own `tests/`, then:

```bash
php tests/run.php            # every *Test.php beside it
php tests/run.php SignUp     # only files whose name contains "SignUp"
```

It reports files, pipelines and results, and exits non-zero on any
failure, error or abort. Wrap it with a process-level timeout in CI —
`timeout 300 php tests/run.php` — because a hung pipeline hangs the whole
run.

## Related

* [Testing](../Testing.md) — every double, member by member
* [CTGAuthOps](../CTGAuthOps.md) — the operations under test
* [Authentication workflows](auth-workflows.md) — the same flows as HTTP

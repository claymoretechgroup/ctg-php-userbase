<?php
declare(strict_types=1);

// Conformance: Administrator Bootstrap.
//
// Design doc "Conformance Test Cases" -> "Administrator Bootstrap".
// bootstrapAdmin is secret-gated and has no actor, and its
// already-bootstrapped check is a LIVE check rather than a latch — which
// is the documented recovery path for an installation that has lost
// every administrator.
//
// NOTE: the attempt-policy case for this operation ("applies the policy
//       under the fixed identifier `bootstrap`") is bound in batch 2's
//       CTGAttemptDelayTest, where the doc states it, and is not
//       repeated here.
//
// All-fakes: CTGUserbaseFixture::adminWorld.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$baWorld = static fn(array $users = [], array $config = []): array => Fixture::adminWorld([
    'users'  => $users,
    'config' => array_merge(['bootstrap_secret_hash' => Fixture::bootstrapSecretHash()], $config),
]);

$baInput = static fn(array $parts = []): array => array_merge([
    'secret' => Fixture::BOOTSTRAP_SECRET, 'email' => 'root@example.com',
    'password' => Fixture::PASSWORD, 'ip' => null,
], $parts);

$pipelines[] = CTGTest::init('bootstrapAdmin with the correct secret on an empty system — creates a user with status: "active", email_verified_at set, and roles: ["admin"]; returns the profile; the mailer recorded nothing')
    ->stage('bootstrap the first administrator', function (CTGTestState $state) use ($baWorld, $baInput) {
            $world = $baWorld();
            $world['profile'] = $world['admin_ops']->bootstrapAdmin($baInput());
            $world['record']  = $world['users']->findByEmail('root@example.com');
            return $world;
        })
    ->assert('the profile shape came back', fn(CTGTestState $state) => array_keys($state->getSubject()['profile']), CTGTestPredicates::equals(['id', 'email', 'name', 'roles', 'group_ids', 'totp_enabled', 'email_verified']))
    ->assert('the stored status is active', fn(CTGTestState $state) => $state->getSubject()['record']['status'], CTGTestPredicates::equals('active'))
    ->assert('email_verified_at is set', fn(CTGTestState $state) => $state->getSubject()['record']['email_verified_at'], CTGTestPredicates::equals(Fixture::NOW))
    ->assert('the roles are exactly the reserved admin role', fn(CTGTestState $state) => $state->getSubject()['record']['roles'], CTGTestPredicates::equals(['admin']))
    ->assert('the first administrator belongs to no group', fn(CTGTestState $state) => $state->getSubject()['record']['group_ids'], CTGTestPredicates::equals([]))
    ->assert('and the mailer recorded nothing', fn(CTGTestState $state) => Fixture::eventNames($state->getSubject()['mailer']), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The created administrator can immediately login without verifying their email')
    ->stage('bootstrap, then log the administrator straight in', function (CTGTestState $state) use ($baWorld, $baInput) {
            $world = $baWorld();
            $world['admin_ops']->bootstrapAdmin($baInput());
            $world['login'] = Fixture::result(fn() => $world['auth']->login([
                'email' => 'root@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the login completed', fn(CTGTestState $state) => $state->getSubject()['login']['mfa_required'], CTGTestPredicates::isFalse())
    // ARBITRATION: the absence of EMAIL_VERIFICATION, not the emptiness of
    // the log. The login this pipeline performs is the account's first from
    // a device no active refresh token matches, so startSession dispatches
    // NEW_DEVICE_LOGIN — which CTGLoginTest and CTGSessionStartRenewalTest
    // both require, the latter explicitly for a user holding no tokens.
    ->assert('and no verification step was needed', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin with a wrong secret — rejected, INVALID_CREDENTIALS; no user is created and a failed attempt is recorded')
    ->stage('bootstrap with the wrong secret', function (CTGTestState $state) use ($baWorld, $baInput) {
            $world = $baWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->bootstrapAdmin(
                $baInput(['secret' => 'not-the-secret'])
            ));
            $world['failures'] = $world['login_attempts']->countFailuresSince('bootstrap', 0);
            return $world;
        })
    ->assert('rejected as INVALID_CREDENTIALS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ->assert('no user was created', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('root@example.com'), CTGTestPredicates::isNull())
    ->assert('and a failed attempt was recorded under the fixed identifier', fn(CTGTestState $state) => $state->getSubject()['failures'], CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin a second time with the correct secret — rejected, ADMIN_EXISTS; no second user is created')
    ->stage('bootstrap twice', function (CTGTestState $state) use ($baWorld, $baInput) {
            $world = $baWorld();
            $world['admin_ops']->bootstrapAdmin($baInput());
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->bootstrapAdmin(
                $baInput(['email' => 'second@example.com'])
            ));
            return $world;
        })
    ->assert('rejected as ADMIN_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ADMIN_EXISTS'))
    ->assert('and no second user was created', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('second@example.com'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin after the first administrator roles are changed to [] — succeeds again, because no user holds admin any more. This is the intended recovery path.')
    ->stage('bootstrap, strip the administrator roles, then bootstrap again', function (CTGTestState $state) use ($baWorld, $baInput) {
            $world = $baWorld();
            $first = $world['admin_ops']->bootstrapAdmin($baInput());
            $world['blocked_while_held'] = Fixture::type(fn() => $world['admin_ops']->bootstrapAdmin(
                $baInput(['email' => 'second@example.com'])
            ));
            $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(['sub' => $first['id']]),
                'user_id' => $first['id'], 'roles' => [],
            ]);
            $world['second'] = Fixture::result(fn() => $world['admin_ops']->bootstrapAdmin(
                $baInput(['email' => 'second@example.com'])
            ));
            return $world;
        })
    ->assert('it refused while somebody held admin', fn(CTGTestState $state) => $state->getSubject()['blocked_while_held'], CTGTestPredicates::equals('ADMIN_EXISTS'))
    ->assert('and succeeds once nobody does', fn(CTGTestState $state) => $state->getSubject()['second']['roles'], CTGTestPredicates::equals(['admin']))
    ->assert('with the new administrator really stored', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('second@example.com')['roles'], CTGTestPredicates::equals(['admin']))
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin with a wrong secret on an ALREADY bootstrapped system — rejected with INVALID_CREDENTIALS, not ADMIN_EXISTS: the secret is checked first, so ADMIN_EXISTS never leaks initialization state')
    ->stage('bootstrap, then present the wrong secret', function (CTGTestState $state) use ($baWorld, $baInput) {
            $world = $baWorld();
            $world['admin_ops']->bootstrapAdmin($baInput());
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->bootstrapAdmin(
                $baInput(['secret' => 'not-the-secret', 'email' => 'second@example.com'])
            ));
            return $world;
        })
    ->assert('rejected as INVALID_CREDENTIALS, not ADMIN_EXISTS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin with bootstrap_secret_hash null — rejected, INVALID_ARGUMENT')
    ->stage('bootstrap on an installation that never configured the secret', function (CTGTestState $state) use ($baInput) {
            $world = Fixture::adminWorld(['users' => [], 'config' => ['bootstrap_secret_hash' => null]]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->bootstrapAdmin($baInput()));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT — the operation is not configured', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and no user was created', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('root@example.com'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin with a password failing the policy — rejected with the policy error; no user is created')
    ->stage('bootstrap with a password below the minimum length', function (CTGTestState $state) use ($baWorld, $baInput) {
            $world = $baWorld();
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->bootstrapAdmin(
                $baInput(['password' => 'short'])
            ));
            return $world;
        })
    ->assert('rejected as PASSWORD_TOO_SHORT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PASSWORD_TOO_SHORT'))
    ->assert('and no user was created', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('root@example.com'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin with an address already in use — rejected, EMAIL_ALREADY_IN_USE')
    ->stage('bootstrap onto an address a non-administrator already holds', function (CTGTestState $state) use ($baWorld, $baInput) {
            $world = $baWorld([Fixture::userRecord(['email' => 'root@example.com'])]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->bootstrapAdmin($baInput()));
            return $world;
        })
    ->assert('rejected as EMAIL_ALREADY_IN_USE', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('EMAIL_ALREADY_IN_USE'))
    ->assert('and the existing user still holds no admin role', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('root@example.com')['roles'], CTGTestPredicates::equals(['user']))
    ;

return $pipelines;

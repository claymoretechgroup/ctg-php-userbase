<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — /admin/bootstrap.
//
// The design doc's Endpoint Layer conformance block names no bootstrap
// case; what is bound here is the endpoint table's own row (201 with the
// profile, unauthenticated, the setup secret as the credential), the
// ordinary parameter-failure shape for its required body parameters, and
// the ADMIN_EXISTS row of the Error-to-HTTP mapping reached through the
// endpoint. The operation's own nine cases live in
// CTGBootstrapAdminTest.
//
// All-fakes: CTGUserbaseFixture::world with bootstrap_secret_hash
// configured, fixed clock at 1000.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseAdminBootstrap;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// An empty deployment whose console secret is configured
$bsWorld = static fn(array $options = []): array => Fixture::world(array_merge([
    'config' => ['bootstrap_secret_hash' => Fixture::bootstrapSecretHash()],
], $options));

// :: ARRAY, ARRAY -> ARRAY
// POST /admin/bootstrap
$bsPost = static fn(array $world, array $options = []): array => Endpoints::serve(array_merge([
    'world'     => $world,
    'producers' => [[CTGUserbaseAdminBootstrap::class, 'POST']],
    'method'    => 'POST',
    'body'      => [
        'secret'   => Fixture::BOOTSTRAP_SECRET,
        'email'    => 'root@example.com',
        'password' => Fixture::PASSWORD,
    ],
], $options));


$pipelines[] = CTGTest::init('POST /admin/bootstrap with the console secret — 201, the envelope carries the profile, and no token was presented')
    ->stage('initialize an empty deployment', function (CTGTestState $state) use ($bsWorld, $bsPost) {
            $world = $bsWorld();
            return ['response' => $bsPost($world), 'world' => $world];
        })
    ->assert('the status is 201', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(201))
    ->assert('success is true', fn(CTGTestState $state) => Endpoints::success($state->getSubject()['response']), CTGTestPredicates::isTrue())
    ->assert('the envelope carries the administrator\'s profile', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['email'] ?? null, CTGTestPredicates::equals('root@example.com'))
    ->assert('holding the admin role', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()['response']) ?? [])['roles'] ?? null, CTGTestPredicates::equals(['admin']))
    ->assert('and no password hash', fn(CTGTestState $state) => array_key_exists('password_hash', Endpoints::result($state->getSubject()['response']) ?? []), CTGTestPredicates::isFalse())
    ->assert('the account was really written', fn(CTGTestState $state) => $state->getSubject()['world']['users']->calls('insert'), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('POST /admin/bootstrap with the secret missing — 400 { secret: "Required" }; the operation never runs')
    ->stage('post without the credential', function (CTGTestState $state) use ($bsWorld, $bsPost) {
            $world = $bsWorld();
            return ['response' => $bsPost($world, [
                'body' => ['email' => 'root@example.com', 'password' => Fixture::PASSWORD],
            ]), 'world' => $world];
        })
    ->assert('the status is 400', fn(CTGTestState $state) => $state->getSubject()['response']['status'], CTGTestPredicates::equals(400))
    ->assert('the result is the parameter-failure map', fn(CTGTestState $state) => Endpoints::result($state->getSubject()['response']), CTGTestPredicates::equals(['secret' => 'Required']))
    ->assert('and nothing was written', fn(CTGTestState $state) => $state->getSubject()['world']['users']->calls('insert'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('POST /admin/bootstrap on an already-initialized deployment — 409 "Already initialized"')
    ->stage('bootstrap twice', function (CTGTestState $state) use ($bsWorld, $bsPost) {
            $world = $bsWorld();
            $bsPost($world);
            return $bsPost($world, ['body' => [
                'secret'   => Fixture::BOOTSTRAP_SECRET,
                'email'    => 'second@example.com',
                'password' => Fixture::PASSWORD,
            ]]);
        })
    ->assert('the status is 409', fn(CTGTestState $state) => $state->getSubject()['status'], CTGTestPredicates::equals(409))
    ->assert('with type ADMIN_EXISTS', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['type'] ?? null, CTGTestPredicates::equals('ADMIN_EXISTS'))
    ->assert('and the generic message', fn(CTGTestState $state) => (Endpoints::result($state->getSubject()) ?? [])['message'] ?? null, CTGTestPredicates::equals('Already initialized'))
    ;

return $pipelines;

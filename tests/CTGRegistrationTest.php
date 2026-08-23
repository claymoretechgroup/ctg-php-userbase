<?php
declare(strict_types=1);

// Conformance: Registration.
//
// Design doc "Conformance Test Cases" -> "Registration". One pipeline per
// case, in doc order: the fresh registration, the group-enrolment
// refusal, the three collision branches, the credential-preservation
// rule, the indistinguishability of all four branches, and the three
// validation rejections.
//
// All-fakes: the shared world in CTGUserbaseFixture — fixed clock at
// 1000, deterministic scripted random, counting hasher, recording
// mailer, in-memory storages.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$rgInput = static function (array $overrides = []): array {
    return array_merge([
        'email'    => Fixture::EMAIL,
        'password' => Fixture::PASSWORD,
        'ip'       => '1.1.1.1',
    ], $overrides);
};

// A world holding one seeded user at the fixture address.
$rgHolder = static function (string $status): array {
    return Fixture::world(['users' => [
        Fixture::userRecord(['status' => $status, 'name' => 'Held', 'created_at' => 500]),
    ]]);
};

$pipelines[] = CTGTest::init('register({email: "New@Example.COM ", password: valid}) — verification_sent, a pending user under the normalized address with roles ["user"] and no groups, and one EMAIL_VERIFICATION')
    ->stage('register a fresh address', function (CTGTestState $state) use ($rgInput) {
            $world = Fixture::world();
            $world['result'] = $world['auth']->register($rgInput(['email' => 'New@Example.COM ']));
            return $world;
        })
    ->assert('the result is exactly {status: "verification_sent"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'verification_sent']))
    ->assert('a user exists under the normalized address', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com'), CTGTestPredicates::isNotNull())
    ->assert('its status is pending', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com')['status'], CTGTestPredicates::equals('pending'))
    ->assert('it holds the reserved self-service role and nothing else', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com')['roles'], CTGTestPredicates::equals(['user']))
    ->assert('it belongs to no group', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail('new@example.com')['group_ids'], CTGTestPredicates::equals([]))
    ->assert('the mailer recorded exactly one EMAIL_VERIFICATION', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION)), CTGTestPredicates::equals(1))
    ->assert('addressed to the normalized new address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION)[0]['recipient'], CTGTestPredicates::equals('new@example.com'))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION)[0]['data']), CTGTestPredicates::equals(['token', 'expires_at']))
    ->assert('and nothing else was dispatched', fn(CTGTestState $state) => Fixture::eventNames($state->getSubject()['mailer']), CTGTestPredicates::equals([Mailer::EMAIL_VERIFICATION]))
    ;

$pipelines[] = CTGTest::init('register({..., group_ids: [1]}) — INVALID_ARGUMENT, and no user is created. There is no input by which registration enrols anyone in anything.')
    ->stage('register with a group_ids input', function (CTGTestState $state) use ($rgInput) {
            $world = Fixture::world();
            $world['type'] = Fixture::type(fn() => $world['auth']->register($rgInput(['group_ids' => [1]])));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('no user was created', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail(Fixture::EMAIL), CTGTestPredicates::isNull())
    ->assert('nothing was inserted at all', fn(CTGTestState $state) => $state->getSubject()['users']->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('and no mail was dispatched', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('register with an address held by an active account — the identical result, no second record, nothing modified, one EMAIL_ALREADY_REGISTERED_NOTICE and no EMAIL_VERIFICATION')
    ->stage('register over an active holder', function (CTGTestState $state) use ($rgInput, $rgHolder) {
            $world = $rgHolder('active');
            $world['result'] = $world['auth']->register($rgInput());
            return $world;
        })
    ->assert('the result is identical to a fresh registration', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'verification_sent']))
    ->assert('no second user record was created', fn(CTGTestState $state) => $state->getSubject()['users']->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('no existing record was modified', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ->assert('the mailer recorded exactly one EMAIL_ALREADY_REGISTERED_NOTICE', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_ALREADY_REGISTERED_NOTICE)), CTGTestPredicates::equals(1))
    ->assert('addressed to the existing address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_ALREADY_REGISTERED_NOTICE)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_ALREADY_REGISTERED_NOTICE)[0]['data']), CTGTestPredicates::equals(['attempted_at', 'ip']))
    ->assert('and no EMAIL_VERIFICATION', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('register with an address held by a locked account — same as the active case: EMAIL_ALREADY_REGISTERED_NOTICE, nothing modified')
    ->stage('register over a locked holder', function (CTGTestState $state) use ($rgInput, $rgHolder) {
            $world = $rgHolder('locked');
            $world['result'] = $world['auth']->register($rgInput());
            return $world;
        })
    ->assert('the result is identical', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'verification_sent']))
    ->assert('the mailer recorded exactly one EMAIL_ALREADY_REGISTERED_NOTICE', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_ALREADY_REGISTERED_NOTICE)), CTGTestPredicates::equals(1))
    ->assert('and no EMAIL_VERIFICATION', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_VERIFICATION), CTGTestPredicates::equals([]))
    ->assert('nothing was modified', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ->assert('and no record was inserted', fn(CTGTestState $state) => $state->getSubject()['users']->calls('insert'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('register with an address held by a pending account — a new email_verify token is issued, the previously outstanding one no longer consumes, and the mailer recorded one EMAIL_VERIFICATION and no notice')
    ->stage('register twice over a pending holder', function (CTGTestState $state) use ($rgInput) {
            $world = Fixture::world();
            $world['auth']->register($rgInput());
            $first = Fixture::events($world['mailer'], Mailer::EMAIL_VERIFICATION)[0]['data']['token'];
            $world['result'] = $world['auth']->register($rgInput());
            $sent = Fixture::events($world['mailer'], Mailer::EMAIL_VERIFICATION);
            $world['first']  = $first;
            $world['second'] = $sent[count($sent) - 1]['data']['token'];
            return $world;
        })
    ->assert('the result is identical to a fresh registration', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'verification_sent']))
    ->assert('the resend issued a different token', fn(CTGTestState $state) => $state->getSubject()['first'] === $state->getSubject()['second'], CTGTestPredicates::isFalse())
    ->assert('the second registration dispatched EMAIL_VERIFICATION and no notice', fn(CTGTestState $state) => Fixture::eventNames($state->getSubject()['mailer']), CTGTestPredicates::equals([Mailer::EMAIL_VERIFICATION, Mailer::EMAIL_VERIFICATION]))
    ->assert('the outstanding first token no longer consumes', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->verifyEmail(['token' => $state->getSubject()['first']])), CTGTestPredicates::equals('VERIFICATION_TOKEN_INVALID'))
    ->assert('the second token does', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->verifyEmail(['token' => $state->getSubject()['second']])), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('register over a pending account with a different password — password_hash, name and created_at are unchanged. Re-registering never overwrites an existing account credential.')
    ->stage('re-register with different credentials', function (CTGTestState $state) use ($rgInput) {
            $world = Fixture::world(['users' => [
                Fixture::userRecord(['status' => 'pending', 'name' => 'Original', 'created_at' => 500]),
            ]]);
            $world['before'] = $world['users']->findById('u1');
            $world['auth']->register($rgInput(['password' => Fixture::NEW_PASSWORD, 'name' => 'Replacement']));
            $world['after'] = $world['users']->findById('u1');
            return $world;
        })
    ->assert('the stored password_hash is unchanged', fn(CTGTestState $state) => $state->getSubject()['after']['password_hash'] === $state->getSubject()['before']['password_hash'], CTGTestPredicates::isTrue())
    ->assert('the name is unchanged', fn(CTGTestState $state) => $state->getSubject()['after']['name'], CTGTestPredicates::equals('Original'))
    ->assert('created_at is unchanged', fn(CTGTestState $state) => $state->getSubject()['after']['created_at'], CTGTestPredicates::equals(500))
    ->assert('the supplied password was hashed and discarded — the parity rule, not a write', fn(CTGTestState $state) => $state->getSubject()['hasher']->calls('hash'), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('all four branches — fresh, pending resend, active collision, locked collision — are indistinguishable from the return value alone')
    ->stage('register once into each of the four branches', function (CTGTestState $state) use ($rgInput) {
            $fresh = Fixture::world();
            $results = ['fresh' => $fresh['auth']->register($rgInput())];

            $pending = Fixture::world(['users' => [Fixture::userRecord(['status' => 'pending'])]]);
            $results['pending'] = $pending['auth']->register($rgInput());

            $active = Fixture::world(['users' => [Fixture::userRecord(['status' => 'active'])]]);
            $results['active'] = $active['auth']->register($rgInput());

            $locked = Fixture::world(['users' => [Fixture::userRecord(['status' => 'locked'])]]);
            $results['locked'] = $locked['auth']->register($rgInput());

            return $results;
        })
    ->assert('all four returned the same shape and value', fn(CTGTestState $state) => array_values(array_unique(array_map(
            static fn(array $one): string => json_encode($one),
            $state->getSubject()
        ))), CTGTestPredicates::equals([json_encode(['status' => 'verification_sent'])]))
    ->assert('all four returned without error', fn(CTGTestState $state) => count($state->getSubject()), CTGTestPredicates::equals(4))
    ;

$pipelines[] = CTGTest::init('register with password "short" — PASSWORD_TOO_SHORT, and the user lookup either did not happen or had no observable effect')
    ->stage('register with a five-code-point password', function (CTGTestState $state) use ($rgInput) {
            $world = Fixture::world(['users' => [Fixture::userRecord(['status' => 'active'])]]);
            $world['type'] = Fixture::type(fn() => $world['auth']->register($rgInput(['password' => 'short'])));
            return $world;
        })
    ->assert('rejected as PASSWORD_TOO_SHORT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PASSWORD_TOO_SHORT'))
    ->assert('no user was inserted', fn(CTGTestState $state) => $state->getSubject()['users']->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('no user was modified', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ->assert('no mail was dispatched — the collision branch was never taken', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('register with a 257-character password — PASSWORD_TOO_LONG')
    ->assert('rejected as PASSWORD_TOO_LONG', fn(CTGTestState $state) => Fixture::type(function () use ($rgInput) {
            $world = Fixture::world();
            return $world['auth']->register($rgInput(['password' => str_repeat('a', 257)]));
        }), CTGTestPredicates::equals('PASSWORD_TOO_LONG'))
    ;

$pipelines[] = CTGTest::init('register({email: "not-an-email", ...}) — EMAIL_INVALID')
    ->stage('register a malformed address', function (CTGTestState $state) use ($rgInput) {
            $world = Fixture::world();
            $world['type'] = Fixture::type(fn() => $world['auth']->register($rgInput(['email' => 'not-an-email'])));
            return $world;
        })
    ->assert('rejected as EMAIL_INVALID', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('EMAIL_INVALID'))
    ->assert('no user was inserted', fn(CTGTestState $state) => $state->getSubject()['users']->calls('insert'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('register on each of the three non-fresh branches, counting the bound hasher invocations — hash was called EXACTLY ONCE on each, the same count the fresh branch produces. A branch that skipped the work would report zero.')
    ->stage('register once into each of the four branches, counting hashes', function (CTGTestState $state) use ($rgInput) {
            $fresh = Fixture::world();
            $fresh['auth']->register($rgInput());

            $pending = Fixture::world(['users' => [Fixture::userRecord(['status' => 'pending'])]]);
            $pending['auth']->register($rgInput());

            $active = Fixture::world(['users' => [Fixture::userRecord(['status' => 'active'])]]);
            $active['auth']->register($rgInput());

            $locked = Fixture::world(['users' => [Fixture::userRecord(['status' => 'locked'])]]);
            $locked['auth']->register($rgInput());

            return [
                'fresh'   => $fresh['hasher']->calls('hash'),
                'pending' => $pending['hasher']->calls('hash'),
                'active'  => $active['hasher']->calls('hash'),
                'locked'  => $locked['hasher']->calls('hash'),
            ];
        })
    ->assert('the fresh branch hashed once', fn(CTGTestState $state) => $state->getSubject()['fresh'], CTGTestPredicates::equals(1))
    ->assert('the pending resend branch hashed once', fn(CTGTestState $state) => $state->getSubject()['pending'], CTGTestPredicates::equals(1))
    ->assert('the active collision branch hashed once', fn(CTGTestState $state) => $state->getSubject()['active'], CTGTestPredicates::equals(1))
    ->assert('the locked collision branch hashed once', fn(CTGTestState $state) => $state->getSubject()['locked'], CTGTestPredicates::equals(1))
    ->assert('and every branch reports the identical count', fn(CTGTestState $state) => array_values(array_unique(array_values($state->getSubject()))), CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('register({..., name: <256 characters>}) — rejected, INVALID_ARGUMENT naming name, and no user is created; the same input at exactly 255 characters is accepted')
    ->stage('register at 256 and at 255 characters of name', function (CTGTestState $state) use ($rgInput) {
            $over  = Fixture::world();
            $error = Fixture::error(fn() => $over['auth']->register($rgInput(['name' => str_repeat('n', 256)])));

            $atLimit = Fixture::world();
            $atLimit['auth']->register($rgInput(['name' => str_repeat('n', 255)]));

            return [
                'error'    => $error,
                'inserted' => $over['users']->calls('insert'),
                'stored'   => $atLimit['users']->list(10, 0)[0]['name'] ?? null,
            ];
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('with a message naming the field', fn(CTGTestState $state) => str_contains((string) $state->getSubject()['error']?->msg, 'name'), CTGTestPredicates::isTrue())
    ->assert('and no record was inserted', fn(CTGTestState $state) => $state->getSubject()['inserted'], CTGTestPredicates::equals(0))
    ->assert('while exactly 255 characters is stored whole', fn(CTGTestState $state) => strlen((string) $state->getSubject()['stored']), CTGTestPredicates::equals(255))
    ;

return $pipelines;

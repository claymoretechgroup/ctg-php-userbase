<?php
declare(strict_types=1);

// Conformance: Attempt Delay.
//
// Design doc "Conformance Test Cases" -> "Attempt Delay", run at the
// documented defaults throughout: attempt_free_failures 3,
// attempt_retry_delay 900, attempt_window_seconds 3600.
//
// The whole policy is a function of the clock, so every pipeline moves
// the fixed clock explicitly and asserts retry_after to the second. The
// flat-wait case is the one that fails an exponential implementation,
// and the "credential is never examined" case is asserted the way the
// doc states it — by submitting the CORRECT password and still being
// rejected, and by the counting hasher recording no further verify.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$adDevice = ['ip' => '1.1.1.1', 'user_agent' => 'UA'];

$adInput = static function (array $overrides = []) use ($adDevice): array {
    return array_merge([
        'email'    => Fixture::EMAIL,
        'password' => Fixture::PASSWORD,
    ], $adDevice, $overrides);
};

$adWorld = static function (array $userOverrides = [], array $options = []): array {
    return Fixture::world(array_merge(
        ['users' => [Fixture::userRecord($userOverrides)]],
        $options
    ));
};

// N failed logins at the current clock value.
$adFail = static function (array $world, int $times, string $email = Fixture::EMAIL) use ($adInput): array {
    $types = [];
    for ($attempt = 0; $attempt < $times; $attempt++) {
        $types[] = Fixture::type(fn() => $world['auth']->login($adInput([
            'email' => $email, 'password' => 'wrongpasswordentirely',
        ])));
    }
    return $types;
};

$pipelines[] = CTGTest::init('First failed login — evaluated normally, rejected INVALID_CREDENTIALS, not TOO_MANY_ATTEMPTS')
    ->stage('fail once', function (CTGTestState $state) use ($adWorld, $adFail) {
            $world = $adWorld();
            $world['types'] = $adFail($world, 1);
            return $world;
        })
    ->assert('the first failure is evaluated', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::equals(['INVALID_CREDENTIALS']))
    ->assert('the credential was examined', fn(CTGTestState $state) => $state->getSubject()['hasher']->verifyCalls(), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('Second and third failed logins — likewise evaluated; the third failure is still free')
    ->stage('fail three times', function (CTGTestState $state) use ($adWorld, $adFail) {
            $world = $adWorld();
            $world['types'] = $adFail($world, 3);
            return $world;
        })
    ->assert('all three were evaluated', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::equals(['INVALID_CREDENTIALS', 'INVALID_CREDENTIALS', 'INVALID_CREDENTIALS']))
    ->assert('the credential was examined three times', fn(CTGTestState $state) => $state->getSubject()['hasher']->verifyCalls(), CTGTestPredicates::equals(3))
    ->assert('three failures are on record', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->countFailuresSince(Fixture::EMAIL, 0), CTGTestPredicates::equals(3))
    ;

$pipelines[] = CTGTest::init('Fourth attempt at T + 100 — TOO_MANY_ATTEMPTS with retry_after 800, and the credential is never examined: the CORRECT password is rejected too and the hasher records no further verify')
    ->stage('three failures, then a correct password 100 seconds later', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $world = $adWorld();
            $adFail($world, 3);
            $world['verifyCallsBefore'] = $world['hasher']->verifyCalls();
            $world['clock']->set(Fixture::NOW + 100);
            $world['error'] = Fixture::error(fn() => $world['auth']->login($adInput()));
            return $world;
        })
    ->assert('rejected as TOO_MANY_ATTEMPTS', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('TOO_MANY_ATTEMPTS'))
    ->assert('details.retry_after is 800', fn(CTGTestState $state) => $state->getSubject()['error']?->data['retry_after'], CTGTestPredicates::equals(800))
    ->assert('the correct password did not help — the credential was never examined', fn(CTGTestState $state) => $state->getSubject()['hasher']->verifyCalls() === $state->getSubject()['verifyCallsBefore'], CTGTestPredicates::isTrue())
    ->assert('and no session was minted', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('Fourth attempt with the correct password at T + 900 — evaluated, and succeeds')
    ->stage('three failures, then a correct password exactly one delay later', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $world = $adWorld();
            $adFail($world, 3);
            $world['clock']->set(Fixture::NOW + 900);
            $world['type'] = Fixture::type(fn() => $world['auth']->login($adInput()));
            return $world;
        })
    ->assert('the attempt is evaluated and succeeds', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('one second earlier it would still be delayed', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $world = $adWorld();
            $adFail($world, 3);
            $world['clock']->set(Fixture::NOW + 899);
            return Fixture::type(fn() => $world['auth']->login($adInput()));
        }, CTGTestPredicates::equals('TOO_MANY_ATTEMPTS'))
    ;

$pipelines[] = CTGTest::init('Fourth attempt with a wrong password at T + 900 — evaluated, INVALID_CREDENTIALS; a fifth at T + 901 is TOO_MANY_ATTEMPTS with retry_after 899, because the fourth failure restarted the wait')
    ->stage('fail four times across the delay, then attempt again one second later', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $world = $adWorld();
            $adFail($world, 3);
            $world['clock']->set(Fixture::NOW + 900);
            $world['fourth'] = $adFail($world, 1)[0];
            $world['clock']->set(Fixture::NOW + 901);
            $world['error'] = Fixture::error(fn() => $world['auth']->login($adInput()));
            return $world;
        })
    ->assert('the fourth attempt was evaluated', fn(CTGTestState $state) => $state->getSubject()['fourth'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ->assert('the fifth is TOO_MANY_ATTEMPTS', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('TOO_MANY_ATTEMPTS'))
    ->assert('retry_after is 899 — measured from the fourth failure, not the third', fn(CTGTestState $state) => $state->getSubject()['error']?->data['retry_after'], CTGTestPredicates::equals(899))
    ;

$pipelines[] = CTGTest::init('The wait is flat, not progressive: after 4, 5, 10 and 40 consecutive failures the required wait is 900 seconds in every case')
    ->stage('measure the wait after each of the four failure counts', function (CTGTestState $state) use ($adWorld, $adInput) {
            $waits = [];
            foreach ([4, 5, 10, 40] as $count) {
                $world = $adWorld();
                for ($attempt = 0; $attempt < $count; $attempt++) {
                    // Each failure is evaluated by moving past the delay
                    // first, so the count really is `count` consecutive
                    // failures rather than one failure and n rejections.
                    $world['clock']->set(Fixture::NOW + ($attempt * 900));
                    Fixture::type(fn() => $world['auth']->login($adInput(['password' => 'wrongpasswordentirely'])));
                }
                $error = Fixture::error(fn() => $world['auth']->login($adInput()));
                $waits[$count] = $error?->data['retry_after'];
            }
            return $waits;
        })
    ->assert('every one of the four waits is 900 seconds', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::equals([4 => 900, 5 => 900, 10 => 900, 40 => 900]))
    ->assert('there is no doubling anywhere in the series', fn(CTGTestState $state) => count(array_unique($state->getSubject())), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('A successful login resets the counter: after three failures and one success, the next failure is free again and the one after it is evaluated')
    ->stage('three failures, a success, then two more failures', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $world = $adWorld();
            $adFail($world, 3);
            $world['clock']->set(Fixture::NOW + 900);
            $world['success'] = Fixture::type(fn() => $world['auth']->login($adInput()));
            // ARBITRATION: one second past the success. countFailuresSince
            // skips every attempt whose created_at is <= the last success —
            // "more recent than the identifier's last success" — so a
            // failure recorded in the same second as the success is not a
            // failure since it, and the counter would read 0.
            $world['clock']->set(Fixture::NOW + 901);
            $world['after']   = $adFail($world, 2);
            return $world;
        })
    ->assert('the success went through', fn(CTGTestState $state) => $state->getSubject()['success'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('the two following failures were both evaluated', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals(['INVALID_CREDENTIALS', 'INVALID_CREDENTIALS']))
    ->assert('only failures since the success are counted', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->countFailuresSince(Fixture::EMAIL, 0), CTGTestPredicates::equals(2))
    ;

$pipelines[] = CTGTest::init('A completed resetPassword likewise resets the counter for that account')
    ->stage('take a reset link, fail three times, reset, then fail again', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $world = $adWorld();
            $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
            $token = Fixture::events($world['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']['token'];
            $adFail($world, 3);
            $world['reset'] = Fixture::type(fn() => $world['auth']->resetPassword([
                'token' => $token, 'new_password' => Fixture::NEW_PASSWORD, 'ip' => '1.1.1.1',
            ]));
            $world['after'] = $adFail($world, 1)[0];
            return $world;
        })
    ->assert('the reset completed', fn(CTGTestState $state) => $state->getSubject()['reset'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('the next failure is evaluated rather than throttled', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ;

$pipelines[] = CTGTest::init('Failures older than attempt_window_seconds are not counted: three failures at T, then an attempt at T + 3601 — evaluated, not throttled')
    ->stage('three failures, then an attempt past the window', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $world = $adWorld();
            $adFail($world, 3);
            $world['clock']->set(Fixture::NOW + 3601);
            $world['type'] = Fixture::type(fn() => $world['auth']->login($adInput(['password' => 'wrongpasswordentirely'])));
            return $world;
        })
    ->assert('the attempt is evaluated', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ->assert('the credential was examined a fourth time', fn(CTGTestState $state) => $state->getSubject()['hasher']->verifyCalls(), CTGTestPredicates::equals(4))
    ;

$pipelines[] = CTGTest::init('A hundred consecutive failures — the account status is still active; no automatic lock occurs')
    ->stage('fail a hundred times, each past the delay so each is evaluated', function (CTGTestState $state) use ($adWorld, $adInput) {
            $world = $adWorld();
            for ($attempt = 0; $attempt < 100; $attempt++) {
                $world['clock']->set(Fixture::NOW + ($attempt * 900));
                Fixture::type(fn() => $world['auth']->login($adInput(['password' => 'wrongpasswordentirely'])));
            }
            return $world;
        })
    ->assert('the status is still active', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('active'))
    ->assert('the account record was never written', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ->assert('and the correct password still works once the wait has elapsed', function (CTGTestState $state) use ($adInput) {
            $state->getSubject()['clock']->advance(900);
            return Fixture::type(fn() => $state->getSubject()['auth']->login($adInput()));
        }, CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('refresh after twenty failed logins for the same account — succeeds; refresh is never throttled')
    ->stage('log in, fail twenty times, then refresh', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $world = $adWorld();
            $session = $world['auth']->login($adInput());
            // ARBITRATION: one second past the success, for the reason
            // given in the reset-the-counter pipeline above — failures
            // recorded in the same second as a success are not counted.
            $world['clock']->advance(1);
            $adFail($world, 20);
            $world['type'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $session['state']['refresh_token'],
                'ip' => '1.1.1.1', 'user_agent' => 'UA',
            ]));
            return $world;
        })
    ->assert('the refresh succeeds', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('login itself is still throttled at that moment', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->login([
            'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => '1.1.1.1', 'user_agent' => 'UA',
        ])), CTGTestPredicates::equals('TOO_MANY_ATTEMPTS'))
    ;

$pipelines[] = CTGTest::init('verifyMFA and forgotPassword apply the identical policy, keyed by user id and normalized email respectively')
    ->stage('exhaust the free failures on each keying', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            // verifyMFA — keyed by claims.sub
            $mfaWorld = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
            $challenge = $mfaWorld['auth']->login($adInput());
            for ($attempt = 0; $attempt < 3; $attempt++) {
                Fixture::type(fn() => $mfaWorld['auth']->verifyMFA([
                    'mfa_token' => $challenge['mfa_token'], 'code' => Fixture::wrongCode(),
                    'ip' => '1.1.1.1', 'user_agent' => 'UA',
                ]));
            }
            $mfaError = Fixture::error(fn() => $mfaWorld['auth']->verifyMFA([
                'mfa_token' => $challenge['mfa_token'], 'code' => Fixture::codeAt(),
                'ip' => '1.1.1.1', 'user_agent' => 'UA',
            ]));

            // forgotPassword — keyed by the normalized email
            $forgotWorld = $adWorld();
            $adFail($forgotWorld, 3);
            $forgotError = Fixture::error(fn() => $forgotWorld['auth']->forgotPassword([
                'email' => ' USER@Example.com ', 'ip' => '1.1.1.1',
            ]));

            return [
                'mfa' => $mfaError, 'forgot' => $forgotError,
                'mfaAttempts' => $mfaWorld['login_attempts'], 'mailer' => $forgotWorld['mailer'],
            ];
        })
    ->assert('verifyMFA is throttled on the fourth attempt', fn(CTGTestState $state) => $state->getSubject()['mfa']?->type, CTGTestPredicates::equals('TOO_MANY_ATTEMPTS'))
    ->assert('its failures were keyed by the user id', fn(CTGTestState $state) => $state->getSubject()['mfaAttempts']->countFailuresSince('u1', 0), CTGTestPredicates::equals(3))
    ->assert('forgotPassword is throttled on the fourth attempt', fn(CTGTestState $state) => $state->getSubject()['forgot']?->type, CTGTestPredicates::equals('TOO_MANY_ATTEMPTS'))
    ->assert('the throttled forgotPassword dispatched nothing', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ->assert('both carry retry_after', fn(CTGTestState $state) => [
            $state->getSubject()['mfa']?->data['retry_after'],
            $state->getSubject()['forgot']?->data['retry_after'],
        ], CTGTestPredicates::equals([900, 900]))
    ;

$pipelines[] = CTGTest::init('resetPassword is never delayed. After twenty failed logins, a resetPassword with a valid token and a valid second factor succeeds immediately; no TOO_MANY_ATTEMPTS is raised on that path under any attempt history.')
    ->stage('take a reset link, fail twenty logins, then reset with a valid TOTP code', function (CTGTestState $state) use ($adFail, $adInput) {
            $world = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
            $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
            $token = Fixture::events($world['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']['token'];
            $adFail($world, 20);
            $world['type'] = Fixture::type(fn() => $world['auth']->resetPassword([
                'token' => $token, 'new_password' => Fixture::NEW_PASSWORD,
                'code' => Fixture::codeAt(), 'ip' => '1.1.1.1',
            ]));
            return $world;
        })
    ->assert('the reset succeeds immediately', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('the password really changed', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['password_hash'], CTGTestPredicates::equals('hash:' . Fixture::NEW_PASSWORD))
    ;

$pipelines[] = CTGTest::init('Throttling for a non-existent email address behaves identically to throttling for a real one — the rejection is not an existence oracle')
    ->stage('exhaust the free failures against a real and an unheld address', function (CTGTestState $state) use ($adWorld, $adFail, $adInput) {
            $realWorld = $adWorld();
            $adFail($realWorld, 3);
            $realWorld['clock']->set(Fixture::NOW + 100);
            $real = Fixture::error(fn() => $realWorld['auth']->login($adInput()));

            $unheldWorld = $adWorld();
            $adFail($unheldWorld, 3, 'nobody@example.com');
            $unheldWorld['clock']->set(Fixture::NOW + 100);
            $unheld = Fixture::error(fn() => $unheldWorld['auth']->login($adInput(['email' => 'nobody@example.com'])));

            return ['real' => $real, 'unheld' => $unheld];
        })
    ->assert('both are TOO_MANY_ATTEMPTS', fn(CTGTestState $state) => [$state->getSubject()['real']?->type, $state->getSubject()['unheld']?->type], CTGTestPredicates::equals(['TOO_MANY_ATTEMPTS', 'TOO_MANY_ATTEMPTS']))
    ->assert('with the identical retry_after', fn(CTGTestState $state) => $state->getSubject()['real']?->data === $state->getSubject()['unheld']?->data, CTGTestPredicates::isTrue())
    ->assert('and the identical message', fn(CTGTestState $state) => $state->getSubject()['real']?->msg === $state->getSubject()['unheld']?->msg, CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('bootstrapAdmin applies the policy under the fixed identifier "bootstrap": after three failed secret attempts, the fourth inside the delay window is TOO_MANY_ATTEMPTS without the secret being compared')
    ->stage('fail the setup secret three times, then present the correct one', function (CTGTestState $state) {
            $world = Fixture::world(['config' => [
                'bootstrap_secret_hash' => Fixture::bootstrapSecretHash(),
            ]]);
            $admin = Fixture::adminOps($world);
            $types = [];
            for ($attempt = 0; $attempt < 3; $attempt++) {
                $types[] = Fixture::type(fn() => $admin->bootstrapAdmin([
                    'secret' => 'wrong-secret', 'email' => 'root@example.com',
                    'password' => Fixture::PASSWORD, 'ip' => '1.1.1.1',
                ]));
            }
            $world['types'] = $types;
            $world['error'] = Fixture::error(fn() => $admin->bootstrapAdmin([
                'secret' => Fixture::BOOTSTRAP_SECRET, 'email' => 'root@example.com',
                'password' => Fixture::PASSWORD, 'ip' => '1.1.1.1',
            ]));
            return $world;
        })
    ->assert('the three wrong secrets were evaluated', fn(CTGTestState $state) => $state->getSubject()['types'], CTGTestPredicates::equals(['INVALID_CREDENTIALS', 'INVALID_CREDENTIALS', 'INVALID_CREDENTIALS']))
    ->assert('the failures were keyed under the literal identifier "bootstrap"', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->countFailuresSince('bootstrap', 0), CTGTestPredicates::equals(3))
    ->assert('the fourth attempt is TOO_MANY_ATTEMPTS', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('TOO_MANY_ATTEMPTS'))
    ->assert('the CORRECT secret bought nothing — it was never compared', fn(CTGTestState $state) => $state->getSubject()['users']->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('retry_after is the full delay', fn(CTGTestState $state) => $state->getSubject()['error']?->data['retry_after'], CTGTestPredicates::equals(900))
    ;

return $pipelines;

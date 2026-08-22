<?php
declare(strict_types=1);

// Conformance: Email Verification.
//
// Design doc "Conformance Test Cases" -> "Email Verification". Three
// cases: the verification itself, the second presentation, and the
// locked account. The token is obtained the way a user obtains it — off
// the EMAIL_VERIFICATION dispatch that `register` produced — so nothing
// here reaches into token storage to manufacture one.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// A world with one pending user and the live email_verify token that was
// mailed to them.
$evRegistered = static function (): array {
    $world = Fixture::world();
    $world['auth']->register([
        'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => '1.1.1.1',
    ]);
    $world['token'] = Fixture::events($world['mailer'], Mailer::EMAIL_VERIFICATION)[0]['data']['token'];
    $world['user']  = $world['users']->findByEmail(Fixture::EMAIL);
    return $world;
};

$pipelines[] = CTGTest::init('verifyEmail({token}) for a pending user — status becomes active, email_verified_at equals now, and the profile is returned')
    ->stage('register, then verify', function (CTGTestState $state) use ($evRegistered) {
            $world = $evRegistered();
            $world['result'] = $world['auth']->verifyEmail(['token' => $world['token']]);
            return $world;
        })
    ->assert('the stored status is now active', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail(Fixture::EMAIL)['status'], CTGTestPredicates::equals('active'))
    ->assert('email_verified_at equals the clock', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail(Fixture::EMAIL)['email_verified_at'], CTGTestPredicates::equals(Fixture::NOW))
    ->assert('the return is the profile shape', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['id', 'email', 'name', 'roles', 'group_ids', 'totp_enabled', 'email_verified']))
    ->assert('it carries no password_hash', fn(CTGTestState $state) => array_key_exists('password_hash', $state->getSubject()['result']), CTGTestPredicates::isFalse())
    ->assert('and it is the verified user', fn(CTGTestState $state) => $state->getSubject()['result']['email'], CTGTestPredicates::equals(Fixture::EMAIL))
    ;

$pipelines[] = CTGTest::init('verifyEmail({token}) again — rejected, VERIFICATION_TOKEN_INVALID')
    ->stage('verify twice with the same token', function (CTGTestState $state) use ($evRegistered) {
            $world = $evRegistered();
            $world['auth']->verifyEmail(['token' => $world['token']]);
            $world['type'] = Fixture::type(fn() => $world['auth']->verifyEmail(['token' => $world['token']]));
            return $world;
        })
    ->assert('the second presentation is VERIFICATION_TOKEN_INVALID', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('VERIFICATION_TOKEN_INVALID'))
    ->assert('the account stays active — it is not re-activated and not disturbed', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail(Fixture::EMAIL)['status'], CTGTestPredicates::equals('active'))
    ;

$pipelines[] = CTGTest::init('verifyEmail for a user whose status is locked — rejected, ACCOUNT_LOCKED')
    ->stage('lock the account between mint and presentation', function (CTGTestState $state) use ($evRegistered) {
            $world = $evRegistered();
            $world['users']->update($world['user']['id'], ['status' => 'locked']);
            $world['type'] = Fixture::type(fn() => $world['auth']->verifyEmail(['token' => $world['token']]));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the status is untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findByEmail(Fixture::EMAIL)['status'], CTGTestPredicates::equals('locked'))
    ;

return $pipelines;

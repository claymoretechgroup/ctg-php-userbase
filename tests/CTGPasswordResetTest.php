<?php
declare(strict_types=1);

// Conformance: Password Forgot and Reset.
//
// Design doc "Conformance Test Cases" -> "Password Forgot and Reset".
// The section's spine is one rule — an UNEVALUATED submission is free,
// an EVALUATED one is final — so every case that touches it asserts the
// token's fate the way a user would discover it: by presenting the same
// token again and seeing whether it still works.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// A world holding one user, plus the live reset token that was mailed.
$prRequested = static function (array $userRecord): array {
    $world = Fixture::world(['users' => [$userRecord]]);
    $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
    $sent = Fixture::events($world['mailer'], Mailer::PASSWORD_RESET_LINK);
    $world['token'] = $sent === [] ? '' : $sent[0]['data']['token'];
    return $world;
};

$prReset = static function (array $world, array $extra = []): array {
    return $world['auth']->resetPassword(array_merge([
        'token' => $world['token'], 'new_password' => Fixture::NEW_PASSWORD, 'ip' => '1.1.1.1',
    ], $extra));
};

// ── forgotPassword ─────────────────────────────────────────────

$pipelines[] = CTGTest::init('forgotPassword for an existing active account — {status: "reset_sent"} and the mailer recorded PASSWORD_RESET_LINK')
    ->stage('request a reset', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $world['result'] = $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
            return $world;
        })
    ->assert('the result is exactly {status: "reset_sent"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'reset_sent']))
    ->assert('exactly one PASSWORD_RESET_LINK was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_RESET_LINK)), CTGTestPredicates::equals(1))
    ->assert('addressed to the account address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']), CTGTestPredicates::equals(['token', 'expires_at', 'mfa_required']))
    ->assert('mfa_required is false for a non-MFA account', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']['mfa_required'], CTGTestPredicates::isFalse())
    ->assert('and expires_at is now + the password_reset ttl', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']['expires_at'], CTGTestPredicates::equals(Fixture::NOW + 1800))
    ;

$pipelines[] = CTGTest::init('forgotPassword for an address with no account — the identical {status: "reset_sent"} and the mailer recorded nothing')
    ->stage('request a reset for an unheld address', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $world['result'] = $world['auth']->forgotPassword(['email' => 'nobody@example.com', 'ip' => '1.1.1.1']);
            return $world;
        })
    ->assert('the result is identical', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'reset_sent']))
    ->assert('the mailer recorded nothing', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('forgotPassword for a locked account — the identical result and the mailer recorded nothing')
    ->stage('request a reset for a locked account', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord(['status' => 'locked'])]]);
            $world['result'] = $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
            return $world;
        })
    ->assert('the result is identical', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'reset_sent']))
    ->assert('the mailer recorded nothing', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ->assert('and an unrecognized stored status declines to mail for the same reason', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord(['status' => 'quarantined'])]]);
            $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
            return $world['mailer']->sent();
        }, CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('forgotPassword("not-an-email") — the identical result; no EMAIL_INVALID is raised')
    ->stage('request a reset for a malformed address', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $world['type'] = Fixture::type(fn() => $world['auth']->forgotPassword(['email' => 'not-an-email', 'ip' => '1.1.1.1']));
            $world['result'] = Fixture::result(fn() => $world['auth']->forgotPassword(['email' => 'not-an-email', 'ip' => '1.1.1.1']));
            return $world;
        })
    ->assert('no error was raised', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the result is identical', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'reset_sent']))
    ->assert('the mailer recorded nothing', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('A second forgotPassword for the same account — the first token no longer consumes; only the second does')
    ->stage('request twice', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
            $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
            $sent = Fixture::events($world['mailer'], Mailer::PASSWORD_RESET_LINK);
            $world['first']  = $sent[0]['data']['token'];
            $world['second'] = $sent[1]['data']['token'];
            return $world;
        })
    ->assert('two distinct tokens were mailed', fn(CTGTestState $state) => $state->getSubject()['first'] === $state->getSubject()['second'], CTGTestPredicates::isFalse())
    ->assert('the first no longer consumes', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->resetPassword([
            'token' => $state->getSubject()['first'], 'new_password' => Fixture::NEW_PASSWORD, 'ip' => '1.1.1.1',
        ])), CTGTestPredicates::equals('RESET_TOKEN_USED'))
    ->assert('and the second does', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->resetPassword([
            'token' => $state->getSubject()['second'], 'new_password' => Fixture::NEW_PASSWORD, 'ip' => '1.1.1.1',
        ])), CTGTestPredicates::equals('NO_THROW'))
    ;

// ── resetPassword, the non-MFA path ────────────────────────────

$pipelines[] = CTGTest::init('resetPassword with a valid token for a non-MFA user — the password is updated, every refresh token for the user is revoked, and the mailer recorded PASSWORD_RESET_COMPLETED')
    ->stage('open two sessions, then reset', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            $world['token_lifecycle']->issueRefreshToken('u1', ['ip' => '1.1.1.1', 'user_agent' => 'UA']);
            $world['token_lifecycle']->issueRefreshToken('u1', ['ip' => '2.2.2.2', 'user_agent' => 'Other']);
            $world['result'] = $prReset($world);
            return $world;
        })
    ->assert('the result is exactly {status: "password_reset"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'password_reset']))
    ->assert('the password hash is the new one', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['password_hash'], CTGTestPredicates::equals('hash:' . Fixture::NEW_PASSWORD))
    ->assert('every session is revoked, with no exception', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ->assert('exactly one PASSWORD_RESET_COMPLETED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_RESET_COMPLETED)), CTGTestPredicates::equals(1))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::PASSWORD_RESET_COMPLETED)[0]['data']), CTGTestPredicates::equals(['completed_at']))
    ;

$pipelines[] = CTGTest::init('resetPassword with the same token again — rejected, RESET_TOKEN_USED')
    ->stage('reset twice', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            $prReset($world);
            $world['type'] = Fixture::type(fn() => $prReset($world));
            return $world;
        })
    ->assert('the second presentation is RESET_TOKEN_USED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('RESET_TOKEN_USED'))
    ;

$pipelines[] = CTGTest::init('resetPassword with an expired token — rejected, RESET_TOKEN_EXPIRED')
    ->stage('let the token age out', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            $world['clock']->set(Fixture::NOW + 1800);
            $world['type'] = Fixture::type(fn() => $prReset($world));
            return $world;
        })
    ->assert('rejected as RESET_TOKEN_EXPIRED at exactly expires_at — the comparison is <=', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('RESET_TOKEN_EXPIRED'))
    ->assert('one second earlier it still resets', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            $world['clock']->set(Fixture::NOW + 1799);
            return Fixture::type(fn() => $prReset($world));
        }, CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('resetPassword for a non-MFA user — the submission is always evaluated, so the token is consumed whatever the outcome; a second presentation is rejected with RESET_TOKEN_USED')
    ->stage('reset once, then present the token again', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            $world['first'] = Fixture::type(fn() => $prReset($world));
            $world['second'] = Fixture::type(fn() => $prReset($world));
            return $world;
        })
    ->assert('the first presentation was evaluated', fn(CTGTestState $state) => $state->getSubject()['first'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and the token is spent', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals('RESET_TOKEN_USED'))
    ;

// ── resetPassword, the second-factor split ─────────────────────

$pipelines[] = CTGTest::init('Unevaluated submission does not consume: a totp_enabled user with no code and no recovery_code — MFA_REQUIRED, used_at still null, and submitting the same token again with a valid code succeeds')
    ->stage('submit with no second factor, then with a valid one', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::mfaUserRecord());
            $world['type'] = Fixture::type(fn() => $prReset($world));
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', $world['token']));
            $world['retry'] = Fixture::type(fn() => $prReset($world, ['code' => Fixture::codeAt()]));
            return $world;
        })
    ->assert('rejected as MFA_REQUIRED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('MFA_REQUIRED'))
    ->assert('the token used_at is still null', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::isNull())
    ->assert('and the user keeps their emailed link — the same token then succeeds', fn(CTGTestState $state) => $state->getSubject()['retry'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('resetPassword for a totp_enabled user with BOTH code and recovery_code — INVALID_ARGUMENT, and likewise the token is not consumed and remains usable')
    ->stage('submit two factors, then one', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::mfaUserRecord());
            $generated = $world['recovery']->generate();
            $world['recovery_codes']->replaceAllForUser('u1', $generated['hashes']);
            $world['type'] = Fixture::type(fn() => $prReset($world, [
                'code' => Fixture::codeAt(), 'recovery_code' => $generated['codes'][0],
            ]));
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', $world['token']));
            $world['retry'] = Fixture::type(fn() => $prReset($world, ['code' => Fixture::codeAt()]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the token used_at is still null', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::isNull())
    ->assert('and the token remains usable', fn(CTGTestState $state) => $state->getSubject()['retry'], CTGTestPredicates::equals('NO_THROW'))
    ->assert('and no recovery code was spent', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(10))
    ;

$pipelines[] = CTGTest::init('Evaluated submission always consumes: a totp_enabled user with a WRONG code — TOTP_CODE_INVALID, used_at is set, and the same token with the correct code is rejected with RESET_TOKEN_USED')
    ->stage('spend the one guess on a wrong code', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::mfaUserRecord());
            $world['type'] = Fixture::type(fn() => $prReset($world, ['code' => Fixture::wrongCode()]));
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', $world['token']));
            $world['retry'] = Fixture::type(fn() => $prReset($world, ['code' => Fixture::codeAt()]));
            return $world;
        })
    ->assert('rejected as TOTP_CODE_INVALID', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ->assert('the token used_at is set', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::equals(Fixture::NOW))
    ->assert('and the correct code afterwards buys nothing — one evaluated guess per emailed token', fn(CTGTestState $state) => $state->getSubject()['retry'], CTGTestPredicates::equals('RESET_TOKEN_USED'))
    ->assert('the password was not changed', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['password_hash'], CTGTestPredicates::equals('hash:' . Fixture::PASSWORD))
    ;

$pipelines[] = CTGTest::init('Same, with an invalid recovery code — RECOVERY_CODE_INVALID, the token is consumed, and reuse is rejected with RESET_TOKEN_USED')
    ->stage('spend the one guess on an unknown recovery code', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::mfaUserRecord());
            $generated = $world['recovery']->generate();
            $world['recovery_codes']->replaceAllForUser('u1', $generated['hashes']);
            $world['type'] = Fixture::type(fn() => $prReset($world, ['recovery_code' => 'ZZZZ-ZZZZ-ZZZZ']));
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', $world['token']));
            $world['retry'] = Fixture::type(fn() => $prReset($world, ['recovery_code' => $generated['codes'][0]]));
            return $world;
        })
    ->assert('rejected as RECOVERY_CODE_INVALID', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('RECOVERY_CODE_INVALID'))
    ->assert('the token is consumed', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::equals(Fixture::NOW))
    ->assert('and reuse is RESET_TOKEN_USED', fn(CTGTestState $state) => $state->getSubject()['retry'], CTGTestPredicates::equals('RESET_TOKEN_USED'))
    ;

$pipelines[] = CTGTest::init('Same, with a replayed TOTP code — TOTP_CODE_REPLAYED, the token consumed')
    ->stage('submit a code for a step the account has already accepted', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::mfaUserRecord(['totp_last_step' => Fixture::stepFor(Fixture::NOW)]));
            $world['type'] = Fixture::type(fn() => $prReset($world, ['code' => Fixture::codeAt()]));
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', $world['token']));
            return $world;
        })
    ->assert('rejected as TOTP_CODE_REPLAYED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_CODE_REPLAYED'))
    ->assert('and the token is consumed all the same', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::equals(Fixture::NOW))
    ;

$pipelines[] = CTGTest::init('resetPassword for a totp_enabled user with a valid code — succeeds, token consumed')
    ->stage('reset with a valid TOTP code', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::mfaUserRecord());
            $world['result'] = $prReset($world, ['code' => Fixture::codeAt()]);
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', $world['token']));
            return $world;
        })
    ->assert('the reset completed', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'password_reset']))
    ->assert('the token is consumed', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::equals(Fixture::NOW))
    ->assert('and no RECOVERY_CODE_USED was dispatched on the TOTP branch', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('resetPassword for a totp_enabled user with a valid recovery code — succeeds and the mailer recorded RECOVERY_CODE_USED')
    ->stage('reset with a valid recovery code', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::mfaUserRecord());
            $generated = $world['recovery']->generate();
            $world['recovery_codes']->replaceAllForUser('u1', $generated['hashes']);
            $world['result'] = $prReset($world, ['recovery_code' => $generated['codes'][0]]);
            return $world;
        })
    ->assert('the reset completed', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'password_reset']))
    ->assert('exactly one RECOVERY_CODE_USED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)), CTGTestPredicates::equals(1))
    ->assert('remaining is the count of unused codes', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['data']['remaining'], CTGTestPredicates::equals(9))
    ;

// ── The remaining rejections ───────────────────────────────────

$pipelines[] = CTGTest::init('resetPassword with a password failing the policy — rejected with the policy error, and the token is NOT consumed and remains usable')
    ->stage('submit a too-short new password, then a valid one', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            $world['type'] = Fixture::type(fn() => $prReset($world, ['new_password' => 'short']));
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', $world['token']));
            $world['retry'] = Fixture::type(fn() => $prReset($world));
            return $world;
        })
    ->assert('rejected with the policy error', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('PASSWORD_TOO_SHORT'))
    ->assert('the token is not consumed — the policy is checked before the token is resolved', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::isNull())
    ->assert('and it remains usable', fn(CTGTestState $state) => $state->getSubject()['retry'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('resetPassword for a locked user — rejected, ACCOUNT_LOCKED, and the token is not consumed')
    ->stage('lock the account between the request and the reset', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            $world['users']->update('u1', ['status' => 'locked']);
            $world['type'] = Fixture::type(fn() => $prReset($world));
            $world['record'] = $world['one_time_tokens']->findByHash('password_reset', hash('sha256', $world['token']));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the token is not consumed', fn(CTGTestState $state) => $state->getSubject()['record']['used_at'], CTGTestPredicates::isNull())
    ->assert('and an unrecognized stored status is treated exactly as locked', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            $world['users']->update('u1', ['status' => 'quarantined']);
            return Fixture::type(fn() => $prReset($world));
        }, CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ;

$pipelines[] = CTGTest::init('resetPassword for a pending user — the status becomes active')
    ->stage('reset a never-verified account', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord(['status' => 'pending', 'email_verified_at' => null]));
            $world['result'] = $prReset($world);
            return $world;
        })
    ->assert('the reset completed', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'password_reset']))
    ->assert('the status is now active', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('active'))
    ->assert('and email_verified_at was filled in — completing a reset proves control of the address', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email_verified_at'], CTGTestPredicates::equals(Fixture::NOW))
    ;

$pipelines[] = CTGTest::init('resetPassword resets the attempt counter for that account')
    ->stage('fail three logins, reset, then attempt again', function (CTGTestState $state) use ($prRequested, $prReset) {
            $world = $prRequested(Fixture::userRecord());
            for ($attempt = 0; $attempt < 3; $attempt++) {
                Fixture::type(fn() => $world['auth']->login([
                    'email' => Fixture::EMAIL, 'password' => 'wrongpasswordentirely',
                    'ip' => '1.1.1.1', 'user_agent' => 'UA',
                ]));
            }
            $world['failuresBefore'] = $world['login_attempts']->countFailuresSince(Fixture::EMAIL, 0);
            $prReset($world);
            $world['failuresAfter'] = $world['login_attempts']->countFailuresSince(Fixture::EMAIL, 0);
            return $world;
        })
    ->assert('three failures were on record beforehand', fn(CTGTestState $state) => $state->getSubject()['failuresBefore'], CTGTestPredicates::equals(3))
    ->assert('none are counted afterwards', fn(CTGTestState $state) => $state->getSubject()['failuresAfter'], CTGTestPredicates::equals(0))
    ->assert('and the next login with the new password is evaluated rather than throttled', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->login([
            'email' => Fixture::EMAIL, 'password' => Fixture::NEW_PASSWORD, 'ip' => '1.1.1.1', 'user_agent' => 'UA',
        ])), CTGTestPredicates::equals('NO_THROW'))
    ;

return $pipelines;

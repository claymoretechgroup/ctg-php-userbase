<?php
declare(strict_types=1);

// Conformance: Status — Unknown Stored Value.
//
// Design doc "Conformance Test Cases" -> "Status — Unknown Stored
// Value". Every flow that reads a status must fail CLOSED on a value it
// does not recognize, write nothing, and revert with no repair step
// once the stored value is corrected.
//
// The unrecognized value is put in place by writing it through the
// storage double directly — no operation will write it, which is
// exactly what the section's last case asserts.
//
// All-fakes: CTGUserbaseFixture::adminWorld and ::world.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// The number of user writes taken so far, for the "nothing was written"
// assertions that have to exclude the setup
$usWrites = static fn(array $world): int => count($world['users']->modifiedIds());

$pipelines[] = CTGTest::init('Storage double returns a user whose stored status is "suspended". login with the CORRECT password — rejected, ACCOUNT_LOCKED, identical in type and message to a genuinely locked account.')
    ->stage('log in against an unrecognized status, and against a genuinely locked one', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [
                Fixture::userRecord(['id' => 'u1', 'email' => 'unknown@example.com', 'status' => 'suspended']),
                Fixture::userRecord(['id' => 'u2', 'email' => 'locked@example.com', 'status' => 'locked']),
            ]]);
            $world['unknown'] = Fixture::error(fn() => $world['auth']->login([
                'email' => 'unknown@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['locked'] = Fixture::error(fn() => $world['auth']->login([
                'email' => 'locked@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the unrecognized status is ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['unknown']->type, CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('so is the genuinely locked account', fn(CTGTestState $state) => $state->getSubject()['locked']->type, CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and the two messages are identical', fn(CTGTestState $state) => $state->getSubject()['unknown']->msg === $state->getSubject()['locked']->msg, CTGTestPredicates::isTrue())
    ->assert('as are their details', fn(CTGTestState $state) => json_encode($state->getSubject()['unknown']->data) === json_encode($state->getSubject()['locked']->data), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('After that rejection, the stored status is still exactly "suspended" — no write of any kind occurred')
    ->stage('log in against the unrecognized status and count the writes', function (CTGTestState $state) use ($usWrites) {
            $world = Fixture::world(['users' => [
                Fixture::userRecord(['status' => 'suspended']),
            ]]);
            $before = $usWrites($world);
            $world['type'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['writes'] = $usWrites($world) - $before;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the stored status is still exactly what it was', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('suspended'))
    ->assert('and update was never called', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('With the stored value then corrected to "active", the same login succeeds — the behavior reverts with no repair step')
    ->stage('reject, correct the stored value, and log in again', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [
                Fixture::userRecord(['status' => 'suspended']),
            ]]);
            $world['before'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            $world['users']->update('u1', ['status' => 'active']);
            $world['after'] = Fixture::type(fn() => $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]));
            return $world;
        })
    ->assert('the login was refused before', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('and succeeds after, with no repair step', fn(CTGTestState $state) => $state->getSubject()['after'], CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('adminUpdateUser({ actor, user_id, status: "suspended" }) — rejected, INVALID_ARGUMENT. The library refuses to WRITE what it will not recognize on read.')
    ->stage('try to write the unrecognized status through the administration surface', function (CTGTestState $state) {
            $world = Fixture::adminWorld(['users' => [Fixture::userRecord()]]);
            $world['type'] = Fixture::type(fn() => $world['admin_ops']->adminUpdateUser([
                'actor' => Fixture::admin(), 'user_id' => 'u1', 'status' => 'suspended',
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('and the stored status is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('active'))
    ;

$pipelines[] = CTGTest::init('refresh against the unrecognized status — rejected, ACCOUNT_LOCKED, and the freshly minted successor is revoked')
    ->stage('log in while active, corrupt the status, then refresh', function (CTGTestState $state) use ($usWrites) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['users']->update('u1', ['status' => 'suspended']);
            $before  = $usWrites($world);
            $revoked = $world['refresh_tokens']->calls('revoke');
            $world['type'] = Fixture::type(fn() => $world['auth']->refresh([
                'refresh_token' => $login['state']['refresh_token'], 'ip' => null,
            ]));
            $world['writes']   = $usWrites($world) - $before;
            $world['revokes']  = $world['refresh_tokens']->calls('revoke') - $revoked;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the freshly minted successor was revoked', fn(CTGTestState $state) => $state->getSubject()['revokes'], CTGTestPredicates::greaterThan(0))
    ->assert('the stored status is untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('suspended'))
    ->assert('and no user write occurred', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('verifyMFA against the unrecognized status — rejected, ACCOUNT_LOCKED')
    ->stage('challenge while active, corrupt the status, then submit the correct code', function (CTGTestState $state) use ($usWrites) {
            $world = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
            $login = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $world['users']->update('u1', ['status' => 'suspended']);
            $before = $usWrites($world);
            $world['type'] = Fixture::type(fn() => $world['auth']->verifyMFA([
                'mfa_token' => $login['mfa_token'], 'code' => Fixture::codeAt(), 'ip' => null,
            ]));
            $world['writes'] = $usWrites($world) - $before;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the stored status is untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('suspended'))
    ->assert('and no user write occurred', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('verifyEmail with a valid, unconsumed verification token against the unrecognized status — rejected, ACCOUNT_LOCKED; the account is NOT activated, and the stored status is still "suspended"')
    ->stage('register, corrupt the status, then present the verification token', function (CTGTestState $state) use ($usWrites) {
            $world = Fixture::world(['users' => []]);
            $world['auth']->register([
                'email' => 'joined@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $token = Fixture::events($world['mailer'], Mailer::EMAIL_VERIFICATION)[0]['data']['token'];
            $id    = $world['users']->findByEmail('joined@example.com')['id'];
            $world['users']->update($id, ['status' => 'suspended']);
            $world['id']    = $id;
            $before = $usWrites($world);
            $world['type']  = Fixture::type(fn() => $world['auth']->verifyEmail(['token' => $token]));
            $world['writes'] = $usWrites($world) - $before;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the account was not activated', fn(CTGTestState $state) => $state->getSubject()['users']->findById($state->getSubject()['id'])['status'], CTGTestPredicates::equals('suspended'))
    ->assert('the address was not marked verified', fn(CTGTestState $state) => $state->getSubject()['users']->findById($state->getSubject()['id'])['email_verified_at'], CTGTestPredicates::isNull())
    ->assert('and no user write occurred', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('resetPassword with a valid reset token and a valid second factor against the unrecognized status — rejected, ACCOUNT_LOCKED; the password hash is unchanged')
    ->stage('take a reset token while active, corrupt the status, then reset', function (CTGTestState $state) use ($usWrites) {
            $world = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
            $world['recovery_codes']->replaceAllForUser('u1', [hash('sha256', 'RECOVERYCODE1')]);
            $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => null]);
            $token = Fixture::events($world['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']['token'];
            $world['hash_before'] = $world['users']->findById('u1')['password_hash'];
            $world['users']->update('u1', ['status' => 'suspended']);
            $before = $usWrites($world);
            $world['type'] = Fixture::type(fn() => $world['auth']->resetPassword([
                'token' => $token, 'new_password' => Fixture::NEW_PASSWORD,
                'code' => Fixture::codeAt(), 'ip' => null,
            ]));
            $world['writes'] = $usWrites($world) - $before;
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the password hash is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['password_hash'] === $state->getSubject()['hash_before'], CTGTestPredicates::isTrue())
    ->assert('the stored status is untouched', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('suspended'))
    ->assert('and no user write occurred', fn(CTGTestState $state) => $state->getSubject()['writes'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('forgotPassword against the unrecognized status — returns the ordinary { status: "reset_sent" } and the mailer recorded nothing, exactly as for a locked account')
    ->stage('ask for a reset for an unrecognized status and for a locked account', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [
                Fixture::userRecord(['id' => 'u1', 'email' => 'unknown@example.com', 'status' => 'suspended']),
                Fixture::userRecord(['id' => 'u2', 'email' => 'locked@example.com', 'status' => 'locked']),
            ]]);
            $world['unknown'] = $world['auth']->forgotPassword(['email' => 'unknown@example.com', 'ip' => null]);
            $world['locked']  = $world['auth']->forgotPassword(['email' => 'locked@example.com', 'ip' => null]);
            return $world;
        })
    ->assert('the response is the ordinary one', fn(CTGTestState $state) => $state->getSubject()['unknown'], CTGTestPredicates::equals(['status' => 'reset_sent']))
    ->assert('byte-identical to the locked-account response', fn(CTGTestState $state) => json_encode($state->getSubject()['unknown']) === json_encode($state->getSubject()['locked']), CTGTestPredicates::isTrue())
    ->assert('and the mailer recorded nothing at all', fn(CTGTestState $state) => Fixture::eventNames($state->getSubject()['mailer']), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('In every one of the five, correcting the stored value to "active" makes the same call succeed, with no repair step')
    ->stage('run refresh, verifyMFA, verifyEmail, resetPassword and forgotPassword with the value corrected', function (CTGTestState $state) {
            $outcomes = [];

            // refresh
            $refreshWorld = Fixture::world(['users' => [Fixture::userRecord()]]);
            $login = $refreshWorld['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $refreshWorld['users']->update('u1', ['status' => 'suspended']);
            $outcomes['refresh_suspended'] = Fixture::type(fn() => $refreshWorld['auth']->refresh([
                'refresh_token' => $login['state']['refresh_token'], 'ip' => null,
            ]));
            $refreshWorld['users']->update('u1', ['status' => 'active']);
            $second = $refreshWorld['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $outcomes['refresh_active'] = Fixture::type(fn() => $refreshWorld['auth']->refresh([
                'refresh_token' => $second['state']['refresh_token'], 'ip' => null,
            ]));

            // verifyMFA
            $mfaWorld = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
            $mfaLogin = $mfaWorld['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $mfaWorld['users']->update('u1', ['status' => 'suspended']);
            $outcomes['verifyMFA_suspended'] = Fixture::type(fn() => $mfaWorld['auth']->verifyMFA([
                'mfa_token' => $mfaLogin['mfa_token'], 'code' => Fixture::codeAt(), 'ip' => null,
            ]));
            $mfaWorld['users']->update('u1', ['status' => 'active']);
            $mfaLoginAgain = $mfaWorld['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $mfaWorld['clock']->advance(30);
            $outcomes['verifyMFA_active'] = Fixture::type(fn() => $mfaWorld['auth']->verifyMFA([
                'mfa_token' => $mfaLoginAgain['mfa_token'],
                'code' => Fixture::codeAt(Fixture::NOW + 30), 'ip' => null,
            ]));

            // verifyEmail
            $verifyWorld = Fixture::world(['users' => []]);
            $verifyWorld['auth']->register([
                'email' => 'joined@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $verifyToken = Fixture::events($verifyWorld['mailer'], Mailer::EMAIL_VERIFICATION)[0]['data']['token'];
            $verifyId = $verifyWorld['users']->findByEmail('joined@example.com')['id'];
            $verifyWorld['users']->update($verifyId, ['status' => 'suspended']);
            $outcomes['verifyEmail_suspended'] = Fixture::type(fn() => $verifyWorld['auth']->verifyEmail(['token' => $verifyToken]));
            // A fresh world for the corrected half, so the outcome
            // cannot depend on whether the refused call consumed the
            // token — which is a question the doc does not answer and
            // this case is not about.
            $verifyOk = Fixture::world(['users' => []]);
            $verifyOk['auth']->register([
                'email' => 'joined@example.com', 'password' => Fixture::PASSWORD, 'ip' => null,
            ]);
            $verifyOkToken = Fixture::events($verifyOk['mailer'], Mailer::EMAIL_VERIFICATION)[0]['data']['token'];
            $outcomes['verifyEmail_active'] = Fixture::type(fn() => $verifyOk['auth']->verifyEmail(['token' => $verifyOkToken]));

            // resetPassword
            $resetWorld = Fixture::world(['users' => [Fixture::userRecord()]]);
            $resetWorld['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => null]);
            $resetToken = Fixture::events($resetWorld['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']['token'];
            $resetWorld['users']->update('u1', ['status' => 'suspended']);
            $outcomes['resetPassword_suspended'] = Fixture::type(fn() => $resetWorld['auth']->resetPassword([
                'token' => $resetToken, 'new_password' => Fixture::NEW_PASSWORD, 'ip' => null,
            ]));
            $resetWorld['users']->update('u1', ['status' => 'active']);
            $resetWorld['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => null]);
            $resetTokens = Fixture::events($resetWorld['mailer'], Mailer::PASSWORD_RESET_LINK);
            $freshReset  = $resetTokens[count($resetTokens) - 1]['data']['token'];
            $outcomes['resetPassword_active'] = Fixture::type(fn() => $resetWorld['auth']->resetPassword([
                'token' => $freshReset, 'new_password' => Fixture::NEW_PASSWORD, 'ip' => null,
            ]));

            // forgotPassword — the outward response never changes, so
            // the observable is whether the mail goes out
            $forgotWorld = Fixture::world(['users' => [Fixture::userRecord(['status' => 'suspended'])]]);
            $forgotWorld['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => null]);
            $outcomes['forgotPassword_suspended_mails'] = count(Fixture::events($forgotWorld['mailer'], Mailer::PASSWORD_RESET_LINK));
            $forgotWorld['users']->update('u1', ['status' => 'active']);
            $forgotWorld['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => null]);
            $outcomes['forgotPassword_active_mails'] = count(Fixture::events($forgotWorld['mailer'], Mailer::PASSWORD_RESET_LINK));

            return ['outcomes' => $outcomes];
        })
    ->assert('all five were ACCOUNT_LOCKED, or silent, while the value was unrecognized', fn(CTGTestState $state) => [
            $state->getSubject()['outcomes']['refresh_suspended'],
            $state->getSubject()['outcomes']['verifyMFA_suspended'],
            $state->getSubject()['outcomes']['verifyEmail_suspended'],
            $state->getSubject()['outcomes']['resetPassword_suspended'],
            $state->getSubject()['outcomes']['forgotPassword_suspended_mails'],
        ], CTGTestPredicates::equals(['ACCOUNT_LOCKED', 'ACCOUNT_LOCKED', 'ACCOUNT_LOCKED', 'ACCOUNT_LOCKED', 0]))
    ->assert('and all five succeed once the stored value is corrected', fn(CTGTestState $state) => [
            $state->getSubject()['outcomes']['refresh_active'],
            $state->getSubject()['outcomes']['verifyMFA_active'],
            $state->getSubject()['outcomes']['verifyEmail_active'],
            $state->getSubject()['outcomes']['resetPassword_active'],
            $state->getSubject()['outcomes']['forgotPassword_active_mails'],
        ], CTGTestPredicates::equals(['NO_THROW', 'NO_THROW', 'NO_THROW', 'NO_THROW', 1]))
    ;

return $pipelines;

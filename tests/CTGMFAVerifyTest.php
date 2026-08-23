<?php
declare(strict_types=1);

// Conformance: MFA Verify.
//
// Design doc "Conformance Test Cases" -> "MFA Verify". The challenge
// token is always obtained the way a caller obtains it — off a `login`
// that returned the mfa_required branch — so the JTI under test is the
// one the login actually opened.
//
// TOTP codes are derived test-side by RFC 4226 dynamic truncation
// (CTGUserbaseFixture::totpCode), the same technique batch 1 used and
// proved against the RFC 6238 Appendix B vectors. Nothing here asks the
// service under test for the code it is about to be given.
//
// NOTE on the five-wrong-codes case: the attempt delay applies to
//      verifyMFA and would throttle the fourth submission before the JTI
//      counter could reach five, so the clock is advanced past
//      attempt_retry_delay between submissions. The case is about the
//      JTI cap, and this is the only way both policies can be observed
//      in one run. See DECISIONS "## Tests".
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$mvDevice = ['ip' => '1.1.1.1', 'user_agent' => 'UA'];

// A world holding one MFA-enabled user, plus the live challenge the
// login handed back and the challenge token claims.
$mvChallenged = static function (array $userOverrides = []) use ($mvDevice): array {
    $world = Fixture::world(['users' => [Fixture::mfaUserRecord($userOverrides)]]);
    $world['login'] = $world['auth']->login(array_merge([
        'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD,
    ], $mvDevice));
    $world['claims'] = $world['jwt']->verify($world['login']['mfa_token'], 'mfa_pending');
    return $world;
};

// A verifyMFA submission over the world's challenge.
$mvSubmit = static function (array $world, array $factor) use ($mvDevice): array {
    return $world['auth']->verifyMFA(array_merge([
        'mfa_token' => $world['login']['mfa_token'],
    ], $factor, $mvDevice));
};

$pipelines[] = CTGTest::init('Valid mfa_token plus a valid TOTP code — a full session, totp_last_step updated, the JTI consumed, and a successful attempt recorded')
    ->stage('complete the challenge', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $world['result'] = $mvSubmit($world, ['code' => Fixture::codeAt()]);
            return $world;
        })
    ->assert('the result is the Authenticated shape and carries no mfa_required', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['user', 'state']))
    ->assert('the access token is full scope', fn(CTGTestState $state) => $state->getSubject()['jwt']->verify($state->getSubject()['result']['state']['access_token'])['scope'], CTGTestPredicates::equals('full'))
    ->assert('a refresh chain was started', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(1))
    ->assert('totp_last_step is the matched step', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_last_step'], CTGTestPredicates::equals(Fixture::stepFor(Fixture::NOW)))
    ->assert('the JTI is consumed', fn(CTGTestState $state) => $state->getSubject()['used_jtis']->find($state->getSubject()['claims']['jti'])['consumed_at'], CTGTestPredicates::isNotNull())
    ->assert('no failure is on record for the user', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->countFailuresSince('u1', 0), CTGTestPredicates::equals(0))
    ->assert('and a successful attempt was recorded', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->lastAttemptAt('u1'), CTGTestPredicates::equals(Fixture::NOW))
    ;

$pipelines[] = CTGTest::init('The same mfa_token presented again with a fresh valid code — rejected, MFA_TOKEN_CONSUMED')
    ->stage('complete the challenge, then present it again a step later', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $mvSubmit($world, ['code' => Fixture::codeAt()]);
            $world['clock']->set(Fixture::NOW + 30);
            $world['type'] = Fixture::type(fn() => $mvSubmit($world, ['code' => Fixture::codeAt(Fixture::NOW + 30)]));
            return $world;
        })
    ->assert('rejected as MFA_TOKEN_CONSUMED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('MFA_TOKEN_CONSUMED'))
    ->assert('no second chain was started', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('A full-scope access token presented as mfa_token — rejected, TOKEN_SCOPE_INVALID')
    ->stage('log a non-MFA user in and present its access token as the challenge', function (CTGTestState $state) use ($mvDevice) {
            $world = Fixture::world(['users' => [Fixture::userRecord()]]);
            $session = $world['auth']->login(array_merge([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD,
            ], $mvDevice));
            $world['type'] = Fixture::type(fn() => $world['auth']->verifyMFA(array_merge([
                'mfa_token' => $session['state']['access_token'], 'code' => Fixture::codeAt(),
            ], $mvDevice)));
            return $world;
        })
    ->assert('rejected as TOKEN_SCOPE_INVALID', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOKEN_SCOPE_INVALID'))
    ;

$pipelines[] = CTGTest::init('Expired mfa_token — rejected, TOKEN_EXPIRED')
    ->stage('let the challenge age past its ttl and the leeway', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $world['clock']->set(Fixture::NOW + 300 + 30 + 1);
            $world['type'] = Fixture::type(fn() => $mvSubmit($world, ['code' => Fixture::codeAt(Fixture::NOW + 331)]));
            return $world;
        })
    ->assert('rejected as TOKEN_EXPIRED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOKEN_EXPIRED'))
    ->assert('and one second earlier it was still inside the leeway', function (CTGTestState $state) use ($mvSubmit) {
            $state->getSubject()['clock']->set(Fixture::NOW + 330);
            return Fixture::type(fn() => $mvSubmit($state->getSubject(), ['code' => Fixture::codeAt(Fixture::NOW + 330)]));
        }, CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('Valid mfa_token, wrong code — rejected, TOTP_CODE_INVALID; the JTI failure count is 1 and the token is still usable')
    ->stage('submit one wrong code, then the right one', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $world['type'] = Fixture::type(fn() => $mvSubmit($world, ['code' => Fixture::wrongCode()]));
            $world['failureCount'] = $world['used_jtis']->find($world['claims']['jti'])['failure_count'];
            return $world;
        })
    ->assert('rejected as TOTP_CODE_INVALID', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ->assert('the JTI failure count is 1', fn(CTGTestState $state) => $state->getSubject()['failureCount'], CTGTestPredicates::equals(1))
    ->assert('the JTI is not consumed', fn(CTGTestState $state) => $state->getSubject()['used_jtis']->find($state->getSubject()['claims']['jti'])['consumed_at'], CTGTestPredicates::isNull())
    ->assert('and the token is still usable', fn(CTGTestState $state) => Fixture::type(fn() => $mvSubmit($state->getSubject(), ['code' => Fixture::codeAt()])), CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('Valid mfa_token, five wrong codes — the fifth is rejected with MFA_ATTEMPTS_EXCEEDED, and a sixth attempt with the correct code is rejected with MFA_TOKEN_CONSUMED')
    ->stage('submit five wrong codes at one clock value, with the attempt delay configured out of the way', function (CTGTestState $state) use ($mvSubmit) {
            // ARBITRATION: this pipeline used to advance the clock past
            // attempt_retry_delay between submissions, which put every
            // submission after the first outside the challenge token's own
            // life (mfa_pending_ttl 300 + leeway 30) and made it
            // TOKEN_EXPIRED at verifyMFA step 2. The attempt policy is
            // configured out of the way instead, so the clock can stand
            // still and the JTI cap is the only thing being observed.
            // attempt_free_failures is 6, not 5: the SIXTH submission has
            // to pass checkAttempt too in order to reach the JTI check
            // this case asserts, and five failures are on record by then.
            $world = Fixture::world([
                'users'  => [Fixture::mfaUserRecord()],
                'config' => ['attempt_free_failures' => 6],
            ]);
            $world['login']  = $world['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD,
                'ip' => '1.1.1.1', 'user_agent' => 'UA',
            ]);
            $world['claims'] = $world['jwt']->verify($world['login']['mfa_token'], 'mfa_pending');

            $types = [];
            for ($attempt = 0; $attempt < 5; $attempt++) {
                $types[] = Fixture::type(fn() => $mvSubmit($world, ['code' => Fixture::wrongCode()]));
            }
            $world['types'] = $types;
            $world['sixth'] = Fixture::type(fn() => $mvSubmit($world, ['code' => Fixture::codeAt()]));
            return $world;
        })
    ->assert('the first four are code failures', fn(CTGTestState $state) => array_slice($state->getSubject()['types'], 0, 4), CTGTestPredicates::equals(['TOTP_CODE_INVALID', 'TOTP_CODE_INVALID', 'TOTP_CODE_INVALID', 'TOTP_CODE_INVALID']))
    ->assert('the fifth is MFA_ATTEMPTS_EXCEEDED', fn(CTGTestState $state) => $state->getSubject()['types'][4], CTGTestPredicates::equals('MFA_ATTEMPTS_EXCEEDED'))
    ->assert('the JTI was consumed by the cap', fn(CTGTestState $state) => $state->getSubject()['used_jtis']->find($state->getSubject()['claims']['jti'])['consumed_at'], CTGTestPredicates::isNotNull())
    ->assert('and the sixth attempt with the CORRECT code is MFA_TOKEN_CONSUMED', fn(CTGTestState $state) => $state->getSubject()['sixth'], CTGTestPredicates::equals('MFA_TOKEN_CONSUMED'))
    ;

$pipelines[] = CTGTest::init('Valid mfa_token plus a valid recovery code — a full session, and the mailer recorded RECOVERY_CODE_USED with remaining equal to the count of unused codes')
    ->stage('issue ten recovery codes, then spend one completing the challenge', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $generated = $world['recovery']->generate();
            $world['recovery_codes']->replaceAllForUser('u1', $generated['hashes']);
            $world['result'] = $mvSubmit($world, ['recovery_code' => $generated['codes'][0]]);
            return $world;
        })
    ->assert('a full session came back', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['user', 'state']))
    ->assert('exactly one RECOVERY_CODE_USED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)), CTGTestPredicates::equals(1))
    ->assert('addressed to the account address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['data']), CTGTestPredicates::equals(['used_at', 'remaining']))
    ->assert('remaining equals the count of unused codes', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['data']['remaining'] === $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::isTrue())
    ->assert('which is nine of the ten issued', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['data']['remaining'], CTGTestPredicates::equals(9))
    ;

$pipelines[] = CTGTest::init('Both code and recovery_code supplied — rejected, INVALID_ARGUMENT')
    ->stage('submit two factors at once', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $generated = $world['recovery']->generate();
            $world['recovery_codes']->replaceAllForUser('u1', $generated['hashes']);
            $world['type'] = Fixture::type(fn() => $mvSubmit($world, [
                'code' => Fixture::codeAt(), 'recovery_code' => $generated['codes'][0],
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the JTI was neither consumed nor charged a failure', fn(CTGTestState $state) => [
            $state->getSubject()['used_jtis']->find($state->getSubject()['claims']['jti'])['consumed_at'],
            $state->getSubject()['used_jtis']->find($state->getSubject()['claims']['jti'])['failure_count'],
        ], CTGTestPredicates::equals([null, 0]))
    ->assert('and no recovery code was spent', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(10))
    ;

$pipelines[] = CTGTest::init('Neither code nor recovery_code supplied — rejected, INVALID_ARGUMENT')
    ->stage('submit no factor at all', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $world['type'] = Fixture::type(fn() => $mvSubmit($world, []));
            return $world;
        })
    ->assert('rejected as INVALID_ARGUMENT', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_ARGUMENT'))
    ->assert('the JTI was neither consumed nor charged a failure', fn(CTGTestState $state) => [
            $state->getSubject()['used_jtis']->find($state->getSubject()['claims']['jti'])['consumed_at'],
            $state->getSubject()['used_jtis']->find($state->getSubject()['claims']['jti'])['failure_count'],
        ], CTGTestPredicates::equals([null, 0]))
    ;

$pipelines[] = CTGTest::init('Valid mfa_token for a user whose TOTP was disabled in the meantime — rejected, TOTP_NOT_ENABLED')
    ->stage('disable TOTP between the challenge and the submission', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $world['users']->update('u1', ['totp_enabled' => false, 'totp_secret_enc' => null]);
            $world['type'] = Fixture::type(fn() => $mvSubmit($world, ['code' => Fixture::codeAt()]));
            return $world;
        })
    ->assert('rejected as TOTP_NOT_ENABLED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_NOT_ENABLED'))
    ->assert('no session was started', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('Valid mfa_token for a user who has since been locked — rejected, ACCOUNT_LOCKED')
    ->stage('lock the account between the challenge and the submission', function (CTGTestState $state) use ($mvChallenged, $mvSubmit) {
            $world = $mvChallenged();
            $world['users']->update('u1', ['status' => 'locked']);
            $world['type'] = Fixture::type(fn() => $mvSubmit($world, ['code' => Fixture::codeAt()]));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('no session was started', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(0))
    ;

return $pipelines;

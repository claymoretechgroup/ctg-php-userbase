<?php
declare(strict_types=1);

// Conformance: Email Change.
//
// Design doc "Conformance Test Cases" -> "Email Change". The three-step
// flow — request, confirm, revert — plus the recovery-code matrix the
// doc states here and asks to be asserted as a matrix: four verifying
// flows by two factor types, four events.
//
// Address routing is the load-bearing part of this section: the verify
// mail goes to the NEW address, the notice to the PREVIOUS one, and the
// reverted notice to the restored one. Every mail assertion here names
// the recipient.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$ecNew = 'moved@example.com';

// A world holding one user; MFA-enabled when asked for.
$ecWorld = static function (bool $mfa = false, array $extraUsers = []): array {
    $record = $mfa ? Fixture::mfaUserRecord() : Fixture::userRecord();
    return Fixture::world(['users' => array_merge([$record], $extraUsers)]);
};

// Ten stored recovery codes, and the plaintexts.
$ecCodes = static function (array $world): array {
    $generated = $world['recovery']->generate();
    $world['recovery_codes']->replaceAllForUser('u1', $generated['hashes']);
    return $generated['codes'];
};

// A world that has already staged a change to $ecNew, with the
// EMAIL_CHANGE_VERIFY token on it.
$ecStaged = static function (bool $mfa = false, array $extraUsers = []) use ($ecWorld, $ecNew, $ecCodes): array {
    $world = $ecWorld($mfa, $extraUsers);
    $factor = [];
    if ($mfa) {
        $factor = ['code' => Fixture::codeAt()];
    }
    $world['auth']->requestEmailChange(array_merge([
        'actor' => Fixture::actor(), 'new_email' => $ecNew, 'password' => Fixture::PASSWORD,
    ], $factor));
    $world['token'] = Fixture::events($world['mailer'], Mailer::EMAIL_CHANGE_VERIFY)[0]['data']['token'];
    return $world;
};

// ── requestEmailChange ─────────────────────────────────────────

$pipelines[] = CTGTest::init('requestEmailChange with the correct password on a non-MFA account — pending_email is set and the mailer recorded EMAIL_CHANGE_VERIFY addressed to the NEW address')
    ->stage('stage a change', function (CTGTestState $state) use ($ecWorld, $ecNew) {
            $world = $ecWorld();
            $world['result'] = $world['auth']->requestEmailChange([
                'actor' => Fixture::actor(), 'new_email' => $ecNew, 'password' => Fixture::PASSWORD,
            ]);
            return $world;
        })
    ->assert('the result is exactly {status: "verification_sent"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'verification_sent']))
    ->assert('pending_email is set', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::equals($ecNew))
    ->assert('the live email is untouched until confirmation', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('exactly one EMAIL_CHANGE_VERIFY was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_VERIFY)), CTGTestPredicates::equals(1))
    ->assert('addressed to the NEW address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_VERIFY)[0]['recipient'], CTGTestPredicates::equals($ecNew))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_VERIFY)[0]['data']), CTGTestPredicates::equals(['token', 'expires_at']))
    ;

$pipelines[] = CTGTest::init('The same, on an MFA-enabled account with no code — rejected, MFA_REQUIRED')
    ->stage('stage a change with no second factor', function (CTGTestState $state) use ($ecWorld, $ecNew) {
            $world = $ecWorld(true);
            $world['type'] = Fixture::type(fn() => $world['auth']->requestEmailChange([
                'actor' => Fixture::actor(), 'new_email' => $ecNew, 'password' => Fixture::PASSWORD,
            ]));
            return $world;
        })
    ->assert('rejected as MFA_REQUIRED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('MFA_REQUIRED'))
    ->assert('nothing was staged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::isNull())
    ->assert('and nothing was mailed', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The same, with a valid code — succeeds')
    ->stage('stage a change with a valid TOTP code', function (CTGTestState $state) use ($ecWorld, $ecNew) {
            $world = $ecWorld(true);
            $world['result'] = $world['auth']->requestEmailChange([
                'actor' => Fixture::actor(), 'new_email' => $ecNew,
                'password' => Fixture::PASSWORD, 'code' => Fixture::codeAt(),
            ]);
            return $world;
        })
    ->assert('the result is exactly {status: "verification_sent"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'verification_sent']))
    ->assert('pending_email is set', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::equals($ecNew))
    ;

$pipelines[] = CTGTest::init('With the wrong password — rejected, INVALID_CREDENTIALS')
    ->stage('stage a change with a wrong password', function (CTGTestState $state) use ($ecWorld, $ecNew) {
            $world = $ecWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->requestEmailChange([
                'actor' => Fixture::actor(), 'new_email' => $ecNew, 'password' => 'wrongpasswordentirely',
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_CREDENTIALS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ->assert('nothing was staged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('With an address already held by another user — rejected, EMAIL_ALREADY_IN_USE')
    ->stage('stage a change to an address somebody else holds', function (CTGTestState $state) use ($ecWorld, $ecNew) {
            $world = $ecWorld(false, [Fixture::userRecord(['id' => 'u2', 'email' => $ecNew])]);
            $world['type'] = Fixture::type(fn() => $world['auth']->requestEmailChange([
                'actor' => Fixture::actor(), 'new_email' => $ecNew, 'password' => Fixture::PASSWORD,
            ]));
            return $world;
        })
    ->assert('rejected as EMAIL_ALREADY_IN_USE', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('EMAIL_ALREADY_IN_USE'))
    ->assert('nothing was staged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::isNull())
    ->assert('and nothing was mailed to the address', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('requestEmailChange on an MFA-enabled account with a valid RECOVERY code — succeeds, and the mailer recorded RECOVERY_CODE_USED alongside EMAIL_CHANGE_VERIFY')
    ->stage('stage a change with a recovery code', function (CTGTestState $state) use ($ecWorld, $ecCodes, $ecNew) {
            $world = $ecWorld(true);
            $codes = $ecCodes($world);
            $world['result'] = $world['auth']->requestEmailChange([
                'actor' => Fixture::actor(), 'new_email' => $ecNew,
                'password' => Fixture::PASSWORD, 'recovery_code' => $codes[0],
            ]);
            return $world;
        })
    ->assert('the change was staged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::equals($ecNew))
    ->assert('both events were dispatched', fn(CTGTestState $state) => array_values(array_filter(
            Fixture::eventNames($state->getSubject()['mailer']),
            static fn(string $one): bool => in_array($one, [Mailer::RECOVERY_CODE_USED, Mailer::EMAIL_CHANGE_VERIFY], true)
        )), CTGTestPredicates::equals([Mailer::RECOVERY_CODE_USED, Mailer::EMAIL_CHANGE_VERIFY]))
    ->assert('RECOVERY_CODE_USED went to the account address, not the new one', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('and it reports nine remaining', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['data']['remaining'], CTGTestPredicates::equals(9))
    ;

$pipelines[] = CTGTest::init('The same with a valid TOTP code — succeeds, and the mailer recorded EMAIL_CHANGE_VERIFY and NO RECOVERY_CODE_USED')
    ->stage('stage a change with a TOTP code', function (CTGTestState $state) use ($ecWorld, $ecCodes, $ecNew) {
            $world = $ecWorld(true);
            $ecCodes($world);
            $world['auth']->requestEmailChange([
                'actor' => Fixture::actor(), 'new_email' => $ecNew,
                'password' => Fixture::PASSWORD, 'code' => Fixture::codeAt(),
            ]);
            return $world;
        })
    ->assert('EMAIL_CHANGE_VERIFY was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_VERIFY)), CTGTestPredicates::equals(1))
    ->assert('and no RECOVERY_CODE_USED', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED), CTGTestPredicates::equals([]))
    ->assert('no recovery code was spent', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(10))
    ;

$pipelines[] = CTGTest::init('RECOVERY_CODE_USED is dispatched on the recovery-code branch of all four verifying flows — verifyMFA, resetPassword, disableMFA, requestEmailChange — and on the TOTP branch of none of them: four flows x two factor types, four events')
    ->stage('run the matrix', function (CTGTestState $state) use ($ecCodes, $ecNew) {
            $device = ['ip' => '1.1.1.1', 'user_agent' => 'UA'];
            $counts = [];

            foreach (['recovery', 'totp'] as $factorKind) {
                foreach (['verifyMFA', 'resetPassword', 'disableMFA', 'requestEmailChange'] as $flow) {
                    $world = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
                    $codes = $ecCodes($world);
                    $factor = $factorKind === 'recovery'
                        ? ['recovery_code' => $codes[0]]
                        : ['code' => Fixture::codeAt()];

                    if ($flow === 'verifyMFA') {
                        $challenge = $world['auth']->login(array_merge([
                            'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD,
                        ], $device));
                        Fixture::type(fn() => $world['auth']->verifyMFA(array_merge([
                            'mfa_token' => $challenge['mfa_token'],
                        ], $factor, $device)));
                    } elseif ($flow === 'resetPassword') {
                        $world['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
                        $token = Fixture::events($world['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']['token'];
                        Fixture::type(fn() => $world['auth']->resetPassword(array_merge([
                            'token' => $token, 'new_password' => Fixture::NEW_PASSWORD, 'ip' => '1.1.1.1',
                        ], $factor)));
                    } elseif ($flow === 'disableMFA') {
                        Fixture::type(fn() => $world['auth']->disableMFA(array_merge([
                            'actor' => Fixture::actor(), 'password' => Fixture::PASSWORD,
                        ], $factor)));
                    } else {
                        Fixture::type(fn() => $world['auth']->requestEmailChange(array_merge([
                            'actor' => Fixture::actor(), 'new_email' => $ecNew, 'password' => Fixture::PASSWORD,
                        ], $factor)));
                    }

                    $counts[$factorKind][$flow] = count(Fixture::events($world['mailer'], Mailer::RECOVERY_CODE_USED));
                }
            }
            return $counts;
        })
    ->assert('every recovery-code branch dispatched exactly one RECOVERY_CODE_USED', fn(CTGTestState $state) => $state->getSubject()['recovery'], CTGTestPredicates::equals([
            'verifyMFA' => 1, 'resetPassword' => 1, 'disableMFA' => 1, 'requestEmailChange' => 1,
        ]))
    ->assert('every TOTP branch dispatched none', fn(CTGTestState $state) => $state->getSubject()['totp'], CTGTestPredicates::equals([
            'verifyMFA' => 0, 'resetPassword' => 0, 'disableMFA' => 0, 'requestEmailChange' => 0,
        ]))
    ->assert('four events across the whole matrix', fn(CTGTestState $state) => array_sum($state->getSubject()['recovery']) + array_sum($state->getSubject()['totp']), CTGTestPredicates::equals(4))
    ;

// ── confirmEmailChange ─────────────────────────────────────────

$pipelines[] = CTGTest::init('confirmEmailChange with the token — the email is updated, pending_email cleared, the mailer recorded EMAIL_CHANGE_NOTICE to the PREVIOUS address carrying a revert token, and EVERY session revoked')
    ->stage('stage and confirm', function (CTGTestState $state) use ($ecStaged) {
            $world = $ecStaged();
            $world['token_lifecycle']->issueRefreshToken('u1', ['ip' => '1.1.1.1', 'user_agent' => 'UA']);
            $world['token_lifecycle']->issueRefreshToken('u1', ['ip' => '2.2.2.2', 'user_agent' => 'Other']);
            $world['result'] = $world['auth']->confirmEmailChange(['token' => $world['token']]);
            return $world;
        })
    ->assert('the profile came back', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['id', 'email', 'name', 'roles', 'group_ids', 'totp_enabled', 'email_verified']))
    ->assert('the stored email is the new one', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email'], CTGTestPredicates::equals($ecNew))
    ->assert('pending_email is cleared', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::isNull())
    ->assert('email_verified_at was refreshed', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email_verified_at'], CTGTestPredicates::equals(Fixture::NOW))
    ->assert('exactly one EMAIL_CHANGE_NOTICE was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_NOTICE)), CTGTestPredicates::equals(1))
    ->assert('addressed to the PREVIOUS address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_NOTICE)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_NOTICE)[0]['data']), CTGTestPredicates::equals(['new_email', 'revert_token', 'expires_at']))
    ->assert('and every session was revoked', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('confirmEmailChange spares no session — three logins, an email change staged and confirmed, and afterwards all three refresh tokens are rejected, the one belonging to the session that requested the change included. The operation accepts no input by which a session could be spared, and none is.')
    ->stage('log in three times, stage the change from the first session, then confirm it', function (CTGTestState $state) use ($ecStaged) {
            $world = $ecStaged();
            $world['sessions'] = Fixture::sessions($world, 3);
            $world['result'] = $world['auth']->confirmEmailChange(['token' => $world['token']]);
            return $world;
        })
    ->assert('nothing is left active', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW + 10), CTGTestPredicates::equals([]))
    ->assert('the first session refresh token is rejected', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][0]['token'], 'ip' => '1.1.1.1', 'user_agent' => 'UA 1',
        ])), CTGTestPredicates::notEquals('NO_THROW'))
    ->assert('so is the second', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][1]['token'], 'ip' => '2.2.2.2', 'user_agent' => 'UA 2',
        ])), CTGTestPredicates::notEquals('NO_THROW'))
    ->assert('and so is the third', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['sessions'][2]['token'], 'ip' => '3.3.3.3', 'user_agent' => 'UA 3',
        ])), CTGTestPredicates::notEquals('NO_THROW'))
    ->assert('and the change itself went through', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('confirmEmailChange when pending_email was cleared in the meantime — rejected, EMAIL_CHANGE_NOT_PENDING')
    ->stage('clear the staged address before confirming', function (CTGTestState $state) use ($ecStaged) {
            $world = $ecStaged();
            $world['users']->update('u1', ['pending_email' => null]);
            $world['type'] = Fixture::type(fn() => $world['auth']->confirmEmailChange(['token' => $world['token']]));
            return $world;
        })
    ->assert('rejected as EMAIL_CHANGE_NOT_PENDING', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('EMAIL_CHANGE_NOT_PENDING'))
    ->assert('the live address is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email'], CTGTestPredicates::equals(Fixture::EMAIL))
    ;

$pipelines[] = CTGTest::init('confirmEmailChange when the target address was claimed by someone else between staging and confirmation — rejected, EMAIL_ALREADY_IN_USE')
    ->stage('let a second account claim the address before confirmation', function (CTGTestState $state) use ($ecStaged, $ecNew) {
            $world = $ecStaged();
            $world['users']->insert(Fixture::userRecord(['id' => 'u2', 'email' => $ecNew]));
            $world['type'] = Fixture::type(fn() => $world['auth']->confirmEmailChange(['token' => $world['token']]));
            return $world;
        })
    ->assert('rejected as EMAIL_ALREADY_IN_USE', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('EMAIL_ALREADY_IN_USE'))
    ->assert('the live address is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email'], CTGTestPredicates::equals(Fixture::EMAIL))
    ;

$pipelines[] = CTGTest::init('confirmEmailChange with the same token again — rejected, VERIFICATION_TOKEN_INVALID')
    ->stage('confirm twice', function (CTGTestState $state) use ($ecStaged) {
            $world = $ecStaged();
            $world['auth']->confirmEmailChange(['token' => $world['token']]);
            $world['type'] = Fixture::type(fn() => $world['auth']->confirmEmailChange(['token' => $world['token']]));
            return $world;
        })
    ->assert('the second presentation is VERIFICATION_TOKEN_INVALID', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('VERIFICATION_TOKEN_INVALID'))
    ;

// ── revertEmailChange ──────────────────────────────────────────

$pipelines[] = CTGTest::init('revertEmailChange with the revert token — the previous address is restored, every session is revoked, and the mailer recorded EMAIL_CHANGE_REVERTED')
    ->stage('confirm a change, then revert it', function (CTGTestState $state) use ($ecStaged) {
            $world = $ecStaged();
            $world['auth']->confirmEmailChange(['token' => $world['token']]);
            $revert = Fixture::events($world['mailer'], Mailer::EMAIL_CHANGE_NOTICE)[0]['data']['revert_token'];
            $world['token_lifecycle']->issueRefreshToken('u1', ['ip' => '1.1.1.1', 'user_agent' => 'UA']);
            $world['result'] = $world['auth']->revertEmailChange(['token' => $revert]);
            return $world;
        })
    ->assert('the result is exactly {status: "reverted"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'reverted']))
    ->assert('the previous address is restored', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['email'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('pending_email is null', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['pending_email'], CTGTestPredicates::isNull())
    ->assert('every session is revoked — the current holder is presumed hostile', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ->assert('exactly one EMAIL_CHANGE_REVERTED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_REVERTED)), CTGTestPredicates::equals(1))
    ->assert('addressed to the restored address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_REVERTED)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::EMAIL_CHANGE_REVERTED)[0]['data']), CTGTestPredicates::equals(['at']))
    ;

$pipelines[] = CTGTest::init('revertEmailChange after the revert token 604800-second lifetime — rejected, VERIFICATION_TOKEN_EXPIRED')
    ->stage('confirm a change, then revert a week later', function (CTGTestState $state) use ($ecStaged) {
            $world = $ecStaged();
            $world['auth']->confirmEmailChange(['token' => $world['token']]);
            $world['revert'] = Fixture::events($world['mailer'], Mailer::EMAIL_CHANGE_NOTICE)[0]['data']['revert_token'];
            $world['clock']->set(Fixture::NOW + 604800);
            $world['type'] = Fixture::type(fn() => $world['auth']->revertEmailChange(['token' => $world['revert']]));
            return $world;
        })
    ->assert('rejected as VERIFICATION_TOKEN_EXPIRED at exactly expires_at — the comparison is <=', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('VERIFICATION_TOKEN_EXPIRED'))
    ->assert('one second earlier it still reverts', function (CTGTestState $state) {
            $state->getSubject()['clock']->set(Fixture::NOW + 604799);
            return Fixture::type(fn() => $state->getSubject()['auth']->revertEmailChange(['token' => $state->getSubject()['revert']]));
        }, CTGTestPredicates::equals('NO_THROW'))
    ;

return $pipelines;

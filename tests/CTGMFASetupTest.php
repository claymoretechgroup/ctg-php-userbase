<?php
declare(strict_types=1);

// Conformance: MFA Setup, Confirm, Disable.
//
// Design doc "Conformance Test Cases" -> "MFA Setup, Confirm, Disable",
// plus the flow-level half of the recovery-code case batch 1 could only
// bind at storage level ("confirmMFA run twice (after an intervening
// disable and setup) — the first code set no longer redeems; only the
// second does"), which the batch owning confirmMFA was asked to add.
//
// The enrolment secret is the one `setupMFA` returns, so the codes these
// pipelines submit are derived from the secret the flow actually staged
// — never from a literal the fixture chose for it.
//
// NOTE: the clock is advanced one period between a confirm and a later
//       TOTP submission. `confirmMFA` writes totp_last_step, so
//       resubmitting inside the same step would be a replay, and the
//       case under test is not the replay rule.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// A world holding one active user with no second factor yet.
$msWorld = static function (array $userOverrides = []): array {
    return Fixture::world(['users' => [Fixture::userRecord($userOverrides)]]);
};

// setupMFA followed by confirmMFA with the correct code for the staged
// secret. Returns the world with the secret and the recovery codes on it.
$msEnrol = static function (array $world, int $now): array {
    $world['clock']->set($now);
    $setup = $world['auth']->setupMFA(['actor' => Fixture::actor()]);
    $world['secret'] = $setup['secret'];
    $world['confirm'] = $world['auth']->confirmMFA([
        'actor' => Fixture::actor(),
        'code'  => Fixture::totpCode($setup['secret'], Fixture::stepFor($now)),
    ]);
    return $world;
};

$pipelines[] = CTGTest::init('setupMFA for a user with totp_enabled: false — stores the encrypted secret, leaves totp_enabled false, and returns the provisioning URI')
    ->stage('stage an enrolment', function (CTGTestState $state) use ($msWorld) {
            $world = $msWorld();
            $world['result'] = $world['auth']->setupMFA(['actor' => Fixture::actor()]);
            $world['user'] = $world['users']->findById('u1');
            return $world;
        })
    ->assert('the result carries exactly the two documented keys', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['provisioning_uri', 'secret']))
    ->assert('the provisioning URI is an otpauth totp URI', fn(CTGTestState $state) => $state->getSubject()['result']['provisioning_uri'], CTGTestPredicates::matchesPattern('#^otpauth://totp/#'))
    ->assert('it carries the configured issuer label', fn(CTGTestState $state) => $state->getSubject()['result']['provisioning_uri'], CTGTestPredicates::contains('Acme'))
    ->assert('the secret was stored — through the cipher, which is the identity double here', fn(CTGTestState $state) => $state->getSubject()['user']['totp_secret_enc'] === $state->getSubject()['result']['secret'], CTGTestPredicates::isTrue())
    ->assert('totp_enabled is still false — the staged secret is inert', fn(CTGTestState $state) => $state->getSubject()['user']['totp_enabled'], CTGTestPredicates::isFalse())
    ->assert('and totp_last_step was cleared', fn(CTGTestState $state) => $state->getSubject()['user']['totp_last_step'], CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('setupMFA for a user with totp_enabled: true — rejected, TOTP_ALREADY_ENABLED')
    ->stage('stage an enrolment over a live one', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
            $world['type'] = Fixture::type(fn() => $world['auth']->setupMFA(['actor' => Fixture::actor()]));
            return $world;
        })
    ->assert('rejected as TOTP_ALREADY_ENABLED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_ALREADY_ENABLED'))
    ->assert('the live secret was not replaced', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_secret_enc'], CTGTestPredicates::equals(Fixture::TOTP_SECRET))
    ;

$pipelines[] = CTGTest::init('confirmMFA with a valid code after setup — totp_enabled becomes true, ten recovery codes are returned, and the mailer recorded MFA_ENABLED')
    ->stage('enrol', function (CTGTestState $state) use ($msWorld, $msEnrol) {
            return $msEnrol($msWorld(), Fixture::NOW);
        })
    ->assert('the result carries exactly {recovery_codes}', fn(CTGTestState $state) => array_keys($state->getSubject()['confirm']), CTGTestPredicates::equals(['recovery_codes']))
    ->assert('ten recovery codes came back', fn(CTGTestState $state) => $state->getSubject()['confirm']['recovery_codes'], CTGTestPredicates::hasCount(10))
    ->assert('and ten are unused in storage', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(10))
    ->assert('totp_enabled is now true', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_enabled'], CTGTestPredicates::isTrue())
    ->assert('totp_last_step is the matched step', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_last_step'], CTGTestPredicates::equals(Fixture::stepFor(Fixture::NOW)))
    ->assert('exactly one MFA_ENABLED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::MFA_ENABLED)), CTGTestPredicates::equals(1))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::MFA_ENABLED)[0]['data']), CTGTestPredicates::equals(['enabled_at']))
    ;

$pipelines[] = CTGTest::init('confirmMFA with an invalid code — rejected, TOTP_CODE_INVALID, and totp_enabled remains false')
    ->stage('confirm with a code the staged secret never produces', function (CTGTestState $state) use ($msWorld) {
            $world = $msWorld();
            $setup = $world['auth']->setupMFA(['actor' => Fixture::actor()]);
            $wrong = Fixture::totpCode($setup['secret'], Fixture::stepFor(Fixture::NOW) + 500);
            $world['type'] = Fixture::type(fn() => $world['auth']->confirmMFA([
                'actor' => Fixture::actor(), 'code' => $wrong,
            ]));
            return $world;
        })
    ->assert('rejected as TOTP_CODE_INVALID', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ->assert('totp_enabled remains false', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_enabled'], CTGTestPredicates::isFalse())
    ->assert('and no recovery codes were issued', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('confirmMFA before any setupMFA — rejected, TOTP_SETUP_NOT_STARTED')
    ->stage('confirm with nothing staged', function (CTGTestState $state) use ($msWorld) {
            $world = $msWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->confirmMFA([
                'actor' => Fixture::actor(), 'code' => '123456',
            ]));
            return $world;
        })
    ->assert('rejected as TOTP_SETUP_NOT_STARTED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_SETUP_NOT_STARTED'))
    ;

$pipelines[] = CTGTest::init('confirmMFA when already enabled — rejected, TOTP_ALREADY_ENABLED')
    ->stage('confirm over a live enrolment', function (CTGTestState $state) {
            $world = Fixture::world(['users' => [Fixture::mfaUserRecord()]]);
            $world['type'] = Fixture::type(fn() => $world['auth']->confirmMFA([
                'actor' => Fixture::actor(), 'code' => Fixture::codeAt(),
            ]));
            return $world;
        })
    ->assert('rejected as TOTP_ALREADY_ENABLED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_ALREADY_ENABLED'))
    ->assert('and it is checked before the setup state — no TOTP_SETUP_NOT_STARTED here', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::notEquals('TOTP_SETUP_NOT_STARTED'))
    ;

$pipelines[] = CTGTest::init('disableMFA with the correct password and a valid code — totp_enabled becomes false, the secret is cleared, all recovery codes are deleted, and the mailer recorded MFA_DISABLED')
    ->stage('enrol, then disable a period later with a TOTP code', function (CTGTestState $state) use ($msWorld, $msEnrol) {
            $world = $msEnrol($msWorld(), Fixture::NOW);
            $world['clock']->set(Fixture::NOW + 30);
            $world['result'] = $world['auth']->disableMFA([
                'actor'    => Fixture::actor(),
                'password' => Fixture::PASSWORD,
                'code'     => Fixture::totpCode($world['secret'], Fixture::stepFor(Fixture::NOW + 30)),
            ]);
            return $world;
        })
    ->assert('the profile came back', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['id', 'email', 'name', 'roles', 'group_ids', 'totp_enabled', 'email_verified']))
    ->assert('totp_enabled is false', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_enabled'], CTGTestPredicates::isFalse())
    ->assert('the secret is cleared', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_secret_enc'], CTGTestPredicates::isNull())
    ->assert('totp_last_step is cleared', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_last_step'], CTGTestPredicates::isNull())
    ->assert('every recovery code is gone', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(0))
    ->assert('exactly one MFA_DISABLED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::MFA_DISABLED)), CTGTestPredicates::equals(1))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::MFA_DISABLED)[0]['data']), CTGTestPredicates::equals(['disabled_at']))
    ;

$pipelines[] = CTGTest::init('disableMFA with the wrong password — rejected, INVALID_CREDENTIALS, and TOTP remains enabled')
    ->stage('disable with a wrong password', function (CTGTestState $state) use ($msWorld, $msEnrol) {
            $world = $msEnrol($msWorld(), Fixture::NOW);
            $world['clock']->set(Fixture::NOW + 30);
            $world['type'] = Fixture::type(fn() => $world['auth']->disableMFA([
                'actor'    => Fixture::actor(),
                'password' => 'wrongpasswordentirely',
                'code'     => Fixture::totpCode($world['secret'], Fixture::stepFor(Fixture::NOW + 30)),
            ]));
            return $world;
        })
    ->assert('rejected as INVALID_CREDENTIALS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ->assert('TOTP remains enabled', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_enabled'], CTGTestPredicates::isTrue())
    ->assert('the secret survives', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_secret_enc'], CTGTestPredicates::isNotNull())
    ->assert('the recovery codes survive', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(10))
    ->assert('and no MFA_DISABLED was dispatched', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::MFA_DISABLED), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('disableMFA when TOTP is not enabled — rejected, TOTP_NOT_ENABLED')
    ->stage('disable a second factor that was never enabled', function (CTGTestState $state) use ($msWorld) {
            $world = $msWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->disableMFA([
                'actor' => Fixture::actor(), 'password' => Fixture::PASSWORD, 'code' => '123456',
            ]));
            return $world;
        })
    ->assert('rejected as TOTP_NOT_ENABLED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('TOTP_NOT_ENABLED'))
    ->assert('and it is checked before the password — the hasher was never reached', fn(CTGTestState $state) => $state->getSubject()['hasher']->verifyCalls(), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('disableMFA with a valid recovery code as the second factor — succeeds, and the mailer recorded BOTH RECOVERY_CODE_USED and MFA_DISABLED, with remaining taken before the codes were deleted')
    ->stage('enrol, then disable with a recovery code', function (CTGTestState $state) use ($msWorld, $msEnrol) {
            $world = $msEnrol($msWorld(), Fixture::NOW);
            $world['clock']->set(Fixture::NOW + 30);
            $world['result'] = $world['auth']->disableMFA([
                'actor'         => Fixture::actor(),
                'password'      => Fixture::PASSWORD,
                'recovery_code' => $world['confirm']['recovery_codes'][0],
            ]);
            return $world;
        })
    ->assert('TOTP is off', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['totp_enabled'], CTGTestPredicates::isFalse())
    ->assert('both events were dispatched, in that order', fn(CTGTestState $state) => array_values(array_filter(
            Fixture::eventNames($state->getSubject()['mailer']),
            static fn(string $one): bool => in_array($one, [Mailer::RECOVERY_CODE_USED, Mailer::MFA_DISABLED], true)
        )), CTGTestPredicates::equals([Mailer::RECOVERY_CODE_USED, Mailer::MFA_DISABLED]))
    ->assert('remaining is 9 — the count at the moment of redemption, not after the deletion', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['data']['remaining'], CTGTestPredicates::equals(9))
    ->assert('and it is not 0, which is what a count taken after step 7 would report', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED)[0]['data']['remaining'], CTGTestPredicates::notEquals(0))
    ->assert('every code really was deleted afterwards', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('disableMFA with a valid TOTP code — succeeds, and the mailer recorded MFA_DISABLED and NO RECOVERY_CODE_USED')
    ->stage('enrol, then disable with a TOTP code', function (CTGTestState $state) use ($msWorld, $msEnrol) {
            $world = $msEnrol($msWorld(), Fixture::NOW);
            $world['clock']->set(Fixture::NOW + 30);
            $world['auth']->disableMFA([
                'actor'    => Fixture::actor(),
                'password' => Fixture::PASSWORD,
                'code'     => Fixture::totpCode($world['secret'], Fixture::stepFor(Fixture::NOW + 30)),
            ]);
            return $world;
        })
    ->assert('MFA_DISABLED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::MFA_DISABLED)), CTGTestPredicates::equals(1))
    ->assert('and no RECOVERY_CODE_USED — no recovery code was spent', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::RECOVERY_CODE_USED), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('confirmMFA run twice, after an intervening disable and setup — the first code set no longer redeems; only the second does')
    ->stage('enrol, disable, enrol again', function (CTGTestState $state) use ($msWorld, $msEnrol) {
            $world = $msEnrol($msWorld(), Fixture::NOW);
            $first = $world['confirm']['recovery_codes'];

            $world['clock']->set(Fixture::NOW + 30);
            $world['auth']->disableMFA([
                'actor'    => Fixture::actor(),
                'password' => Fixture::PASSWORD,
                'code'     => Fixture::totpCode($world['secret'], Fixture::stepFor(Fixture::NOW + 30)),
            ]);

            $world = $msEnrol($world, Fixture::NOW + 60);
            $world['first']  = $first;
            $world['second'] = $world['confirm']['recovery_codes'];
            return $world;
        })
    ->assert('the two sets are disjoint', fn(CTGTestState $state) => array_values(array_intersect($state->getSubject()['first'], $state->getSubject()['second'])), CTGTestPredicates::equals([]))
    ->assert('ten codes are unused — the second set replaced the first, it did not add to it', fn(CTGTestState $state) => $state->getSubject()['recovery_codes']->countUnused('u1'), CTGTestPredicates::equals(10))
    ->assert('a first-set code no longer redeems', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->disableMFA([
            'actor' => Fixture::actor(), 'password' => Fixture::PASSWORD,
            'recovery_code' => $state->getSubject()['first'][0],
        ])), CTGTestPredicates::equals('RECOVERY_CODE_INVALID'))
    ->assert('and a second-set code does', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->disableMFA([
            'actor' => Fixture::actor(), 'password' => Fixture::PASSWORD,
            'recovery_code' => $state->getSubject()['second'][0],
        ])), CTGTestPredicates::equals('NO_THROW'))
    ;

return $pipelines;

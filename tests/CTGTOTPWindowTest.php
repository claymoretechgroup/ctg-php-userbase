<?php
declare(strict_types=1);

// Conformance: TOTP — Window, Replay, Format.
//
// Design doc "Conformance Test Cases" -> "TOTP — Window, Replay,
// Format". The wrapper owns the window scan and the replay rule; these
// cases are where that ownership is pinned.
//
// A case needs the correct code for an arbitrary step, which no fixture
// can hold as a literal. It is derived test-side, by RFC 4226 dynamic
// truncation over an HMAC — the same technique the JWT forge uses, and
// independent of the implementation under test. The first pipeline
// proves the derivation against the RFC 6238 Appendix B vectors before
// anything else relies on it.
//
// All-fakes: fixed clock, scripted random, period 30, window 1.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Services\CTGTOTPService;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGScriptedRandom;
use CTG\Userbase\Util\CTGBase32Codec;

$pipelines = [];

$twSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';   // base32 of "12345678901234567890"

// RFC 4648 base32 decode, test-side.
$twDecode = static function (string $base32): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split(strtoupper(rtrim($base32, '='))) as $character) {
        $index = strpos($alphabet, $character);
        if ($index === false) {
            continue;
        }
        $bits .= str_pad(decbin($index), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) {
            $out .= chr((int) bindec($byte));
        }
    }
    return $out;
};

// RFC 4226 HOTP over a time step — the correct code for that step.
$twCode = static function (string $base32Secret, int $step, int $digits = 6, string $algorithm = 'sha1') use ($twDecode): string {
    $mac = hash_hmac($algorithm, pack('J', $step), $twDecode($base32Secret), true);
    $offset = ord($mac[strlen($mac) - 1]) & 0x0F;
    $binary = ((ord($mac[$offset]) & 0x7F) << 24)
        | ((ord($mac[$offset + 1]) & 0xFF) << 16)
        | ((ord($mac[$offset + 2]) & 0xFF) << 8)
        | (ord($mac[$offset + 3]) & 0xFF);
    return str_pad((string) ($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
};

// A TOTP service at the given clock, window 1 unless overridden.
$twService = static function (int $now, array $overrides = []): CTGTOTPService {
    return CTGTOTPService::init(array_merge([
        'totp_digits'       => 6,
        'totp_period'       => 30,
        'totp_algorithm'    => 'SHA1',
        'totp_window'       => 1,
        'totp_issuer_label' => 'Acme',
        'clock'             => CTGFixedClock::init(['now' => $now]),
        'random'            => CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 64)]),
        'base32'            => new CTGBase32Codec(),
    ], $overrides));
};

// The type a verify() call threw, or 'NO_THROW'.
$twType = static function (callable $call): string {
    try {
        $call();
        return 'NO_THROW';
    } catch (CTGUserbaseError $e) {
        return $e->type;
    }
};

// Clock 1000 sits inside step 33 (1000 / 30 = 33), which is the `n` of
// every window case below.
$twNow  = 1000;
$twStep = 33;

// ── The fixture proves itself against the published vectors ────

$pipelines[] = CTGTest::init('the test-side code derivation agrees with the RFC 6238 Appendix B vectors')
    ->assert('step 1 derives 287082', fn(CTGTestState $state) => $twCode($twSecret, 1), CTGTestPredicates::equals('287082'))
    ->assert('step 37037036 derives 081804', fn(CTGTestState $state) => $twCode($twSecret, 37037036), CTGTestPredicates::equals('081804'))
    ->assert('step 37037037 derives 050471', fn(CTGTestState $state) => $twCode($twSecret, 37037037), CTGTestPredicates::equals('050471'))
    ->assert('step 41152263 derives 005924', fn(CTGTestState $state) => $twCode($twSecret, 41152263), CTGTestPredicates::equals('005924'))
    ->assert('step 66666666 derives 279037', fn(CTGTestState $state) => $twCode($twSecret, 66666666), CTGTestPredicates::equals('279037'))
    ->assert('step 666666666 derives 353130', fn(CTGTestState $state) => $twCode($twSecret, 666666666), CTGTestPredicates::equals('353130'))
    ;

// ── The window scan ────────────────────────────────────────────

$pipelines[] = CTGTest::init('code for step n submitted while the clock is inside step n with totp_window: 1 — accepted, time_step is n')
    ->stage('verify the current step code', fn(CTGTestState $state) => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep), null))
    ->assert('valid is true', fn(CTGTestState $state) => $state->getSubject()['valid'], CTGTestPredicates::isTrue())
    ->assert('time_step is n', fn(CTGTestState $state) => $state->getSubject()['time_step'], CTGTestPredicates::equals($twStep))
    ;

$pipelines[] = CTGTest::init('code for step n-1 submitted while the clock is inside step n — accepted, time_step is n-1 (drift tolerance)')
    ->stage('verify the previous step code', fn(CTGTestState $state) => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep - 1), null))
    ->assert('valid is true', fn(CTGTestState $state) => $state->getSubject()['valid'], CTGTestPredicates::isTrue())
    ->assert('time_step is n-1, the step that matched', fn(CTGTestState $state) => $state->getSubject()['time_step'], CTGTestPredicates::equals($twStep - 1))
    ;

$pipelines[] = CTGTest::init('code for step n+1 submitted while the clock is inside step n — accepted, time_step is n+1')
    ->stage('verify the next step code', fn(CTGTestState $state) => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep + 1), null))
    ->assert('valid is true', fn(CTGTestState $state) => $state->getSubject()['valid'], CTGTestPredicates::isTrue())
    ->assert('time_step is n+1', fn(CTGTestState $state) => $state->getSubject()['time_step'], CTGTestPredicates::equals($twStep + 1))
    ;

$pipelines[] = CTGTest::init('code for step n-2 submitted while the clock is inside step n — rejected, TOTP_CODE_INVALID')
    ->assert('outside the window is TOTP_CODE_INVALID', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep - 2), null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ->assert('n+2 is outside the window too', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep + 2), null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ->assert('with totp_window: 0 even n-1 is rejected', fn(CTGTestState $state) => $twType(fn() => $twService($twNow, ['totp_window' => 0])->verify($twSecret, $twCode($twSecret, $twStep - 1), null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ;

// ── Replay ─────────────────────────────────────────────────────

$pipelines[] = CTGTest::init('code for step n accepted once with last_accepted_step null, then submitted again with last_accepted_step n — rejected, TOTP_CODE_REPLAYED')
    ->stage('accept it once', fn(CTGTestState $state) => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep), null))
    ->assert('the first submission is accepted at step n', fn(CTGTestState $state) => $state->getSubject()['time_step'], CTGTestPredicates::equals($twStep))
    ->assert('the second submission at the same clock is TOTP_CODE_REPLAYED', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep), $twStep)), CTGTestPredicates::equals('TOTP_CODE_REPLAYED'))
    ;

$pipelines[] = CTGTest::init('code for step n-1 submitted with last_accepted_step n — rejected, TOTP_CODE_REPLAYED (an earlier step inside the window is still a replay)')
    ->assert('an earlier in-window step is a replay, not an invalid code', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep - 1), $twStep)), CTGTestPredicates::equals('TOTP_CODE_REPLAYED'))
    ->assert('and a code outside the window is still TOTP_CODE_INVALID, not a replay', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep - 2), $twStep)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ;

$pipelines[] = CTGTest::init('code for step n+1 submitted with last_accepted_step n — accepted')
    ->stage('verify the next step with the ledger at n', fn(CTGTestState $state) => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep + 1), $twStep))
    ->assert('valid is true', fn(CTGTestState $state) => $state->getSubject()['valid'], CTGTestPredicates::isTrue())
    ->assert('time_step is n+1', fn(CTGTestState $state) => $state->getSubject()['time_step'], CTGTestPredicates::equals($twStep + 1))
    ;

// ── Format ─────────────────────────────────────────────────────

$pipelines[] = CTGTest::init('"12345" with totp_digits: 6 — rejected, TOTP_CODE_INVALID')
    ->assert('five digits are rejected', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, '12345', null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ->assert('the empty string is rejected', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, '', null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ->assert('six non-digits are rejected', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, 'abcdef', null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ;

$pipelines[] = CTGTest::init('"1234567" — rejected, TOTP_CODE_INVALID')
    ->assert('seven digits are rejected', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, '1234567', null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ->assert('the correct code with a trailing digit is rejected', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, $twCode($twSecret, $twStep) . '0', null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ;

$pipelines[] = CTGTest::init('"12 34 56" — whitespace stripped, then evaluated as "123456"')
    ->assert('a spaced correct code is accepted, at the right step', function (CTGTestState $state) use ($twService, $twSecret, $twCode, $twNow, $twStep) {
            $code = $twCode($twSecret, $twStep);
            $spaced = substr($code, 0, 2) . ' ' . substr($code, 2, 2) . ' ' . substr($code, 4, 2);
            return $twService($twNow)->verify($twSecret, $spaced, null);
        }, CTGTestPredicates::satisfies(static fn(mixed $result): bool => is_array($result) && $result['valid'] === true))
    ->assert('the matched step is unaffected by the whitespace', function (CTGTestState $state) use ($twService, $twSecret, $twCode, $twNow, $twStep) {
            $code = $twCode($twSecret, $twStep);
            return $twService($twNow)->verify($twSecret, " {$code}\t", null)['time_step'];
        }, CTGTestPredicates::equals($twStep))
    ->assert('stripping whitespace does not rescue a five-digit code', fn(CTGTestState $state) => $twType(fn() => $twService($twNow)->verify($twSecret, '12 34 5', null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ;

$pipelines[] = CTGTest::init('a code whose correct value is "000123" submitted as "000123" — accepted; submitted as "123" — rejected, TOTP_CODE_INVALID')
    ->stage('find a step whose correct code has leading zeros', function (CTGTestState $state) use ($twCode, $twSecret) {
            for ($step = 1; $step < 200000; $step++) {
                $code = $twCode($twSecret, $step);
                if (str_starts_with($code, '000')) {
                    return ['step' => $step, 'code' => $code];
                }
            }
            return ['step' => null, 'code' => null];
        })
    ->assert('such a step exists in the fixture', fn(CTGTestState $state) => $state->getSubject()['step'], CTGTestPredicates::isNotNull())
    ->assert('the correct value really has three leading zeros', fn(CTGTestState $state) => substr((string) $state->getSubject()['code'], 0, 3), CTGTestPredicates::equals('000'))
    ->assert('submitted in full it is accepted', fn(CTGTestState $state) => $twService($state->getSubject()['step'] * 30)->verify($twSecret, (string) $state->getSubject()['code'], null)['valid'], CTGTestPredicates::isTrue())
    ->assert('submitted without its leading zeros it is TOTP_CODE_INVALID', fn(CTGTestState $state) => $twType(fn() => $twService($state->getSubject()['step'] * 30)->verify($twSecret, ltrim((string) $state->getSubject()['code'], '0'), null)), CTGTestPredicates::equals('TOTP_CODE_INVALID'))
    ;

return $pipelines;

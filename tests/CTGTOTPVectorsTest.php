<?php
declare(strict_types=1);

// Conformance: TOTP — RFC 6238 Appendix B Vectors.
//
// Design doc "Conformance Test Cases" -> "TOTP — RFC 6238 Appendix B
// Vectors". Run through the configured engine with totp_algorithm
// "SHA1", totp_period 30, secret = the ASCII string 12345678901234567890
// base32-encoded, last_accepted_step null, and totp_window 0 so that only
// the exact step is accepted. The published vectors are eight digits;
// with totp_digits 6 the service produces the last six of each, and the
// six-digit values below are the doc's literal expected codes.
//
// These cases exist to prove the engine is wired with the right digits,
// period and algorithm; they are not a test of the wrapper's own logic.
//
// All-fakes: the clock is fixed at each vector's `now`, so otphp's own
// internal clock is never consulted.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Services\CTGTOTPService;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGScriptedRandom;
use CTG\Userbase\Util\CTGBase32Codec;

$pipelines = [];

// The RFC 6238 test secret: the ASCII string "12345678901234567890",
// base32-encoded, uppercase and unpadded.
$tvSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

// A TOTP service pinned to the vector's clock, window 0.
$tvService = static function (int $now): CTGTOTPService {
    return CTGTOTPService::init([
        'totp_digits'       => 6,
        'totp_period'       => 30,
        'totp_algorithm'    => 'SHA1',
        'totp_window'       => 0,
        'totp_issuer_label' => 'Acme',
        'clock'             => CTGFixedClock::init(['now' => $now]),
        'random'            => CTGScriptedRandom::init(['octets' => str_repeat("\xAA", 64)]),
        'base32'            => new CTGBase32Codec(),
    ]);
};

// The doc's table, verbatim: clock, time step, 8-digit vector, expected
// 6-digit code.
$tvRows = [
    [59,          1,         '94287082', '287082'],
    [1111111109,  37037036,  '07081804', '081804'],
    [1111111111,  37037037,  '14050471', '050471'],
    [1234567890,  41152263,  '89005924', '005924'],
    [2000000000,  66666666,  '69279037', '279037'],
    [20000000000, 666666666, '65353130', '353130'],
];

foreach ($tvRows as [$tvNow, $tvStep, $tvEight, $tvSix]) {
    $pipelines[] = CTGTest::init("RFC 6238 Appendix B — clock {$tvNow}, time step {$tvStep}, vector {$tvEight}, expected {$tvSix}")
        ->stage('verify the expected code at that clock', fn(CTGTestState $state) => $tvService($tvNow)->verify($tvSecret, $tvSix, null))
        ->assert('valid is true', fn(CTGTestState $state) => $state->getSubject()['valid'], CTGTestPredicates::isTrue())
        ->assert("time_step is {$tvStep}", fn(CTGTestState $state) => $state->getSubject()['time_step'], CTGTestPredicates::equals($tvStep))
        ->assert('the result is exactly {valid, time_step}', fn(CTGTestState $state) => array_keys($state->getSubject()), CTGTestPredicates::equals(['valid', 'time_step']))
        ->assert('the six digits are the last six of the published eight', fn(CTGTestState $state) => substr($tvEight, -6), CTGTestPredicates::equals($tvSix))
        ;
}

return $pipelines;

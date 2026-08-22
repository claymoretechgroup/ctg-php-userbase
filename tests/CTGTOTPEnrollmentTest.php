<?php
declare(strict_types=1);

// Conformance: TOTP — Enrollment.
//
// Design doc "Conformance Test Cases" -> "TOTP — Enrollment". Two cases:
// generateSecret over a scripted random source, and the provisioning URI
// byte-for-byte.
//
// The URI is the contract; rendering it as a QR code is the client's
// job, and setupMFA returns provisioning_uri and secret and nothing
// else. Conformance asserts on the string, never on a rendering of it.
//
// All-fakes: scripted random, so the secret is exact.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Services\CTGTOTPService;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGScriptedRandom;
use CTG\Userbase\Util\CTGBase32Codec;

$pipelines = [];

// The twenty scripted octets: the ASCII string "12345678901234567890",
// whose base32 encoding is the RFC 6238 test secret. Using it here means
// the expected value is a published constant rather than one this suite
// computed for itself.
$teOctets = '12345678901234567890';
$teSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

$teService = static function (array $overrides = []) use ($teOctets): CTGTOTPService {
    return CTGTOTPService::init(array_merge([
        'totp_digits'       => 6,
        'totp_period'       => 30,
        'totp_algorithm'    => 'SHA1',
        'totp_window'       => 1,
        'totp_issuer_label' => 'Acme',
        'clock'             => CTGFixedClock::init(['now' => 1000]),
        'random'            => CTGScriptedRandom::init(['octets' => $teOctets . str_repeat("\x01", 64)]),
        'base32'            => new CTGBase32Codec(),
    ], $overrides));
};

// ── generateSecret ─────────────────────────────────────────────

$pipelines[] = CTGTest::init('generateSecret() with scripted random — returns the exact base32 encoding of the scripted 20 octets, uppercase, unpadded')
    ->stage('generate', fn(CTGTestState $state) => $teService()->generateSecret())
    ->assert('the secret is the base32 of the scripted octets', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::equals($teSecret))
    ->assert('it is uppercase', fn(CTGTestState $state) => $state->getSubject() === strtoupper($state->getSubject()), CTGTestPredicates::isTrue())
    ->assert('it is unpadded', fn(CTGTestState $state) => str_contains($state->getSubject(), '='), CTGTestPredicates::isFalse())
    ->assert('twenty octets encode to thirty-two base32 characters', fn(CTGTestState $state) => strlen($state->getSubject()), CTGTestPredicates::equals(32))
    ->assert('every character is in the RFC 4648 alphabet', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::matchesPattern('/^[A-Z2-7]+$/'))
    ->assert('exactly twenty octets were drawn', function (CTGTestState $state) use ($teOctets) {
            $random = CTGScriptedRandom::init(['octets' => $teOctets . str_repeat("\x01", 64)]);
            CTGTOTPService::init([
                'totp_digits' => 6, 'totp_period' => 30, 'totp_algorithm' => 'SHA1',
                'totp_window' => 1, 'totp_issuer_label' => 'Acme',
                'clock' => CTGFixedClock::init(['now' => 1000]), 'random' => $random,
                'base32' => new CTGBase32Codec(),
            ])->generateSecret();
            return $random->consumed();
        }, CTGTestPredicates::equals(20))
    ;

// ── provisioningURI ────────────────────────────────────────────

$pipelines[] = CTGTest::init('provisioningURI(secret, "user@example.com") with totp_issuer_label: "Acme" — the exact otpauth URI')
    ->stage('build the URI', fn(CTGTestState $state) => $teService()->provisioningURI($teSecret, 'user@example.com'))
    ->assert('it is the doc string, byte for byte', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::equals(
            'otpauth://totp/Acme:user%40example.com?secret=' . $teSecret . '&issuer=Acme&algorithm=SHA1&digits=6&period=30'
        ))
    ->assert('the @ is percent-encoded as %40', fn(CTGTestState $state) => str_contains($state->getSubject(), 'user%40example.com'), CTGTestPredicates::isTrue())
    ->assert('it is a single line with no whitespace', fn(CTGTestState $state) => preg_match('/\s/', $state->getSubject()), CTGTestPredicates::equals(0))
    ->assert('the query parameters appear in the pinned order', fn(CTGTestState $state) => array_keys((function (string $uri): array {
            parse_str((string) parse_url($uri, PHP_URL_QUERY), $query);
            return $query;
        })($state->getSubject())), CTGTestPredicates::equals(['secret', 'issuer', 'algorithm', 'digits', 'period']))
    ->assert('the configured digits and period are the ones emitted', fn(CTGTestState $state) => $teService(['totp_digits' => 8, 'totp_period' => 60])->provisioningURI($teSecret, 'user@example.com'), CTGTestPredicates::equals(
            'otpauth://totp/Acme:user%40example.com?secret=' . $teSecret . '&issuer=Acme&algorithm=SHA1&digits=8&period=60'
        ))
    ->assert('an issuer label needing encoding is encoded on both sides', fn(CTGTestState $state) => $teService(['totp_issuer_label' => 'Acme Corp'])->provisioningURI($teSecret, 'user@example.com'), CTGTestPredicates::equals(
            'otpauth://totp/Acme%20Corp:user%40example.com?secret=' . $teSecret . '&issuer=Acme%20Corp&algorithm=SHA1&digits=6&period=30'
        ))
    ;

return $pipelines;

<?php
declare(strict_types=1);

// Conformance: Recovery Codes.
//
// Design doc "Conformance Test Cases" -> "Recovery Codes". One pipeline
// per case, in doc order.
//
// The load-bearing case is the one about ONE lookup: a spent code and a
// never-issued code both resolve through a single findByHash, and the
// two produce different error types. It is asserted with the memory
// double's calls() counter, which is what the doc asks for.
//
// All-fakes: fixed clock, scripted random, in-memory recovery storage.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Services\CTGRecoveryCodeService;
use CTG\Userbase\Testing\CTGFixedClock;
use CTG\Userbase\Testing\CTGMemoryRecoveryCodeStorage;
use CTG\Userbase\Testing\CTGScriptedRandom;

$pipelines = [];

// Ten eight-octet draws, each a distinct repeated byte, so every
// generated code is exact and assertable: 00000000-00000000,
// 01010101-01010101, and so on.
$rcOctets = '';
for ($rcIndex = 0; $rcIndex < 10; $rcIndex++) {
    $rcOctets .= str_repeat(chr($rcIndex), 8);
}

// A second, distinct block of ten draws, so a case that regenerates gets
// a set that differs from the first in every code.
$rcOctets2 = '';
for ($rcIndex = 0; $rcIndex < 10; $rcIndex++) {
    $rcOctets2 .= str_repeat(chr(0x10 + $rcIndex), 8);
}

// The ten codes the first block must produce, in generation order.
$rcExpectedCodes = [];
for ($rcIndex = 0; $rcIndex < 10; $rcIndex++) {
    $rcPair = str_repeat(str_pad(dechex($rcIndex), 2, '0', STR_PAD_LEFT), 8);
    $rcExpectedCodes[] = substr($rcPair, 0, 8) . '-' . substr($rcPair, 8);
}

// A recovery-code service over a fresh in-memory storage.
$rcBuild = static function (array $overrides = []) use ($rcOctets, $rcOctets2): array {
    $storage = $overrides['recovery_codes'] ?? CTGMemoryRecoveryCodeStorage::init();
    $clock   = $overrides['clock'] ?? CTGFixedClock::init(['now' => 5000]);
    return [
        'storage' => $storage,
        'clock'   => $clock,
        'service' => CTGRecoveryCodeService::init(array_merge([
            'recovery_code_count' => 10,
            'recovery_code_bytes' => 8,
            'recovery_codes'      => $storage,
            'clock'               => $clock,
            'random'              => CTGScriptedRandom::init(['octets' => $rcOctets . $rcOctets2 . str_repeat("\xEE", 256)]),
        ], array_diff_key($overrides, ['recovery_codes' => null, 'clock' => null]), [
            'recovery_codes' => $storage, 'clock' => $clock,
        ])),
    ];
};

// The type a redeem() call threw, or 'NO_THROW'.
$rcType = static function (callable $call): string {
    try {
        $call();
        return 'NO_THROW';
    } catch (CTGUserbaseError $e) {
        return $e->type;
    }
};

// ── generate ───────────────────────────────────────────────────

$pipelines[] = CTGTest::init('generate() with recovery_code_count: 10 and scripted random — ten codes, each 16 hex characters with a hyphen at the midpoint, and ten matching hashes')
    ->stage('generate', fn(CTGTestState $state) => $rcBuild()['service']->generate())
    ->assert('the result is {codes, hashes}', fn(CTGTestState $state) => array_keys($state->getSubject()), CTGTestPredicates::equals(['codes', 'hashes']))
    ->assert('there are exactly ten codes', fn(CTGTestState $state) => count($state->getSubject()['codes']), CTGTestPredicates::equals(10))
    ->assert('there are exactly ten hashes', fn(CTGTestState $state) => count($state->getSubject()['hashes']), CTGTestPredicates::equals(10))
    ->assert('every code is 16 hex characters with a hyphen at the midpoint', fn(CTGTestState $state) => array_values(array_filter(
            $state->getSubject()['codes'],
            static fn(string $code): bool => preg_match('/^[0-9a-f]{8}-[0-9a-f]{8}$/', $code) !== 1
        )), CTGTestPredicates::equals([]))
    ->assert('the codes are exactly what the scripted octets determine, in generation order', fn(CTGTestState $state) => $state->getSubject()['codes'], CTGTestPredicates::equals($rcExpectedCodes))
    ->assert('each hash is sha256(normalize(code)), in the same order', function (CTGTestState $state) use ($rcBuild) {
            $service = $rcBuild()['service'];
            return array_values(array_map(
                static fn(string $code): string => hash('sha256', $service->normalize($code)),
                $state->getSubject()['codes']
            )) === array_values($state->getSubject()['hashes']);
        }, CTGTestPredicates::isTrue())
    ->assert('exactly eighty octets were drawn — ten draws of eight', function (CTGTestState $state) use ($rcOctets) {
            $random = CTGScriptedRandom::init(['octets' => $rcOctets . str_repeat("\xEE", 256)]);
            CTGRecoveryCodeService::init([
                'recovery_code_count' => 10, 'recovery_code_bytes' => 8,
                'recovery_codes' => CTGMemoryRecoveryCodeStorage::init(),
                'clock' => CTGFixedClock::init(['now' => 5000]), 'random' => $random,
            ])->generate();
            return $random->consumed();
        }, CTGTestPredicates::equals(80))
    ;

// ── normalize ──────────────────────────────────────────────────

$pipelines[] = CTGTest::init('normalize("A1B2-C3D4 e5f6") — returns "a1b2c3d4e5f6"')
    ->stage('build the service', fn(CTGTestState $state) => $rcBuild()['service'])
    ->assert('hyphens, spaces and case are all irrelevant', fn(CTGTestState $state) => $state->getSubject()->normalize('A1B2-C3D4 e5f6'), CTGTestPredicates::equals('a1b2c3d4e5f6'))
    ->assert('an already-normal code is unchanged', fn(CTGTestState $state) => $state->getSubject()->normalize('a1b2c3d4e5f6'), CTGTestPredicates::equals('a1b2c3d4e5f6'))
    ->assert('every non-alphanumeric character is removed', fn(CTGTestState $state) => $state->getSubject()->normalize("  A1B2 . C3D4 \t- e5f6 \n"), CTGTestPredicates::equals('a1b2c3d4e5f6'))
    ->assert('letters outside the hex range survive — normalize does not validate', fn(CTGTestState $state) => $state->getSubject()->normalize('ZZ-zz'), CTGTestPredicates::equals('zzzz'))
    ;

// ── redeem ─────────────────────────────────────────────────────

$pipelines[] = CTGTest::init('redeem(user, code) for an unused code — marks it used, returns the record')
    ->stage('generate, store, redeem the first code', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $generated = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $generated['hashes']);
            return [
                'built'     => $built,
                'generated' => $generated,
                'record'    => $built['service']->redeem('u1', $generated['codes'][0]),
            ];
        })
    ->assert('the record comes back', fn(CTGTestState $state) => $state->getSubject()['record'], CTGTestPredicates::isType('array'))
    ->assert('it is the record for the redeemed code', fn(CTGTestState $state) => $state->getSubject()['record']['code_hash'] === $state->getSubject()['generated']['hashes'][0], CTGTestPredicates::isTrue())
    ->assert('the code is now marked used, at the clock', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findByHash('u1', $state->getSubject()['generated']['hashes'][0])['used_at'], CTGTestPredicates::equals(5000))
    ->assert('the other nine remain unused', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->countUnused('u1'), CTGTestPredicates::equals(9))
    ->assert('a formatting variant of the same code redeems the same record', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $generated = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $generated['hashes']);
            $spaced = strtoupper(str_replace('-', ' ', $generated['codes'][0]));
            return $built['service']->redeem('u1', $spaced)['code_hash'];
        }, CTGTestPredicates::equals(hash('sha256', str_repeat('00', 8))))
    ;

$pipelines[] = CTGTest::init('redeem(user, same code) a second time — rejected, RECOVERY_CODE_ALREADY_USED')
    ->stage('redeem once', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $generated = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $generated['hashes']);
            $built['service']->redeem('u1', $generated['codes'][0]);
            return ['built' => $built, 'generated' => $generated];
        })
    ->assert('the second redemption is RECOVERY_CODE_ALREADY_USED', fn(CTGTestState $state) => $rcType(fn() => $state->getSubject()['built']['service']->redeem('u1', $state->getSubject()['generated']['codes'][0])), CTGTestPredicates::equals('RECOVERY_CODE_ALREADY_USED'))
    ->assert('the error carries no details', function (CTGTestState $state) {
            try {
                $state->getSubject()['built']['service']->redeem('u1', $state->getSubject()['generated']['codes'][0]);
                return 'NO_THROW';
            } catch (CTGUserbaseError $e) {
                return $e->data;
            }
        }, CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('redeem(user, "ffffffff-ffffffff") where no such hash exists — rejected, RECOVERY_CODE_INVALID')
    ->stage('generate and store', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $built['storage']->replaceAllForUser('u1', $built['service']->generate()['hashes']);
            return $built;
        })
    ->assert('a never-issued code is RECOVERY_CODE_INVALID', fn(CTGTestState $state) => $rcType(fn() => $state->getSubject()['service']->redeem('u1', 'ffffffff-ffffffff')), CTGTestPredicates::equals('RECOVERY_CODE_INVALID'))
    ->assert('the error carries no details', function (CTGTestState $state) {
            try {
                $state->getSubject()['service']->redeem('u1', 'ffffffff-ffffffff');
                return 'NO_THROW';
            } catch (CTGUserbaseError $e) {
                return $e->data;
            }
        }, CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('redeem(user, code) where the code belongs to a different user — rejected, RECOVERY_CODE_INVALID')
    ->stage('issue a set to u2 only', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $generated = $built['service']->generate();
            $built['storage']->replaceAllForUser('u2', $generated['hashes']);
            return ['built' => $built, 'generated' => $generated];
        })
    ->assert('u1 redeeming u2 code is RECOVERY_CODE_INVALID', fn(CTGTestState $state) => $rcType(fn() => $state->getSubject()['built']['service']->redeem('u1', $state->getSubject()['generated']['codes'][0])), CTGTestPredicates::equals('RECOVERY_CODE_INVALID'))
    ->assert('u2 can still redeem it', fn(CTGTestState $state) => $state->getSubject()['built']['service']->redeem('u2', $state->getSubject()['generated']['codes'][0])['user_id'], CTGTestPredicates::equals('u2'))
    ;

// ── One lookup, two distinguishable rejections ─────────────────

$pipelines[] = CTGTest::init('the two rejections are distinguishable, and ONE lookup produces both')
    ->stage('spend one code, leave one never issued', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $generated = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $generated['hashes']);
            $built['service']->redeem('u1', $generated['codes'][0]);
            return ['built' => $built, 'generated' => $generated];
        })
    ->assert('a spent code is RECOVERY_CODE_ALREADY_USED', fn(CTGTestState $state) => $rcType(fn() => $state->getSubject()['built']['service']->redeem('u1', $state->getSubject()['generated']['codes'][0])), CTGTestPredicates::equals('RECOVERY_CODE_ALREADY_USED'))
    ->assert('a never-issued code is RECOVERY_CODE_INVALID', fn(CTGTestState $state) => $rcType(fn() => $state->getSubject()['built']['service']->redeem('u1', 'ffffffff-ffffffff')), CTGTestPredicates::equals('RECOVERY_CODE_INVALID'))
    ->assert('the two are different types', fn(CTGTestState $state) => $rcType(fn() => $state->getSubject()['built']['service']->redeem('u1', $state->getSubject()['generated']['codes'][0]))
            === $rcType(fn() => $state->getSubject()['built']['service']->redeem('u1', 'ffffffff-ffffffff')), CTGTestPredicates::isFalse())
    ->assert('a spent-code rejection costs exactly one findByHash', function (CTGTestState $state) use ($rcBuild, $rcType) {
            $built = $rcBuild();
            $generated = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $generated['hashes']);
            $built['service']->redeem('u1', $generated['codes'][0]);
            $before = $built['storage']->calls('findByHash');
            $rcType(fn() => $built['service']->redeem('u1', $generated['codes'][0]));
            return $built['storage']->calls('findByHash') - $before;
        }, CTGTestPredicates::equals(1))
    ->assert('a never-issued rejection costs exactly one findByHash', function (CTGTestState $state) use ($rcBuild, $rcType) {
            $built = $rcBuild();
            $built['storage']->replaceAllForUser('u1', $built['service']->generate()['hashes']);
            $before = $built['storage']->calls('findByHash');
            $rcType(fn() => $built['service']->redeem('u1', 'ffffffff-ffffffff'));
            return $built['storage']->calls('findByHash') - $before;
        }, CTGTestPredicates::equals(1))
    ->assert('a successful redemption costs exactly one findByHash too', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $generated = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $generated['hashes']);
            $before = $built['storage']->calls('findByHash');
            $built['service']->redeem('u1', $generated['codes'][0]);
            return $built['storage']->calls('findByHash') - $before;
        }, CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('findByHash(user, hash) for a spent code — returns the record with used_at set, not null')
    ->stage('spend a code', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $generated = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $generated['hashes']);
            $built['service']->redeem('u1', $generated['codes'][0]);
            return ['built' => $built, 'hash' => $generated['hashes'][0]];
        })
    ->assert('the spent record still resolves', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findByHash('u1', $state->getSubject()['hash']), CTGTestPredicates::isNotNull())
    ->assert('used_at is set, which is what the distinction rests on', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->findByHash('u1', $state->getSubject()['hash'])['used_at'], CTGTestPredicates::equals(5000))
    ;

// ── Regeneration invalidates the previous set ──────────────────

$pipelines[] = CTGTest::init('a second code set replaces the first — the first set no longer redeems; only the second does')
    ->stage('issue a set, then issue another over it', function (CTGTestState $state) use ($rcBuild) {
            $built = $rcBuild();
            $first = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $first['hashes']);
            $second = $built['service']->generate();
            $built['storage']->replaceAllForUser('u1', $second['hashes']);
            return ['built' => $built, 'first' => $first, 'second' => $second];
        })
    ->assert('the two sets are different', fn(CTGTestState $state) => $state->getSubject()['first']['codes'] === $state->getSubject()['second']['codes'], CTGTestPredicates::isFalse())
    ->assert('a code from the first set no longer redeems', fn(CTGTestState $state) => $rcType(fn() => $state->getSubject()['built']['service']->redeem('u1', $state->getSubject()['first']['codes'][0])), CTGTestPredicates::equals('RECOVERY_CODE_INVALID'))
    ->assert('a code from the second set redeems', fn(CTGTestState $state) => $rcType(fn() => $state->getSubject()['built']['service']->redeem('u1', $state->getSubject()['second']['codes'][0])), CTGTestPredicates::equals('NO_THROW'))
    ->assert('only the second set is stored', fn(CTGTestState $state) => $state->getSubject()['built']['storage']->countUnused('u1'), CTGTestPredicates::equals(9))
    ;

return $pipelines;

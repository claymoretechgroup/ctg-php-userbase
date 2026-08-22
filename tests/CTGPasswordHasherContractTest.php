<?php
declare(strict_types=1);

// Conformance: Password Hasher Contract.
//
// Design doc "Conformance Test Cases" -> "Password Hasher Contract".
// Three cases, each a property of "one bound hasher" — so each runs
// against the production Util\CTGPasswordHasher AND, where the fake can
// exhibit the property, against the bound double, since the contract is
// on the port and not on one implementation of it.
//
// The parity case is the one the doc's parameter-parity double exists
// for: CTGCountingHasher's "hash: dummy" carries no algorithm field to
// compare, so parity is asserted on CTGParityHasher and on the real
// hasher, not on the counting one.
//
// All-fakes: the production hasher is constructed against a scripted
// random source, so even its memoized dummy is deterministic. No clock,
// no storage, no wall-clock measurement — the doc is explicit that none
// is required or expected.

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Testing\CTGCountingHasher;
use CTG\Userbase\Testing\CTGParityHasher;
use CTG\Userbase\Testing\CTGScriptedRandom;
use CTG\Userbase\Util\CTGPasswordHasher;

$pipelines = [];

// The algorithm-and-cost prefix of a self-describing hash string: every
// $-delimited field except the salt and the digest, which are the last
// two. This is the "algorithm identifier and every cost parameter"
// the doc names — memory, time, parallelism — plus the salt LENGTH,
// which is compared separately because the salt value itself differs.
$phcPrefix = static function (string $hash): array {
    $fields = explode('$', $hash);
    return array_slice($fields, 0, max(0, count($fields) - 2));
};

$phcSaltLength = static function (string $hash): int {
    $fields = explode('$', $hash);
    return count($fields) >= 2 ? strlen($fields[count($fields) - 2]) : 0;
};

// ── dummyHash() is stable for the hasher's lifetime ────────────

$pipelines[] = CTGTest::init('dummyHash() called twice on one bound hasher — returns the identical string both times')
    ->stage('construct the production hasher', fn(CTGTestState $state) => CTGPasswordHasher::init([
            'random' => CTGScriptedRandom::init(['octets' => str_repeat("\x2A", 64)]),
        ]))
    ->assert('two calls return the identical string', fn(CTGTestState $state) => $state->getSubject()->dummyHash() === $state->getSubject()->dummyHash(), CTGTestPredicates::isTrue())
    ->assert('a third and fourth call agree with the first', fn(CTGTestState $state) => count(array_unique([
            $state->getSubject()->dummyHash(), $state->getSubject()->dummyHash(),
            $state->getSubject()->dummyHash(), $state->getSubject()->dummyHash(),
        ])), CTGTestPredicates::equals(1))
    ->assert('it is not affected by an intervening hash()', function (CTGTestState $state) {
            $before = $state->getSubject()->dummyHash();
            $state->getSubject()->hash('some password');
            return $before === $state->getSubject()->dummyHash();
        }, CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('dummyHash() is stable on the bound doubles too')
    ->stage('construct both doubles', fn(CTGTestState $state) => [
            'counting' => CTGCountingHasher::init(),
            'parity'   => CTGParityHasher::init(),
        ])
    ->assert('the counting hasher dummy is stable', fn(CTGTestState $state) => $state->getSubject()['counting']->dummyHash() === $state->getSubject()['counting']->dummyHash(), CTGTestPredicates::isTrue())
    ->assert('the parity hasher dummy is stable', fn(CTGTestState $state) => $state->getSubject()['parity']->dummyHash() === $state->getSubject()['parity']->dummyHash(), CTGTestPredicates::isTrue())
    ;

// ── Cost parity ────────────────────────────────────────────────

$pipelines[] = CTGTest::init('dummyHash() and hash("anything") — identical algorithm identifier and every cost parameter')
    ->stage('construct the production hasher', fn(CTGTestState $state) => CTGPasswordHasher::init([
            'random' => CTGScriptedRandom::init(['octets' => str_repeat("\x2A", 64)]),
        ]))
    ->assert('the algorithm-and-cost prefix is identical', fn(CTGTestState $state) => $phcPrefix($state->getSubject()->dummyHash()) === $phcPrefix($state->getSubject()->hash('anything')), CTGTestPredicates::isTrue())
    ->assert('the salt length is identical', fn(CTGTestState $state) => $phcSaltLength($state->getSubject()->dummyHash()) === $phcSaltLength($state->getSubject()->hash('anything')), CTGTestPredicates::isTrue())
    ->assert('parity holds against a second, different password too', fn(CTGTestState $state) => $phcPrefix($state->getSubject()->dummyHash()) === $phcPrefix($state->getSubject()->hash('a quite different password')), CTGTestPredicates::isTrue())
    ->assert('the dummy is nevertheless not equal to any real hash', fn(CTGTestState $state) => $state->getSubject()->dummyHash() === $state->getSubject()->hash('anything'), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('dummyHash() and hash("anything") — the parameter-parity double exhibits the same property')
    ->stage('construct the parity hasher', fn(CTGTestState $state) => CTGParityHasher::init())
    ->assert('the algorithm-and-cost prefix is identical', fn(CTGTestState $state) => $phcPrefix($state->getSubject()->dummyHash()) === $phcPrefix($state->getSubject()->hash('anything')), CTGTestPredicates::isTrue())
    ->assert('the salt length is identical', fn(CTGTestState $state) => $phcSaltLength($state->getSubject()->dummyHash()) === $phcSaltLength($state->getSubject()->hash('anything')), CTGTestPredicates::isTrue())
    ->assert('the prefix carries an algorithm identifier and a parseable cost', fn(CTGTestState $state) => $phcPrefix($state->getSubject()->hash('anything')), CTGTestPredicates::equals(['', CTGParityHasher::ALGORITHM, CTGParityHasher::VERSION, CTGParityHasher::COST]))
    ;

// ── No password verifies against the dummy ─────────────────────

$pipelines[] = CTGTest::init('verify("dummy", dummyHash()) — returns false. No password verifies against the dummy.')
    ->stage('construct the production hasher', fn(CTGTestState $state) => CTGPasswordHasher::init([
            'random' => CTGScriptedRandom::init(['octets' => str_repeat("\x2A", 64)]),
        ]))
    ->assert('the password "dummy" does not verify', fn(CTGTestState $state) => $state->getSubject()->verify('dummy', $state->getSubject()->dummyHash()), CTGTestPredicates::isFalse())
    ->assert('nor does the empty password', fn(CTGTestState $state) => $state->getSubject()->verify('', $state->getSubject()->dummyHash()), CTGTestPredicates::isFalse())
    ->assert('nor a handful of plausible guesses', fn(CTGTestState $state) => array_values(array_unique(array_map(
            fn(string $guess): bool => $state->getSubject()->verify($guess, $state->getSubject()->dummyHash()),
            ['dummy', 'DUMMY', 'password', 'hash: dummy', ' dummy', 'dummyHash']
        ))), CTGTestPredicates::equals([false]))
    ->assert('a real hash still verifies, so the hasher is not simply broken', fn(CTGTestState $state) => $state->getSubject()->verify('a real password', $state->getSubject()->hash('a real password')), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('verify("dummy", dummyHash()) — false on the bound doubles too')
    ->stage('construct both doubles', fn(CTGTestState $state) => [
            'counting' => CTGCountingHasher::init(),
            'parity'   => CTGParityHasher::init(),
        ])
    ->assert('the counting hasher rejects "dummy" — the space is what buys this', fn(CTGTestState $state) => $state->getSubject()['counting']->verify('dummy', $state->getSubject()['counting']->dummyHash()), CTGTestPredicates::isFalse())
    ->assert('the parity hasher rejects "dummy"', fn(CTGTestState $state) => $state->getSubject()['parity']->verify('dummy', $state->getSubject()['parity']->dummyHash()), CTGTestPredicates::isFalse())
    ;

return $pipelines;

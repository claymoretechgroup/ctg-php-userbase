<?php
declare(strict_types=1);

// Conformance: Password Policy.
//
// Design doc "Conformance Test Cases" -> "Password Policy". The section
// opens with a standing instruction — "Run each case against register,
// changePassword, and resetPassword; all three must produce the
// identical error for the identical input" — so every pipeline here runs
// its candidate password through all three flows and asserts on the set
// of outcomes rather than on one of them. A policy implemented in one
// flow and forgotten in another fails these cases at the point of
// comparison, which is where the doc puts the requirement.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

// Run one candidate password through register, changePassword and
// resetPassword under one policy configuration. Returns the three
// outcomes keyed by flow: a CTGUserbaseError when the flow rejected, or
// null when it accepted.
$ppOutcomes = static function (string $candidate, array $config = []): array {
    // register — a fresh address, so nothing but the policy can reject
    $registerWorld = Fixture::world(['config' => $config]);
    $register = Fixture::error(fn() => $registerWorld['auth']->register([
        'email' => 'fresh@example.com', 'password' => $candidate, 'ip' => '1.1.1.1',
    ]));

    // changePassword — a seeded active user and a correct current password
    $changeWorld = Fixture::world([
        'config' => $config,
        'users'  => [Fixture::userRecord()],
    ]);
    $change = Fixture::error(fn() => $changeWorld['auth']->changePassword([
        'actor'            => Fixture::actor(),
        'current_password' => Fixture::PASSWORD,
        'new_password'     => $candidate,
    ]));

    // resetPassword — a live emailed token for the same seeded user
    $resetWorld = Fixture::world([
        'config' => $config,
        'users'  => [Fixture::userRecord()],
    ]);
    $resetWorld['auth']->forgotPassword(['email' => Fixture::EMAIL, 'ip' => '1.1.1.1']);
    $token = Fixture::events($resetWorld['mailer'], Mailer::PASSWORD_RESET_LINK)[0]['data']['token'];
    $reset = Fixture::error(fn() => $resetWorld['auth']->resetPassword([
        'token' => $token, 'new_password' => $candidate, 'ip' => '1.1.1.1',
    ]));

    return ['register' => $register, 'changePassword' => $change, 'resetPassword' => $reset];
};

// The three outcomes as type names, 'ACCEPTED' where the flow accepted.
$ppTypes = static function (array $outcomes): array {
    return array_map(
        static fn(?CTGUserbaseError $one): string => $one === null ? 'ACCEPTED' : $one->type,
        $outcomes
    );
};

// The three failed-requirement lists, or null where none was reported.
$ppFailed = static function (array $outcomes): array {
    return array_map(
        static fn(?CTGUserbaseError $one): mixed => $one?->data['failed'] ?? null,
        $outcomes
    );
};

// One pipeline per doc case: the same three-flow comparison every time.
$ppCase = static function (
    string $label,
    string $candidate,
    string $expected,
    array $config = []
) use ($ppOutcomes, $ppTypes): CTGTest {
    return CTGTest::init($label)
        ->stage('run the candidate through register, changePassword and resetPassword', fn(CTGTestState $state) => $ppOutcomes($candidate, $config))
        ->assert('all three flows produced the identical outcome', fn(CTGTestState $state) => array_values(array_unique($ppTypes($state->getSubject()))), CTGTestPredicates::equals([$expected]))
        ->assert('register produced it', fn(CTGTestState $state) => $ppTypes($state->getSubject())['register'], CTGTestPredicates::equals($expected))
        ->assert('changePassword produced it', fn(CTGTestState $state) => $ppTypes($state->getSubject())['changePassword'], CTGTestPredicates::equals($expected))
        ->assert('resetPassword produced it', fn(CTGTestState $state) => $ppTypes($state->getSubject())['resetPassword'], CTGTestPredicates::equals($expected));
};

// ── Length, at the defaults ────────────────────────────────────

$pipelines[] = $ppCase(
    'Defaults, "correcthorsebatterystaple" — accepted. A long all-lowercase password with no digits and no symbols passes under the default policy.',
    'correcthorsebatterystaple',
    'ACCEPTED'
);

$pipelines[] = $ppCase(
    'Defaults, "short" (5 code points) — PASSWORD_TOO_SHORT',
    'short',
    'PASSWORD_TOO_SHORT'
);

$pipelines[] = $ppCase(
    'Defaults, exactly 12 code points — accepted (boundary)',
    str_repeat('a', 12),
    'ACCEPTED'
);

$pipelines[] = $ppCase(
    'Defaults, exactly 11 code points — PASSWORD_TOO_SHORT (boundary)',
    str_repeat('a', 11),
    'PASSWORD_TOO_SHORT'
);

$pipelines[] = $ppCase(
    'Defaults, exactly 256 code points — accepted (boundary)',
    str_repeat('a', 256),
    'ACCEPTED'
);

$pipelines[] = $ppCase(
    'Defaults, 257 code points — PASSWORD_TOO_LONG (boundary)',
    str_repeat('a', 257),
    'PASSWORD_TOO_LONG'
);

$pipelines[] = $ppCase(
    'password_max_length: 4096 configured, 300 code points — PASSWORD_TOO_LONG. The 256 ceiling is enforced regardless of configuration.',
    str_repeat('a', 300),
    'PASSWORD_TOO_LONG',
    ['password_max_length' => 4096]
);

// ── Composition, one requirement at a time ─────────────────────

$pipelines[] = CTGTest::init('password_require_uppercase: true, "alllowercase123!" — PASSWORD_POLICY_VIOLATION with details.failed equal to ["uppercase"]')
    ->stage('run the candidate through all three flows', fn(CTGTestState $state) => $ppOutcomes('alllowercase123!', ['password_require_uppercase' => true]))
    ->assert('all three rejected with PASSWORD_POLICY_VIOLATION', fn(CTGTestState $state) => array_values(array_unique($ppTypes($state->getSubject()))), CTGTestPredicates::equals(['PASSWORD_POLICY_VIOLATION']))
    ->assert('all three reported details.failed as ["uppercase"]', fn(CTGTestState $state) => array_values($ppFailed($state->getSubject())), CTGTestPredicates::equals([['uppercase'], ['uppercase'], ['uppercase']]))
    ;

$pipelines[] = CTGTest::init('password_require_lowercase: true, "ALLUPPERCASE123!" — PASSWORD_POLICY_VIOLATION, details.failed is ["lowercase"]')
    ->stage('run the candidate through all three flows', fn(CTGTestState $state) => $ppOutcomes('ALLUPPERCASE123!', ['password_require_lowercase' => true]))
    ->assert('all three rejected with PASSWORD_POLICY_VIOLATION', fn(CTGTestState $state) => array_values(array_unique($ppTypes($state->getSubject()))), CTGTestPredicates::equals(['PASSWORD_POLICY_VIOLATION']))
    ->assert('all three reported details.failed as ["lowercase"]', fn(CTGTestState $state) => array_values($ppFailed($state->getSubject())), CTGTestPredicates::equals([['lowercase'], ['lowercase'], ['lowercase']]))
    ;

$pipelines[] = CTGTest::init('password_require_digit: true, "nodigitshere!!!!" — PASSWORD_POLICY_VIOLATION, details.failed is ["digit"]')
    ->stage('run the candidate through all three flows', fn(CTGTestState $state) => $ppOutcomes('nodigitshere!!!!', ['password_require_digit' => true]))
    ->assert('all three rejected with PASSWORD_POLICY_VIOLATION', fn(CTGTestState $state) => array_values(array_unique($ppTypes($state->getSubject()))), CTGTestPredicates::equals(['PASSWORD_POLICY_VIOLATION']))
    ->assert('all three reported details.failed as ["digit"]', fn(CTGTestState $state) => array_values($ppFailed($state->getSubject())), CTGTestPredicates::equals([['digit'], ['digit'], ['digit']]))
    ;

$pipelines[] = CTGTest::init('password_require_special: true, "nospecials12345" — PASSWORD_POLICY_VIOLATION, details.failed is ["special"]')
    ->stage('run the candidate through all three flows', fn(CTGTestState $state) => $ppOutcomes('nospecials12345', ['password_require_special' => true]))
    ->assert('all three rejected with PASSWORD_POLICY_VIOLATION', fn(CTGTestState $state) => array_values(array_unique($ppTypes($state->getSubject()))), CTGTestPredicates::equals(['PASSWORD_POLICY_VIOLATION']))
    ->assert('all three reported details.failed as ["special"]', fn(CTGTestState $state) => array_values($ppFailed($state->getSubject())), CTGTestPredicates::equals([['special'], ['special'], ['special']]))
    ;

$pipelines[] = CTGTest::init('All four flags true, "alllowercaseonly" — details.failed contains exactly uppercase, digit and special, and lowercase is absent because it was satisfied')
    ->stage('run the candidate under all four requirements', fn(CTGTestState $state) => $ppOutcomes('alllowercaseonly', [
            'password_require_uppercase' => true,
            'password_require_lowercase' => true,
            'password_require_digit'     => true,
            'password_require_special'   => true,
        ]))
    ->assert('all three rejected with PASSWORD_POLICY_VIOLATION', fn(CTGTestState $state) => array_values(array_unique($ppTypes($state->getSubject()))), CTGTestPredicates::equals(['PASSWORD_POLICY_VIOLATION']))
    ->assert('every enabled failing requirement is reported in one response', fn(CTGTestState $state) => $ppFailed($state->getSubject())['register'], CTGTestPredicates::equals(['uppercase', 'digit', 'special']))
    ->assert('lowercase is absent because it was satisfied', fn(CTGTestState $state) => in_array('lowercase', (array) $ppFailed($state->getSubject())['register'], true), CTGTestPredicates::isFalse())
    ->assert('all three flows reported the same failed list', fn(CTGTestState $state) => array_values(array_unique(array_map(
            static fn(mixed $one): string => json_encode($one),
            $ppFailed($state->getSubject())
        ))), CTGTestPredicates::equals([json_encode(['uppercase', 'digit', 'special'])]))
    ;

$pipelines[] = CTGTest::init('All four flags false, "aaaaaaaaaaaa" — accepted; details.failed can never be produced because no requirement is evaluated')
    ->stage('run the candidate at the composition-free defaults', fn(CTGTestState $state) => $ppOutcomes(str_repeat('a', 12)))
    ->assert('all three accepted', fn(CTGTestState $state) => array_values(array_unique($ppTypes($state->getSubject()))), CTGTestPredicates::equals(['ACCEPTED']))
    ->assert('no failed list was produced anywhere', fn(CTGTestState $state) => array_values($ppFailed($state->getSubject())), CTGTestPredicates::equals([null, null, null]))
    ;

$pipelines[] = $ppCase(
    'password_require_uppercase: true, a password whose only uppercase character is non-ASCII (a Cyrillic capital) — accepted; "letter" is a Unicode category, not an ASCII range',
    'lowercase' . "\u{042F}" . '12',
    'ACCEPTED',
    ['password_require_uppercase' => true]
);

$pipelines[] = $ppCase(
    'Length checks precede composition checks: password_require_digit: true with a 5-code-point password containing no digit — PASSWORD_TOO_SHORT, not PASSWORD_POLICY_VIOLATION',
    'short',
    'PASSWORD_TOO_SHORT',
    ['password_require_digit' => true]
);

return $pipelines;

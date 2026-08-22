<?php
declare(strict_types=1);

// Conformance: Login.
//
// Design doc "Conformance Test Cases" -> "Login". One pipeline per case,
// in doc order: the completed branch and its token shape, the SessionState
// split, the three list claims, the MFA challenge branch, the two
// indistinguishable credential failures, the two status rejections, and
// the new-device notification.
//
// The Login result is the library's one discriminated union, so every
// pipeline that touches a branch asserts the branch's EXACT key set —
// `mfa_required` true with {mfa_token, mfa_expires_at}, false with
// {user, state}, and nothing carried across.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$lgDevice = ['ip' => '1.1.1.1', 'user_agent' => 'UA'];

$lgInput = static function (array $overrides = []) use ($lgDevice): array {
    return array_merge([
        'email'    => Fixture::EMAIL,
        'password' => Fixture::PASSWORD,
    ], $lgDevice, $overrides);
};

// A world holding one user, seeded from the fixture record.
$lgWorld = static function (array $userOverrides = [], array $options = []): array {
    return Fixture::world(array_merge(
        ['users' => [Fixture::userRecord($userOverrides)]],
        $options
    ));
};

$pipelines[] = CTGTest::init('Active user, correct password, totp_enabled: false — {mfa_required: false, user, state} with a full-scope access token and a refresh token, and a successful attempt is recorded')
    ->stage('log in', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld();
            $world['result'] = $world['auth']->login($lgInput());
            return $world;
        })
    ->assert('the completed branch carries exactly its three keys', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['mfa_required', 'user', 'state']))
    ->assert('mfa_required is false', fn(CTGTestState $state) => $state->getSubject()['result']['mfa_required'], CTGTestPredicates::isFalse())
    ->assert('the state is the SessionState shape', fn(CTGTestState $state) => array_keys($state->getSubject()['result']['state']), CTGTestPredicates::equals(['access_token', 'access_expires_at', 'refresh_token', 'refresh_expires_at']))
    ->assert('the access token verifies with scope full', fn(CTGTestState $state) => $state->getSubject()['jwt']->verify($state->getSubject()['result']['state']['access_token'])['scope'], CTGTestPredicates::equals('full'))
    ->assert('access_expires_at is now + access_ttl', fn(CTGTestState $state) => $state->getSubject()['result']['state']['access_expires_at'], CTGTestPredicates::equals(Fixture::NOW + 900))
    ->assert('a refresh token record was minted for the user', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(1))
    ->assert('the refresh token in the state is that record preimage', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findByHash(hash('sha256', $state->getSubject()['result']['state']['refresh_token'])), CTGTestPredicates::isNotNull())
    ->assert('a successful attempt was recorded', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->countFailuresSince(Fixture::EMAIL, 0), CTGTestPredicates::equals(0))
    ->assert('and the attempt storage was written', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->calls('record'), CTGTestPredicates::greaterThan(0))
    ;

$pipelines[] = CTGTest::init('The returned state contains no user fields, and the returned user contains no token fields — the two are separate')
    ->stage('log in', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld();
            $world['result'] = $world['auth']->login($lgInput());
            return $world;
        })
    ->assert('the state carries exactly the four SessionState keys', fn(CTGTestState $state) => array_keys($state->getSubject()['result']['state']), CTGTestPredicates::equals(['access_token', 'access_expires_at', 'refresh_token', 'refresh_expires_at']))
    ->assert('the user carries exactly the seven profile keys', fn(CTGTestState $state) => array_keys($state->getSubject()['result']['user']), CTGTestPredicates::equals(['id', 'email', 'name', 'roles', 'group_ids', 'totp_enabled', 'email_verified']))
    ->assert('no user field leaked into the state', fn(CTGTestState $state) => array_values(array_intersect(
            array_keys($state->getSubject()['result']['state']),
            ['id', 'email', 'name', 'roles', 'group_ids', 'totp_enabled', 'email_verified', 'sub']
        )), CTGTestPredicates::equals([]))
    ->assert('no token field leaked into the user', fn(CTGTestState $state) => array_values(array_intersect(
            array_keys($state->getSubject()['result']['user']),
            ['access_token', 'access_expires_at', 'refresh_token', 'refresh_expires_at', 'token']
        )), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The access token three list claims equal resolveGrants(user.roles, user.group_ids) — permissions, scoped_permissions and group_ids, each present even when empty')
    ->stage('log in a user who belongs to a group', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld(['group_ids' => [1]], ['groups' => [['name' => 'engineering', 'roles' => ['user']]]]);
            $world['result'] = $world['auth']->login($lgInput());
            $world['claims'] = $world['jwt']->verify($world['result']['state']['access_token']);
            $world['user']   = $world['users']->findById('u1');
            return $world;
        })
    ->assert('all three list claims are present', fn(CTGTestState $state) => array_values(array_intersect(
            ['permissions', 'scoped_permissions', 'group_ids'],
            array_keys($state->getSubject()['claims'])
        )), CTGTestPredicates::equals(['permissions', 'scoped_permissions', 'group_ids']))
    ->assert('permissions equals the resolved grant', fn(CTGTestState $state) => $state->getSubject()['claims']['permissions'] === $state->getSubject()['permission_service']->resolveGrants(
            $state->getSubject()['user']['roles'],
            $state->getSubject()['user']['group_ids']
        )['permissions'], CTGTestPredicates::isTrue())
    ->assert('scoped_permissions equals the resolved grant', fn(CTGTestState $state) => $state->getSubject()['claims']['scoped_permissions'] === $state->getSubject()['permission_service']->resolveGrants(
            $state->getSubject()['user']['roles'],
            $state->getSubject()['user']['group_ids']
        )['scoped_permissions'], CTGTestPredicates::isTrue())
    ->assert('group_ids equals the resolved grant', fn(CTGTestState $state) => $state->getSubject()['claims']['group_ids'] === $state->getSubject()['permission_service']->resolveGrants(
            $state->getSubject()['user']['roles'],
            $state->getSubject()['user']['group_ids']
        )['group_ids'], CTGTestPredicates::isTrue())
    ->assert('the memberships reached the token', fn(CTGTestState $state) => $state->getSubject()['claims']['group_ids'], CTGTestPredicates::equals([1]))
    ;

$pipelines[] = CTGTest::init('Active user, correct password, totp_enabled: true — {mfa_required: true, mfa_token, mfa_expires_at}, scope mfa_pending, three empty list claims even for a group member, and no refresh token record')
    ->stage('log in an MFA-enabled group member', function (CTGTestState $state) use ($lgInput) {
            $world = Fixture::world([
                'users'  => [Fixture::mfaUserRecord(['group_ids' => [1]])],
                'groups' => [['name' => 'engineering', 'roles' => ['user']]],
            ]);
            $world['result'] = $world['auth']->login($lgInput());
            $world['claims'] = $world['jwt']->verify($world['result']['mfa_token'], 'mfa_pending');
            return $world;
        })
    ->assert('the challenge branch carries exactly its three keys', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['mfa_required', 'mfa_token', 'mfa_expires_at']))
    ->assert('mfa_required is true', fn(CTGTestState $state) => $state->getSubject()['result']['mfa_required'], CTGTestPredicates::isTrue())
    ->assert('the challenge branch carries no user and no state', fn(CTGTestState $state) => array_values(array_intersect(['user', 'state'], array_keys($state->getSubject()['result']))), CTGTestPredicates::equals([]))
    ->assert('the token scope is mfa_pending', fn(CTGTestState $state) => $state->getSubject()['claims']['scope'], CTGTestPredicates::equals('mfa_pending'))
    ->assert('mfa_expires_at is now + mfa_pending_ttl', fn(CTGTestState $state) => $state->getSubject()['result']['mfa_expires_at'], CTGTestPredicates::equals(Fixture::NOW + 300))
    ->assert('all three list claims are the empty list — including for a user who belongs to groups', fn(CTGTestState $state) => [
            $state->getSubject()['claims']['permissions'],
            $state->getSubject()['claims']['scoped_permissions'],
            $state->getSubject()['claims']['group_ids'],
        ], CTGTestPredicates::equals([[], [], []]))
    ->assert('no refresh token record was created', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('a used_jtis record was opened for the challenge', fn(CTGTestState $state) => $state->getSubject()['used_jtis']->find($state->getSubject()['claims']['jti']), CTGTestPredicates::isNotNull())
    ;

$pipelines[] = CTGTest::init('Unknown email — INVALID_CREDENTIALS; the counting hasher recorded exactly one verify call, against the dummy hash')
    ->stage('log in an address nothing holds', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->login($lgInput(['email' => 'nobody@example.com'])));
            return $world;
        })
    ->assert('rejected as INVALID_CREDENTIALS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ->assert('exactly one verify call was made', fn(CTGTestState $state) => $state->getSubject()['hasher']->verifyCalls(), CTGTestPredicates::equals(1))
    ->assert('and the dummy hash was the thing verified against', fn(CTGTestState $state) => $state->getSubject()['hasher']->calls('dummyHash'), CTGTestPredicates::equals(1))
    ->assert('a failed attempt was recorded', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->countFailuresSince('nobody@example.com', 0), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('Known email, wrong password — INVALID_CREDENTIALS; exactly one verify call')
    ->stage('log in with the wrong password', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld();
            $world['type'] = Fixture::type(fn() => $world['auth']->login($lgInput(['password' => 'wrongpasswordentirely'])));
            return $world;
        })
    ->assert('rejected as INVALID_CREDENTIALS', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ->assert('exactly one verify call was made', fn(CTGTestState $state) => $state->getSubject()['hasher']->verifyCalls(), CTGTestPredicates::equals(1))
    ->assert('the dummy hash was not reached for — a real hash was available', fn(CTGTestState $state) => $state->getSubject()['hasher']->calls('dummyHash'), CTGTestPredicates::equals(0))
    ->assert('a failed attempt was recorded', fn(CTGTestState $state) => $state->getSubject()['login_attempts']->countFailuresSince(Fixture::EMAIL, 0), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('The unknown-email and wrong-password cases return the identical error type and message')
    ->stage('run both rejections', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $unknownWorld = $lgWorld();
            $unknown = Fixture::error(fn() => $unknownWorld['auth']->login($lgInput(['email' => 'nobody@example.com'])));
            $wrongWorld = $lgWorld();
            $wrong = Fixture::error(fn() => $wrongWorld['auth']->login($lgInput(['password' => 'wrongpasswordentirely'])));
            return ['unknown' => $unknown, 'wrong' => $wrong];
        })
    ->assert('the types are identical', fn(CTGTestState $state) => $state->getSubject()['unknown']?->type === $state->getSubject()['wrong']?->type, CTGTestPredicates::isTrue())
    ->assert('the messages are identical', fn(CTGTestState $state) => $state->getSubject()['unknown']?->msg === $state->getSubject()['wrong']?->msg, CTGTestPredicates::isTrue())
    ->assert('the details are identical', fn(CTGTestState $state) => $state->getSubject()['unknown']?->data === $state->getSubject()['wrong']?->data, CTGTestPredicates::isTrue())
    ->assert('and the type is INVALID_CREDENTIALS', fn(CTGTestState $state) => $state->getSubject()['unknown']?->type, CTGTestPredicates::equals('INVALID_CREDENTIALS'))
    ;

$pipelines[] = CTGTest::init('locked user with the correct password — rejected, ACCOUNT_LOCKED')
    ->stage('log a locked account in', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld(['status' => 'locked']);
            $world['type'] = Fixture::type(fn() => $world['auth']->login($lgInput()));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('no session was minted', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(0))
    ->assert('and the stored status is untouched', fn(CTGTestState $state) => $state->getSubject()['users']->modifiedIds(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('pending user with the correct password — rejected, ACCOUNT_PENDING')
    ->stage('log a pending account in', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld(['status' => 'pending', 'email_verified_at' => null]);
            $world['type'] = Fixture::type(fn() => $world['auth']->login($lgInput()));
            return $world;
        })
    ->assert('rejected as ACCOUNT_PENDING', fn(CTGTestState $state) => $state->getSubject()['type'], CTGTestPredicates::equals('ACCOUNT_PENDING'))
    ->assert('no session was minted', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('First login from a device whose ip and user_agent match no existing active refresh token — the mailer recorded NEW_DEVICE_LOGIN')
    ->stage('log in from a device nothing has seen', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld();
            $world['auth']->login($lgInput());
            return $world;
        })
    ->assert('exactly one NEW_DEVICE_LOGIN was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)), CTGTestPredicates::equals(1))
    ->assert('addressed to the account address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)[0]['data']), CTGTestPredicates::equals(['ip', 'user_agent', 'at']))
    ->assert('with the submitted device values and the clock', fn(CTGTestState $state) => array_values(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)[0]['data']), CTGTestPredicates::equals(['1.1.1.1', 'UA', Fixture::NOW]))
    ;

$pipelines[] = CTGTest::init('Second login from the identical device — no NEW_DEVICE_LOGIN')
    ->stage('log in twice from the same device', function (CTGTestState $state) use ($lgWorld, $lgInput) {
            $world = $lgWorld();
            $world['auth']->login($lgInput());
            $world['auth']->login($lgInput());
            return $world;
        })
    ->assert('only the first login notified', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)), CTGTestPredicates::equals(1))
    ->assert('a login from a different device does notify', function (CTGTestState $state) use ($lgInput) {
            $state->getSubject()['auth']->login($lgInput(['user_agent' => 'Other UA']));
            return count(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN));
        }, CTGTestPredicates::equals(2))
    ;

return $pipelines;

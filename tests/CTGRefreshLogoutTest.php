<?php
declare(strict_types=1);

// Conformance: Refresh and Logout.
//
// Design doc "Conformance Test Cases" -> "Refresh and Logout". The reuse
// path is the dense part of this section: the error carries
// `revoked_count` and `user_id` because the catch frame holds no record,
// and several cases exist purely to fail an implementation that
// recomputes either. Those are asserted as the doc states them — the
// thrown value and the dispatched value compared to each other, and the
// storage call counts read off the doubles.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$rlDevice = ['ip' => '1.1.1.1', 'user_agent' => 'UA'];

// A world holding one active user and one live session for them.
$rlSession = static function (array $userOverrides = []) use ($rlDevice): array {
    $world = Fixture::world(['users' => [Fixture::userRecord($userOverrides)]]);
    $world['session'] = $world['auth']->login(array_merge([
        'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD,
    ], $rlDevice));
    $world['token'] = $world['session']['state']['refresh_token'];
    return $world;
};

$rlRefresh = static function (array $world, string $token) use ($rlDevice): array {
    return $world['auth']->refresh(array_merge(['refresh_token' => $token], $rlDevice));
};

$pipelines[] = CTGTest::init('Valid refresh token — {user, state} with a new access token and a new refresh token; the old refresh token is revoked')
    ->stage('refresh a live session', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $world['spent'] = $world['refresh_tokens']->findByHash(hash('sha256', $world['token']));
            $world['result'] = $rlRefresh($world, $world['token']);
            return $world;
        })
    ->assert('the result is the Authenticated shape and carries no mfa_required', fn(CTGTestState $state) => array_keys($state->getSubject()['result']), CTGTestPredicates::equals(['user', 'state']))
    ->assert('the access token is new', fn(CTGTestState $state) => $state->getSubject()['result']['state']['access_token'] === $state->getSubject()['session']['state']['access_token'], CTGTestPredicates::isFalse())
    ->assert('the refresh token is new', fn(CTGTestState $state) => $state->getSubject()['result']['state']['refresh_token'] === $state->getSubject()['token'], CTGTestPredicates::isFalse())
    ->assert('the old refresh token is revoked', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findById($state->getSubject()['spent']['id'])['revoked_at'], CTGTestPredicates::isNotNull())
    ->assert('and the user holds exactly one active token', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('The returned state.refresh_token is the successor plaintext, and it matches the record whose parent_id is the spent token id — a case that fails any implementation confusing a record id with a plaintext token')
    ->stage('refresh, then look the successor up by its hash', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $world['spent'] = $world['refresh_tokens']->findByHash(hash('sha256', $world['token']));
            $world['result'] = $rlRefresh($world, $world['token']);
            $world['successor'] = $world['refresh_tokens']->findByHash(
                hash('sha256', $world['result']['state']['refresh_token'])
            );
            return $world;
        })
    ->assert('the returned plaintext hashes to a stored record', fn(CTGTestState $state) => $state->getSubject()['successor'], CTGTestPredicates::isNotNull())
    ->assert('that record parent_id is the spent token id', fn(CTGTestState $state) => $state->getSubject()['successor']['parent_id'] === $state->getSubject()['spent']['id'], CTGTestPredicates::isTrue())
    ->assert('and the spent record replaced_by_id points at it', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findById($state->getSubject()['spent']['id'])['replaced_by_id'] === $state->getSubject()['successor']['id'], CTGTestPredicates::isTrue())
    ->assert('the returned value is a plaintext token, not a record id', fn(CTGTestState $state) => $state->getSubject()['result']['state']['refresh_token'] === $state->getSubject()['successor']['id'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('Previously rotated refresh token — rejected, REFRESH_TOKEN_REUSED, the chain is revoked, and the mailer recorded REFRESH_REUSE_DETECTED')
    ->stage('rotate once, then replay the spent token', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $rlRefresh($world, $world['token']);
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            return $world;
        })
    ->assert('rejected as REFRESH_TOKEN_REUSED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('nothing in the chain is live any more', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ->assert('exactly one REFRESH_REUSE_DETECTED was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::REFRESH_REUSE_DETECTED)), CTGTestPredicates::equals(1))
    ->assert('addressed to the account address', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::REFRESH_REUSE_DETECTED)[0]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ->assert('carrying exactly the Mail Events payload keys', fn(CTGTestState $state) => array_keys(Fixture::events($state->getSubject()['mailer'], Mailer::REFRESH_REUSE_DETECTED)[0]['data']), CTGTestPredicates::equals(['at', 'revoked_count']))
    ;

$pipelines[] = CTGTest::init('revoked_count is carried, not recomputed: with four live tokens and one rotation, the thrown details.revoked_count and the dispatched revoked_count are the same number')
    ->stage('build four live tokens, rotate one, replay it', function (CTGTestState $state) use ($rlSession, $rlRefresh, $rlDevice) {
            $world = $rlSession();
            // Three more chains, so the user holds four live tokens
            for ($extra = 0; $extra < 3; $extra++) {
                $world['token_lifecycle']->issueRefreshToken('u1', $rlDevice);
            }
            $world['liveBefore'] = count($world['refresh_tokens']->listActiveByUser('u1', Fixture::NOW));
            $rlRefresh($world, $world['token']);
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            return $world;
        })
    ->assert('four tokens were live before the rotation', fn(CTGTestState $state) => $state->getSubject()['liveBefore'], CTGTestPredicates::equals(4))
    ->assert('the error carries revoked_count', fn(CTGTestState $state) => array_key_exists('revoked_count', (array) $state->getSubject()['error']?->data), CTGTestPredicates::isTrue())
    ->assert('the dispatched event carries the SAME number', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::REFRESH_REUSE_DETECTED)[0]['data']['revoked_count'] === $state->getSubject()['error']?->data['revoked_count'], CTGTestPredicates::isTrue())
    ->assert('and it counts what revokeChain ended in that call — the one live successor, not the whole chain', fn(CTGTestState $state) => $state->getSubject()['error']?->data['revoked_count'], CTGTestPredicates::equals(1))
    ->assert('the untouched chains are still live', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(3))
    ;

$pipelines[] = CTGTest::init('user_id is carried too, and the mail reaches the right account: with two users each holding a chain, replaying user A spent token addresses A')
    ->stage('two users, two chains, replay the first user token', function (CTGTestState $state) use ($rlRefresh, $rlDevice) {
            $world = Fixture::world(['users' => [
                Fixture::userRecord(['id' => 'u1', 'email' => 'alice@example.com']),
                Fixture::userRecord(['id' => 'u2', 'email' => 'bob@example.com']),
            ]]);
            $alice = $world['token_lifecycle']->issueRefreshToken('u1', $rlDevice);
            $world['token_lifecycle']->issueRefreshToken('u2', $rlDevice);
            $rlRefresh($world, $alice['token']);
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $alice['token']));
            return $world;
        })
    ->assert('the error carries A id', fn(CTGTestState $state) => $state->getSubject()['error']?->data['user_id'], CTGTestPredicates::equals('u1'))
    ->assert('the mail is addressed to A address — not B, and not whoever presented the token', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::REFRESH_REUSE_DETECTED)[0]['recipient'], CTGTestPredicates::equals('alice@example.com'))
    ->assert('B chain is untouched', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u2', Fixture::NOW)), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('Exactly one storage read in the catch path: the catch performs one users.findById and zero refresh-token reads of its own')
    ->stage('replay a spent token and count the storage calls', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $rlRefresh($world, $world['token']);
            $world['usersBefore']   = $world['users']->calls('findById');
            $world['byHashBefore']  = $world['refresh_tokens']->calls('findByHash');
            $world['byIdBefore']    = $world['refresh_tokens']->calls('findById');
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            return $world;
        })
    ->assert('rejected as REFRESH_TOKEN_REUSED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('the whole rejection performed exactly one user lookup', fn(CTGTestState $state) => $state->getSubject()['users']->calls('findById') - $state->getSubject()['usersBefore'], CTGTestPredicates::equals(1))
    ->assert('the presented token was looked up once, by the rotation itself', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('findByHash') - $state->getSubject()['byHashBefore'], CTGTestPredicates::equals(1))
    ->assert('and the catch re-read no refresh token record by id', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('findById') - $state->getSubject()['byIdBefore'], CTGTestPredicates::equals(0))
    ;

$pipelines[] = CTGTest::init('The dispatch happens before the error is re-thrown: the event is present by the time the caller observes REFRESH_TOKEN_REUSED')
    ->stage('observe the mailer from inside the catch', function (CTGTestState $state) use ($rlSession, $rlRefresh, $rlDevice) {
            $world = $rlSession();
            $rlRefresh($world, $world['token']);
            $observed = null;
            try {
                $rlRefresh($world, $world['token']);
            } catch (\CTG\Userbase\CTGUserbaseError $error) {
                $observed = ['type' => $error->type, 'sent' => Fixture::eventNames($world['mailer'])];
            }
            $world['observed'] = $observed;
            return $world;
        })
    ->assert('the caller observed REFRESH_TOKEN_REUSED', fn(CTGTestState $state) => $state->getSubject()['observed']['type'], CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('and the event was already recorded at that moment', fn(CTGTestState $state) => in_array(Mailer::REFRESH_REUSE_DETECTED, $state->getSubject()['observed']['sent'], true), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('A deleted owner skips the dispatch and nothing else: the call still rejects with REFRESH_TOKEN_REUSED, the chain is still revoked, and the mailer recorded nothing')
    ->stage('rotate, delete the owner, then replay the spent token', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $rlRefresh($world, $world['token']);
            $world['users']->delete('u1');
            $world['mailerBefore'] = count($world['mailer']->sent());
            $world['thrown'] = null;
            try {
                $rlRefresh($world, $world['token']);
            } catch (\Throwable $error) {
                $world['thrown'] = $error;
            }
            return $world;
        })
    ->assert('the thrown value is a userbase error', fn(CTGTestState $state) => $state->getSubject()['thrown'], CTGTestPredicates::isInstanceOf(\CTG\Userbase\CTGUserbaseError::class))
    ->assert('no error other than REFRESH_TOKEN_REUSED escaped', fn(CTGTestState $state) => $state->getSubject()['thrown']?->type, CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('the chain is still revoked', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ->assert('and the mailer recorded nothing for the replay', fn(CTGTestState $state) => count($state->getSubject()['mailer']->sent()) === $state->getSubject()['mailerBefore'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('Presenting a spent token from an already-revoked chain — revoked_count 0, the event reports 0, user_id is still present and the mail still reaches the owner')
    ->stage('replay a spent token twice', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $rlRefresh($world, $world['token']);
            Fixture::error(fn() => $rlRefresh($world, $world['token']));
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            $world['events'] = Fixture::events($world['mailer'], Mailer::REFRESH_REUSE_DETECTED);
            return $world;
        })
    ->assert('the repeat presentation is REFRESH_TOKEN_REUSED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('revoked_count is 0 — nothing was live to end', fn(CTGTestState $state) => $state->getSubject()['error']?->data['revoked_count'], CTGTestPredicates::equals(0))
    ->assert('the second event reports 0 as well', fn(CTGTestState $state) => $state->getSubject()['events'][1]['data']['revoked_count'], CTGTestPredicates::equals(0))
    ->assert('user_id is still present', fn(CTGTestState $state) => $state->getSubject()['error']?->data['user_id'], CTGTestPredicates::equals('u1'))
    ->assert('and the mail still reached the owner — a repeat is still worth telling them about', fn(CTGTestState $state) => $state->getSubject()['events'][1]['recipient'], CTGTestPredicates::equals(Fixture::EMAIL))
    ;

$pipelines[] = CTGTest::init('With the mailer configured to throw, the reuse rejection still carries both detail values and the chain is still revoked — mail failure never changes the error')
    ->stage('arm the mailer to throw, then replay a spent token', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $rlRefresh($world, $world['token']);
            $world['mailer']->throwOnSend(true);
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            return $world;
        })
    ->assert('the rejection is unchanged', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ->assert('both detail values are still carried', fn(CTGTestState $state) => array_keys((array) $state->getSubject()['error']?->data), CTGTestPredicates::equals(['revoked_count', 'user_id']))
    ->assert('and the chain is still revoked', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('The 401 response for a reuse rejection contains no details field in either expose_error_details setting — neither user_id nor revoked_count can reach a client')
    ->stage('map the reuse error through the endpoint layer, both ways', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $rlRefresh($world, $world['token']);
            $error = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            return [
                'error'    => $error,
                'hidden'   => Fixture::http($world, false)->toHTTPError($error),
                'exposed'  => Fixture::http($world, true)->toHTTPError($error),
            ];
        })
    ->assert('both map to 401', fn(CTGTestState $state) => [$state->getSubject()['hidden']['status'], $state->getSubject()['exposed']['status']], CTGTestPredicates::equals([401, 401]))
    ->assert('neither envelope carries a details field', fn(CTGTestState $state) => array_values(array_filter(
            ['hidden', 'exposed'],
            fn(string $key): bool => is_array($state->getSubject()[$key]['envelope'])
                && array_key_exists('details', $state->getSubject()[$key]['envelope'])
        )), CTGTestPredicates::equals([]))
    ->assert('neither envelope mentions revoked_count', fn(CTGTestState $state) => str_contains(json_encode([$state->getSubject()['hidden'], $state->getSubject()['exposed']]), 'revoked_count'), CTGTestPredicates::isFalse())
    ->assert('neither envelope mentions user_id', fn(CTGTestState $state) => str_contains(json_encode([$state->getSubject()['hidden'], $state->getSubject()['exposed']]), 'user_id'), CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('Refresh for a user who has since been locked — rejected, ACCOUNT_LOCKED, and the newly minted successor is revoked')
    ->stage('lock the account, then refresh', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $world['users']->update('u1', ['status' => 'locked']);
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the successor was minted and then revoked — nothing is left live', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ->assert('and a successor really was minted before the check', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert'), CTGTestPredicates::equals(2))
    ;

$pipelines[] = CTGTest::init('Refresh for a user whose stored status is an unrecognized value — rejected, ACCOUNT_LOCKED, and the stored value is unchanged')
    ->stage('write an unrecognized status, then refresh', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $world['users']->update('u1', ['status' => 'quarantined']);
            $world['modifiedBefore'] = count($world['users']->modifiedIds());
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED — indistinguishably from a genuinely locked account', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('the stored value is unchanged', fn(CTGTestState $state) => $state->getSubject()['users']->findById('u1')['status'], CTGTestPredicates::equals('quarantined'))
    ->assert('and nothing wrote to the user record', fn(CTGTestState $state) => count($state->getSubject()['users']->modifiedIds()) === $state->getSubject()['modifiedBefore'], CTGTestPredicates::isTrue())
    ->assert('correcting the value restores the behaviour with no repair step', function (CTGTestState $state) {
            $state->getSubject()['users']->update('u1', ['status' => 'active']);
            return Fixture::type(fn() => $state->getSubject()['auth']->login([
                'email' => Fixture::EMAIL, 'password' => Fixture::PASSWORD, 'ip' => '1.1.1.1', 'user_agent' => 'UA',
            ]));
        }, CTGTestPredicates::equals('NO_THROW'))
    ;

$pipelines[] = CTGTest::init('Refresh for a user who has since been deleted — rejected, ACCOUNT_LOCKED')
    ->stage('delete the account, then refresh', function (CTGTestState $state) use ($rlSession, $rlRefresh) {
            $world = $rlSession();
            $world['users']->delete('u1');
            $world['error'] = Fixture::error(fn() => $rlRefresh($world, $world['token']));
            return $world;
        })
    ->assert('rejected as ACCOUNT_LOCKED', fn(CTGTestState $state) => $state->getSubject()['error']?->type, CTGTestPredicates::equals('ACCOUNT_LOCKED'))
    ->assert('nothing is left live', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('logout with a valid token — {status: "logged_out"} and the record is revoked')
    ->stage('log out a live session', function (CTGTestState $state) use ($rlSession) {
            $world = $rlSession();
            $world['record'] = $world['refresh_tokens']->findByHash(hash('sha256', $world['token']));
            $world['result'] = $world['auth']->logout(['refresh_token' => $world['token']]);
            return $world;
        })
    ->assert('the result is exactly {status: "logged_out"}', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'logged_out']))
    ->assert('the record is revoked', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findById($state->getSubject()['record']['id'])['revoked_at'], CTGTestPredicates::equals(Fixture::NOW))
    ->assert('and the token no longer refreshes', fn(CTGTestState $state) => Fixture::type(fn() => $state->getSubject()['auth']->refresh([
            'refresh_token' => $state->getSubject()['token'], 'ip' => '1.1.1.1', 'user_agent' => 'UA',
        ])), CTGTestPredicates::equals('REFRESH_TOKEN_REUSED'))
    ;

$pipelines[] = CTGTest::init('logout with an unknown token — the identical {status: "logged_out"} with no error. Logout does not report whether a session existed.')
    ->stage('log out a token nothing minted', function (CTGTestState $state) use ($rlSession) {
            $world = $rlSession();
            $world['result'] = $world['auth']->logout(['refresh_token' => str_repeat('f', 64)]);
            return $world;
        })
    ->assert('the result is identical', fn(CTGTestState $state) => $state->getSubject()['result'], CTGTestPredicates::equals(['status' => 'logged_out']))
    ->assert('and the live session was not disturbed', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('logout with an already-revoked token — the identical result')
    ->stage('log out twice', function (CTGTestState $state) use ($rlSession) {
            $world = $rlSession();
            $world['first']  = $world['auth']->logout(['refresh_token' => $world['token']]);
            $world['second'] = $world['auth']->logout(['refresh_token' => $world['token']]);
            return $world;
        })
    ->assert('the second call returns the identical result', fn(CTGTestState $state) => $state->getSubject()['second'], CTGTestPredicates::equals(['status' => 'logged_out']))
    ->assert('which is the same value the first returned', fn(CTGTestState $state) => $state->getSubject()['first'] === $state->getSubject()['second'], CTGTestPredicates::isTrue())
    ;

return $pipelines;

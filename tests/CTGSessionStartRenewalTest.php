<?php
declare(strict_types=1);

// Conformance: Session Start and Renewal.
//
// Design doc "Conformance Test Cases" -> "Session Start and Renewal".
// `startSession` and `renewSession` keep their positional design-doc
// signatures (Operation Mapping -> Auth Flows), so these pipelines call
// them directly rather than through `login` and `refresh` — which is the
// only way to reach `renewSession` with a refresh token the case minted
// itself and can compare against byte for byte.
//
// All-fakes: the shared world in CTGUserbaseFixture.

require_once __DIR__ . '/CTGUserbaseFixture.php';

use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Interfaces\Mailer;
use CTG\Userbase\Tests\CTGUserbaseFixture as Fixture;

$pipelines = [];

$ssDevice = ['ip' => '1.1.1.1', 'user_agent' => 'UA'];
$ssOther  = ['ip' => '9.9.9.9', 'user_agent' => 'Other UA'];

$ssWorld = static function (array $userOverrides = [], array $options = []): array {
    $world = Fixture::world(array_merge(
        ['users' => [Fixture::userRecord($userOverrides)]],
        $options
    ));
    $world['user'] = $world['users']->findById('u1');
    return $world;
};

$pipelines[] = CTGTest::init('startSession for a device whose ip and user_agent match no active refresh token — mints a chain with parent_id null, and the mailer recorded NEW_DEVICE_LOGIN')
    ->stage('start a session on a novel device', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld();
            $world['state'] = $world['auth']->startSession($world['user'], $ssDevice);
            $world['record'] = $world['refresh_tokens']->findByHash(hash('sha256', $world['state']['refresh_token']));
            return $world;
        })
    ->assert('the return is the SessionState shape', fn(CTGTestState $state) => array_keys($state->getSubject()['state']), CTGTestPredicates::equals(['access_token', 'access_expires_at', 'refresh_token', 'refresh_expires_at']))
    ->assert('a refresh record was minted for the plaintext returned', fn(CTGTestState $state) => $state->getSubject()['record'], CTGTestPredicates::isNotNull())
    ->assert('the chain starts with parent_id null', fn(CTGTestState $state) => $state->getSubject()['record']['parent_id'], CTGTestPredicates::isNull())
    ->assert('exactly one NEW_DEVICE_LOGIN was dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)), CTGTestPredicates::equals(1))
    ->assert('carrying the device values and the clock', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)[0]['data'], CTGTestPredicates::equals(['ip' => '1.1.1.1', 'user_agent' => 'UA', 'at' => Fixture::NOW]))
    ;

$pipelines[] = CTGTest::init('startSession for a device matching an existing active token — no NEW_DEVICE_LOGIN')
    ->stage('start two sessions on the same device', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld();
            $world['auth']->startSession($world['user'], $ssDevice);
            $world['auth']->startSession($world['user'], $ssDevice);
            return $world;
        })
    ->assert('only the first start notified', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)), CTGTestPredicates::equals(1))
    ->assert('two chains exist all the same', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(2))
    ->assert('a start on a different device does notify', function (CTGTestState $state) use ($ssOther) {
            $state->getSubject()['auth']->startSession($state->getSubject()['user'], $ssOther);
            return count(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN));
        }, CTGTestPredicates::equals(2))
    ;

$pipelines[] = CTGTest::init('Novelty is evaluated before minting: the very first startSession for a user with no tokens at all dispatches NEW_DEVICE_LOGIN. An implementation that mints first and then compares would find its own new token and suppress the notification.')
    ->stage('start the very first session the user has ever had', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld();
            $world['before'] = count($world['refresh_tokens']->listActiveByUser('u1', Fixture::NOW));
            $world['auth']->startSession($world['user'], $ssDevice);
            return $world;
        })
    ->assert('the user genuinely held no tokens beforehand', fn(CTGTestState $state) => $state->getSubject()['before'], CTGTestPredicates::equals(0))
    ->assert('and the notification was still dispatched', fn(CTGTestState $state) => count(Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN)), CTGTestPredicates::equals(1))
    ;

$pipelines[] = CTGTest::init('renewSession never dispatches NEW_DEVICE_LOGIN — asserted for a matching device, a matching-nothing device, and a chain renewed ten times in a row')
    ->stage('renew under all three shapes', function (CTGTestState $state) use ($ssWorld, $ssDevice, $ssOther) {
            $world = $ssWorld();

            // A chain whose record carries the familiar device values
            $matching = $world['token_lifecycle']->issueRefreshToken('u1', $ssDevice);
            $world['auth']->renewSession($world['user'], ['plaintext' => $matching['token'], 'record' => $matching['record']]);

            // A chain whose record carries values no other token holds
            $unmatched = $world['token_lifecycle']->issueRefreshToken('u1', $ssOther);
            $world['auth']->renewSession($world['user'], ['plaintext' => $unmatched['token'], 'record' => $unmatched['record']]);

            // The same chain renewed ten times in a row
            for ($renewal = 0; $renewal < 10; $renewal++) {
                $world['auth']->renewSession($world['user'], ['plaintext' => $matching['token'], 'record' => $matching['record']]);
            }
            return $world;
        })
    ->assert('the mailer records zero NEW_DEVICE_LOGIN events across all of them', fn(CTGTestState $state) => Fixture::events($state->getSubject()['mailer'], Mailer::NEW_DEVICE_LOGIN), CTGTestPredicates::equals([]))
    ->assert('and no mail at all was dispatched by renewal', fn(CTGTestState $state) => $state->getSubject()['mailer']->sent(), CTGTestPredicates::equals([]))
    ;

$pipelines[] = CTGTest::init('renewSession mints no refresh token: the refresh token in the returned state is byte-identical to the one passed in, and the total count of refresh token records is unchanged by the call')
    ->stage('mint a chain, then renew it', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld();
            $issued = $world['token_lifecycle']->issueRefreshToken('u1', $ssDevice);
            $world['issued'] = $issued;
            $world['insertsBefore'] = $world['refresh_tokens']->calls('insert');
            $world['state'] = $world['auth']->renewSession($world['user'], [
                'plaintext' => $issued['token'], 'record' => $issued['record'],
            ]);
            return $world;
        })
    ->assert('the returned refresh token is byte-identical to the one passed in', fn(CTGTestState $state) => $state->getSubject()['state']['refresh_token'] === $state->getSubject()['issued']['token'], CTGTestPredicates::isTrue())
    ->assert('no record was inserted by the renewal', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->calls('insert') === $state->getSubject()['insertsBefore'], CTGTestPredicates::isTrue())
    ->assert('the user still holds exactly one active token', fn(CTGTestState $state) => count($state->getSubject()['refresh_tokens']->listActiveByUser('u1', Fixture::NOW)), CTGTestPredicates::equals(1))
    ->assert('and a fresh access token was issued all the same', fn(CTGTestState $state) => $state->getSubject()['jwt']->verify($state->getSubject()['state']['access_token'])['scope'], CTGTestPredicates::equals('full'))
    ;

$pipelines[] = CTGTest::init('The refresh_expires_at in a renewed state equals the passed record expires_at — renewal does not extend the chain lifetime')
    ->stage('renew a chain that is already half spent', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld();
            $issued = $world['token_lifecycle']->issueRefreshToken('u1', $ssDevice);
            $world['issued'] = $issued;
            $world['clock']->set(Fixture::NOW + 600000);
            $world['state'] = $world['auth']->renewSession($world['user'], [
                'plaintext' => $issued['token'], 'record' => $issued['record'],
            ]);
            return $world;
        })
    ->assert('refresh_expires_at is the record own expiry', fn(CTGTestState $state) => $state->getSubject()['state']['refresh_expires_at'] === $state->getSubject()['issued']['record']['expires_at'], CTGTestPredicates::isTrue())
    ->assert('which is the original mint time plus refresh_ttl', fn(CTGTestState $state) => $state->getSubject()['state']['refresh_expires_at'], CTGTestPredicates::equals(Fixture::NOW + 1209600))
    ->assert('and not the renewal time plus refresh_ttl', fn(CTGTestState $state) => $state->getSubject()['state']['refresh_expires_at'] === Fixture::NOW + 600000 + 1209600, CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('startSession and renewSession both re-resolve permissions: with the user roles changed between two calls, the second access token carries the new permission set')
    ->stage('start, change the roles, then start and renew again', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld([], ['roles' => [
                ['name' => 'editor', 'permissions' => ['posts:read', 'posts:write'], 'scoped' => false],
            ]]);
            $first = $world['auth']->startSession($world['user'], $ssDevice);

            $world['users']->update('u1', ['roles' => ['user', 'editor']]);
            $changed = $world['users']->findById('u1');

            $second = $world['auth']->startSession($changed, $ssDevice);
            $issued = $world['token_lifecycle']->issueRefreshToken('u1', $ssDevice);
            $renewed = $world['auth']->renewSession($changed, [
                'plaintext' => $issued['token'], 'record' => $issued['record'],
            ]);

            return [
                'jwt'     => $world['jwt'],
                'first'   => $world['jwt']->verify($first['access_token'])['permissions'],
                'second'  => $world['jwt']->verify($second['access_token'])['permissions'],
                'renewed' => $world['jwt']->verify($renewed['access_token'])['permissions'],
            ];
        })
    ->assert('the first token carried nothing from the new role', fn(CTGTestState $state) => in_array('posts:write', $state->getSubject()['first'], true), CTGTestPredicates::isFalse())
    ->assert('the second startSession token carries the new permission set', fn(CTGTestState $state) => in_array('posts:write', $state->getSubject()['second'], true), CTGTestPredicates::isTrue())
    ->assert('and so does the renewed one — renewal re-resolves too', fn(CTGTestState $state) => in_array('posts:write', $state->getSubject()['renewed'], true), CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('startSession binds the session identity — the refresh record it returns carries access_jti equal to the jti claim of the access token it returned, and findByAccessJTI(that jti) returns that record')
    ->stage('start a session and read the binding back', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld();
            $world['state']  = $world['auth']->startSession($world['user'], $ssDevice);
            $world['claims'] = $world['jwt']->verify($world['state']['access_token'], 'full');
            $world['record'] = $world['refresh_tokens']->findByHash(hash('sha256', $world['state']['refresh_token']));
            $world['found']  = $world['refresh_tokens']->findByAccessJTI($world['claims']['jti']);
            return $world;
        })
    ->assert('the refresh record carries the access token jti', fn(CTGTestState $state) => $state->getSubject()['record']['access_jti'] === $state->getSubject()['claims']['jti'], CTGTestPredicates::isTrue())
    ->assert('findByAccessJTI returns a record', fn(CTGTestState $state) => $state->getSubject()['found'], CTGTestPredicates::isNotNull())
    ->assert('and it is that record', fn(CTGTestState $state) => $state->getSubject()['found']['id'] === $state->getSubject()['record']['id'], CTGTestPredicates::isTrue())
    ;

$pipelines[] = CTGTest::init('renewSession binds the successor — after a rotation the successor record access_jti is the renewed access token jti, and findByAccessJTI on the PREVIOUS access token jti no longer names the live record')
    ->stage('start a session, then rotate it through refresh', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld();
            $world['state']  = $world['auth']->startSession($world['user'], $ssDevice);
            $world['first']  = $world['jwt']->verify($world['state']['access_token'], 'full');
            $world['renewed'] = $world['auth']->refresh(array_merge(
                ['refresh_token' => $world['state']['refresh_token']],
                $ssDevice
            ))['state'];
            $world['second'] = $world['jwt']->verify($world['renewed']['access_token'], 'full');
            $world['live']   = $world['refresh_tokens']->findByHash(hash('sha256', $world['renewed']['refresh_token']));
            return $world;
        })
    ->assert('the successor record carries the renewed jti', fn(CTGTestState $state) => $state->getSubject()['live']['access_jti'] === $state->getSubject()['second']['jti'], CTGTestPredicates::isTrue())
    ->assert('findByAccessJTI on the renewed jti names the live record', fn(CTGTestState $state) => $state->getSubject()['refresh_tokens']->findByAccessJTI($state->getSubject()['second']['jti'])['id'] === $state->getSubject()['live']['id'], CTGTestPredicates::isTrue())
    ->assert('and the previous access token jti no longer names it', fn(CTGTestState $state) => ($state->getSubject()['refresh_tokens']->findByAccessJTI($state->getSubject()['first']['jti']) ?? ['id' => null])['id'] === $state->getSubject()['live']['id'], CTGTestPredicates::isFalse())
    ;

$pipelines[] = CTGTest::init('findByAccessJTI of a jti no token was issued with — returns null')
    ->stage('ask for a jti nothing minted', function (CTGTestState $state) use ($ssWorld, $ssDevice) {
            $world = $ssWorld();
            $world['auth']->startSession($world['user'], $ssDevice);
            $world['found'] = $world['refresh_tokens']->findByAccessJTI(str_repeat('f', 32));
            return $world;
        })
    ->assert('nothing came back', fn(CTGTestState $state) => $state->getSubject()['found'], CTGTestPredicates::isNull())
    ;

return $pipelines;

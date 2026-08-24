<?php
declare(strict_types=1);

// Conformance: Endpoint Layer — the three cookie operations.
//
// Design doc "Conformance Test Cases" -> "Endpoint Layer", the last six
// bullets of the Cookie behavior block. `refreshCookie` and
// `clearRefreshCookie` are CTGUserbaseCookie's, verbatim.
//
// `readRefreshCookie` has no PHP counterpart: the spec's Cookie handling
// section deletes the reader and binds reading to
// CTGRequest::cookies(CTGUserbaseCookie::NAME), stating that the
// accessor's rules ARE the design doc's readRefreshCookie rules
// verbatim. The doc's four reader cases are therefore bound against that
// accessor — the thing an endpoint actually calls — rather than against
// a method this binding does not have.
//
// All-fakes: nothing is constructed but a CTGRequest.

require_once __DIR__ . '/CTGUserbaseFixture.php';
require_once __DIR__ . '/CTGUserbaseTestServer.php';

use CTG\APIServer\CTGRequest;
use CTG\Test\CTGTest;
use CTG\Test\CTGTestState;
use CTG\Test\Predicates\CTGTestPredicates;
use CTG\Userbase\Endpoints\CTGUserbaseCookie;
use CTG\Userbase\Tests\CTGUserbaseEndpoints as Endpoints;

$pipelines = [];

// :: STRING -> ?STRING
// What an endpoint reads when the request carries this Cookie header
$ckRead = static fn(string $header): ?string => (new CTGRequest(
    'POST',
    null,
    $header === '' ? [] : ['cookie' => $header],
    null,
    null
))->cookies('refresh_token');

// :: STRING -> ?STRING
// The same, for a header that is present but empty
$ckReadRaw = static fn(string $header): ?string => (new CTGRequest(
    'POST',
    null,
    ['cookie' => $header],
    null,
    null
))->cookies('refresh_token');


// ═══════════════════════════════════════════════════════════════
// WRITING
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('refreshCookie(token, 60) — the returned header value carries the token, a max-age of 60, and the four attributes, whose path component is exactly /auth')
    ->stage('build a setting directive', fn(CTGTestState $state) => CTGUserbaseCookie::refreshCookie('the-token', 60))
    ->assert('it is a STRING, naming no framework type', fn(CTGTestState $state) => $state->getSubject(), CTGTestPredicates::isType('string'))
    ->assert('the cookie is named refresh_token and carries the token', fn(CTGTestState $state) => Endpoints::cookieValue($state->getSubject()), CTGTestPredicates::equals('the-token'))
    ->assert('Max-Age is 60', fn(CTGTestState $state) => Endpoints::attribute($state->getSubject(), 'Max-Age'), CTGTestPredicates::equals('60'))
    ->assert('Path is the authentication path', fn(CTGTestState $state) => Endpoints::attribute($state->getSubject(), 'Path'), CTGTestPredicates::equals('/auth'))
    ->assert('Secure is set', fn(CTGTestState $state) => Endpoints::hasAttribute($state->getSubject(), 'Secure'), CTGTestPredicates::isTrue())
    ->assert('HttpOnly is set', fn(CTGTestState $state) => Endpoints::hasAttribute($state->getSubject(), 'HttpOnly'), CTGTestPredicates::isTrue())
    ->assert('and SameSite is Strict', fn(CTGTestState $state) => Endpoints::attribute($state->getSubject(), 'SameSite'), CTGTestPredicates::equals('Strict'))
    ;

$pipelines[] = CTGTest::init('clearRefreshCookie() — empty value, max-age 0, identical name, path and attributes')
    ->stage('build both directives', fn(CTGTestState $state) => [
        'setting'  => CTGUserbaseCookie::refreshCookie('the-token', 60),
        'clearing' => CTGUserbaseCookie::clearRefreshCookie(),
    ])
    ->assert('the value is empty', fn(CTGTestState $state) => Endpoints::cookieValue($state->getSubject()['clearing']), CTGTestPredicates::equals(''))
    ->assert('Max-Age is 0', fn(CTGTestState $state) => Endpoints::attribute($state->getSubject()['clearing'], 'Max-Age'), CTGTestPredicates::equals('0'))
    ->assert('and everything else matches the setting directive — a cookie is only cleared by a directive matching the one that set it', function (CTGTestState $state) {
            $shape = static fn(string $directive): array => [
                explode('=', trim(explode(';', $directive, 2)[0]), 2)[0],
                Endpoints::attribute($directive, 'Path'),
                Endpoints::hasAttribute($directive, 'Secure'),
                Endpoints::hasAttribute($directive, 'HttpOnly'),
                Endpoints::attribute($directive, 'SameSite'),
            ];
            return $shape($state->getSubject()['setting']) === $shape($state->getSubject()['clearing']);
        }, CTGTestPredicates::isTrue())
    ;


// ═══════════════════════════════════════════════════════════════
// READING
// ═══════════════════════════════════════════════════════════════

$pipelines[] = CTGTest::init('readRefreshCookie("a=1; refresh_token=abc; b=2") — returns "abc"')
    ->assert('the named pair is found among its neighbours', fn(CTGTestState $state) => $ckRead('a=1; refresh_token=abc; b=2'), CTGTestPredicates::equals('abc'))
    ->assert('and its position in the header does not matter', fn(CTGTestState $state) => $ckRead('refresh_token=abc; a=1'), CTGTestPredicates::equals('abc'))
    ->assert('the name is case-sensitive — only an exact refresh_token is read', fn(CTGTestState $state) => $ckRead('Refresh_Token=abc'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('readRefreshCookie("a=1; b=2") — returns null')
    ->assert('a header carrying other cookies yields nothing', fn(CTGTestState $state) => $ckRead('a=1; b=2'), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('readRefreshCookie("") — returns null')
    ->assert('an empty header yields nothing', fn(CTGTestState $state) => $ckReadRaw(''), CTGTestPredicates::isNull())
    ->assert('and so does an absent one', fn(CTGTestState $state) => $ckRead(''), CTGTestPredicates::isNull())
    ;

$pipelines[] = CTGTest::init('readRefreshCookie("refresh_token=a=b") — returns "a=b"; only the first = separates name from value')
    ->assert('the value keeps its own equals sign', fn(CTGTestState $state) => $ckRead('refresh_token=a=b'), CTGTestPredicates::equals('a=b'))
    ->assert('the value is opaque — nothing is unescaped', fn(CTGTestState $state) => $ckRead('refresh_token=a%20b'), CTGTestPredicates::equals('a%20b'))
    ->assert('and a pair carrying no = at all is dropped rather than read as a name', fn(CTGTestState $state) => $ckRead('refresh_token; a=1'), CTGTestPredicates::isNull())
    ;

return $pipelines;

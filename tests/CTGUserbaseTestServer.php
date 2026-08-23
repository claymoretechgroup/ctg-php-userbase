<?php
declare(strict_types=1);

// The Endpoint Layer conformance harness.
//
// api-server 2.0 owns the request lifecycle, and under the CLI SAPI
// `header()` is a no-op and `headers_list()` returns [], so an emitted
// response cannot be read back. The library's own Testing doubles are no
// help here: the seams belong to CTGAPIServer, not to this library. So
// the suite subclasses the seam owner — the pattern api-server's own
// spec documents under Testing -> Subclass Hook Pattern, and which
// lib/ctg-php-api-server/tests/CTGAPIServerLifecycleTest.php uses.
//
// CTGUserbaseTestServer feeds the eleven ambient seams from fixed values
// and captures everything emitted. CTGUserbaseEndpoints composes a
// producer class's static methods over an all-fakes world through
// CTGUserbaseHTTP::buildServerConfig and runs one request against them.
//
// This file is NOT globbed by tests/run.php (the pattern is *Test.php);
// each endpoint test file requires it explicitly.
//
// NOTE: nothing here is called at file scope by a test file. Every serve
//       happens inside a stage or assert closure, so an endpoint class
//       that does not exist yet produces one red pipeline rather than a
//       whole-file abort.
//
// NOTE: the ordered header-line list is what every Set-Cookie assertion
//       reads. A name-keyed map cannot represent a repeated header line,
//       and Set-Cookie is the one header this library emits that could
//       legitimately repeat.

namespace CTG\Userbase\Tests;

use CTG\APIServer\CTGAPIServer;
use CTG\APIServer\CTGCORSPolicy;

// The seam-owning server, driven by fixed request values and capturing
// the whole response
class CTGUserbaseTestServer extends CTGAPIServer {

    /* Instance Properties */

    // Ambient request fixtures — fed in rather than read from superglobals
    private string $_testMethod      = 'GET';
    private array  $_testHeaders     = [];
    private array  $_testQuery       = [];
    private string $_testBody        = '';
    private string $_testContentType = '';

    // Captures
    private array   $_capturedHeaders     = [];   // name => value, last write wins
    private array   $_capturedHeaderLines = [];   // [ [name, value], ... ] in emission order
    private ?int    $_capturedStatus      = null;
    private ?string $_capturedBody        = null;

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING, ARRAY<STRING,STRING>, ARRAY<STRING,MIXED>, STRING, STRING -> $this
    // Fixes the ambient request this server serves when run() is called
    // NOTE: header names must be lowercase — that is how CTGAPIServer's
    //       own _getHeaders normalizes them, and how run() reads them
    public function withRequest(
        string $method,
        array  $headers = [],
        array  $query = [],
        string $body = '',
        string $contentType = ''
    ): static {
        $this->_testMethod      = $method;
        $this->_testHeaders     = $headers;
        $this->_testQuery       = $query;
        $this->_testBody        = $body;
        $this->_testContentType = $contentType;
        return $this;
    }

    // :: VOID -> ?INT
    public function getCapturedStatus(): ?int { return $this->_capturedStatus; }

    // :: VOID -> ARRAY<STRING,STRING>
    public function getCapturedHeaders(): array { return $this->_capturedHeaders; }

    // :: VOID -> ARRAY<[STRING,STRING]>
    public function getCapturedHeaderLines(): array { return $this->_capturedHeaderLines; }

    // :: STRING -> [STRING]
    // Every value emitted under one header name, in emission order
    // NOTE: an empty list means no line went out under that name
    public function getCapturedHeaderValues(string $name): array {
        $values = [];
        foreach ($this->_capturedHeaderLines as [$lineName, $lineValue]) {
            if (strcasecmp($lineName, $name) === 0) {
                $values[] = $lineValue;
            }
        }
        return $values;
    }

    // :: VOID -> ?STRING
    // Everything written to the body, or NULL when nothing was written at
    // all — which is what a 204 must produce, and is NOT the same as ''
    public function getCapturedBody(): ?string { return $this->_capturedBody; }

    // :: VOID -> MIXED
    // The captured body decoded as JSON, or NULL when there was no body
    public function getCapturedJson(): mixed {
        if ($this->_capturedBody === null) {
            return null;
        }
        return json_decode($this->_capturedBody, true);
    }

    /* Ambient request seams */

    protected function _getMethod(): string { return strtoupper($this->_testMethod); }
    protected function _getHeaders(): array { return $this->_testHeaders; }
    protected function _getQuery(): array { return $this->_testQuery; }
    protected function _getRawBody(): string { return $this->_testBody; }

    protected function _getContentLength(): ?int {
        return $this->_testBody !== '' ? strlen($this->_testBody) : null;
    }

    protected function _readBodyWithLimit(int $limit): string|false {
        if (strlen($this->_testBody) > $limit) { return false; }
        return $this->_testBody;
    }

    protected function _getContentType(): string { return $this->_testContentType; }

    /* Response seams */

    protected function _sendStatus(int $code): void { $this->_capturedStatus = $code; }

    protected function _sendHeader(string $name, string $value): void {
        $this->_capturedHeaders[$name] = $value;
        $this->_capturedHeaderLines[] = [$name, $value];
    }

    protected function _appendHeader(string $name, string $value): void {
        $this->_capturedHeaderLines[] = [$name, $value];
    }

    protected function _sendBody(string $body): void {
        $this->_capturedBody = ($this->_capturedBody ?? '') . $body;
    }

}


// Composes a URL's producers over an all-fakes world and runs one
// request against them
class CTGUserbaseEndpoints {

    /* Constants */

    // The refresh cookie's name, spelled out rather than read from
    // CTGUserbaseCookie::NAME: the harness must be able to build a
    // request before the class under test exists, and the design doc
    // fixes the name.
    public const COOKIE = 'refresh_token';

    // The origin every request in this suite presents, so the CORS
    // headers the lifecycle emits in step 1 are observable
    public const ORIGIN = 'https://app.example.com';

    /**
     *
     * Static Methods
     *
     */

    // :: ARRAY -> ARRAY
    // The deployment map an entry-point file hands buildServerConfig: the
    // two values this library does not own
    // NOTE: the policy is exported, which validates it, so the server's
    //       own validation pass is a no-op rather than a second rule
    public static function deployment(array $overrides = []): array {
        return array_merge([
            'cors' => CTGCORSPolicy::init()
                ->origins([self::ORIGIN])
                ->methods(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
                ->headers(['Content-Type', 'Authorization'])
                ->credentials(true)
                ->export(),
            'max_body_size' => 1048576,
        ], $overrides);
    }

    // :: ARRAY -> ARRAY
    // Composes the producers named in $options over a world and serves one
    // request, returning everything the response carried.
    //
    // Options:
    //   world      ARRAY            an already-built fixture world (required)
    //   producers  [CALLABLE]       [ClassName::class, 'VERB'] pairs, in compose order
    //   scope      STRING           the required scope; 'full' unless the path is /auth/mfa/verify
    //   expose     BOOL             expose_error_details
    //   http       CTGUserbaseHTTP  an already-built endpoint layer, when a case needs its own
    //   method     STRING           the request method
    //   query      ARRAY            the query string map
    //   body       ARRAY|STRING     an ARRAY is JSON-encoded; a STRING is sent verbatim
    //   contentType STRING          overrides the content type a body implies
    //   token      STRING           sent as `Authorization: Bearer <token>`
    //   cookie     STRING           sent as the refresh cookie's value
    //   cookieHeader STRING         a whole raw Cookie header, when the case is about parsing
    //   headers    ARRAY            extra lowercase-keyed request headers
    //   origin     ?STRING          overrides the Origin header; NULL sends none
    //   deployment ARRAY            overrides the deployment map
    //
    // NOTE: returns the server itself under 'server' so a case can ask for
    //       ordered header lines by name
    public static function serve(array $options): array {
        $world = $options['world'];
        $http  = $options['http']
            ?? CTGUserbaseFixture::http($world, $options['expose'] ?? false);

        $server = CTGUserbaseTestServer::init($http->buildServerConfig(
            $options['deployment'] ?? self::deployment(),
            $options['scope'] ?? 'full'
        ));

        $endpoints = [];
        foreach ($options['producers'] as $producer) {
            $endpoints[] = $producer($http);
        }
        $server->compose($endpoints);

        [$body, $contentType] = self::_body($options);

        $headers = $options['headers'] ?? [];
        if (array_key_exists('origin', $options)) {
            if ($options['origin'] !== null) {
                $headers['origin'] = $options['origin'];
            }
        } else {
            $headers['origin'] = self::ORIGIN;
        }
        if (isset($options['token'])) {
            $headers['authorization'] = 'Bearer ' . $options['token'];
        }
        if (isset($options['cookieHeader'])) {
            $headers['cookie'] = $options['cookieHeader'];
        } elseif (isset($options['cookie'])) {
            $headers['cookie'] = self::COOKIE . '=' . $options['cookie'];
        }

        $server->withRequest(
            $options['method'] ?? 'GET',
            $headers,
            $options['query'] ?? [],
            $body,
            $contentType
        )->run();

        return [
            'status'  => $server->getCapturedStatus(),
            'headers' => $server->getCapturedHeaders(),
            'lines'   => $server->getCapturedHeaderLines(),
            'body'    => $server->getCapturedBody(),
            'json'    => $server->getCapturedJson(),
            'cookies' => $server->getCapturedHeaderValues('Set-Cookie'),
            'server'  => $server,
            'http'    => $http,
            'world'   => $world,
        ];
    }

    // :: ARRAY -> MIXED
    // The `result` field of the response envelope, or NULL when the
    // response carried no body at all
    public static function result(array $response): mixed {
        return is_array($response['json']) && array_key_exists('result', $response['json'])
            ? $response['json']['result']
            : null;
    }

    // :: ARRAY -> MIXED
    // The `success` field of the response envelope
    public static function success(array $response): mixed {
        return is_array($response['json']) && array_key_exists('success', $response['json'])
            ? $response['json']['success']
            : null;
    }

    // :: ARRAY -> ?STRING
    // The single Set-Cookie directive a response carried, or NULL when it
    // carried none
    // NOTE: returns NULL for two or more, so a case asserting "the cookie"
    //       cannot pass on a response that set several
    public static function cookie(array $response): ?string {
        return count($response['cookies']) === 1 ? $response['cookies'][0] : null;
    }

    // :: STRING, STRING -> BOOL
    // Whether a Set-Cookie value carries an attribute, matched
    // case-insensitively and bounded by the `;` separators
    public static function hasAttribute(string $setCookie, string $attribute): bool {
        foreach (array_map('trim', explode(';', $setCookie)) as $part) {
            if (strcasecmp($part, $attribute) === 0) {
                return true;
            }
            if (strcasecmp(explode('=', $part, 2)[0], $attribute) === 0) {
                return true;
            }
        }
        return false;
    }

    // :: STRING, STRING -> ?STRING
    // One attribute's value out of a Set-Cookie directive, or NULL when
    // the attribute is absent or valueless
    public static function attribute(string $setCookie, string $attribute): ?string {
        foreach (array_map('trim', explode(';', $setCookie)) as $part) {
            $pair = explode('=', $part, 2);
            if (strcasecmp($pair[0], $attribute) === 0) {
                return $pair[1] ?? null;
            }
        }
        return null;
    }

    // :: STRING -> ?STRING
    // The cookie's own value — everything after the first `=` of the first
    // pair, so a value containing `=` survives
    public static function cookieValue(string $setCookie): ?string {
        $first = trim(explode(';', $setCookie, 2)[0]);
        $pair  = explode('=', $first, 2);
        return $pair[0] === self::COOKIE ? ($pair[1] ?? null) : null;
    }

    // :: ARRAY -> BOOL
    // Whether the CORS headers the policy earns this request are present
    public static function hasCORS(array $response): bool {
        return ($response['headers']['Access-Control-Allow-Origin'] ?? null) === self::ORIGIN
            && ($response['headers']['Access-Control-Allow-Credentials'] ?? null) === 'true';
    }

    // :: ARRAY -> BOOL
    // Whether the response body mentions a refresh token anywhere — the
    // suite-wide assertion that no body ever carries one
    public static function mentionsRefreshToken(array $response): bool {
        return $response['body'] !== null
            && str_contains($response['body'], self::COOKIE);
    }

    /**
     *
     * Private Methods
     *
     */

    // :: ARRAY -> [STRING, STRING]
    // The raw body and the content type to send with it
    private static function _body(array $options): array {
        if (!array_key_exists('body', $options)) {
            return ['', $options['contentType'] ?? ''];
        }
        $body = $options['body'];
        if (is_array($body)) {
            return [
                json_encode($body),
                $options['contentType'] ?? 'application/json',
            ];
        }
        return [$body, $options['contentType'] ?? 'application/json'];
    }

}

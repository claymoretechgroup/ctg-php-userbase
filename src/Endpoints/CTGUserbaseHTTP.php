<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGResponse;
use CTG\APIServer\CTGServerError;
use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;
use CTG\Userbase\Services\CTGAdminOps;
use CTG\Userbase\Services\CTGAuthOps;
use CTG\Userbase\Services\CTGJWTService;

// The endpoint layer's one stateful citizen: the operations, the server config every entry point builds from, and the error-to-HTTP mapping
// NOTE: Nothing here writes output — every result is a CTGResponse or a thrown CTGServerError
class CTGUserbaseHTTP {

    /* Constants */

    // The plain-STRING envelope of the authentication failure shape
    public const AUTH_MESSAGE = 'Authorization token required';

    // The thirteen error types the design doc maps to the plain-STRING 401
    public const AUTH_TYPES = [
        'TOKEN_MALFORMED', 'TOKEN_SIGNATURE_INVALID', 'TOKEN_ALGORITHM_MISMATCH',
        'TOKEN_KEY_UNKNOWN', 'TOKEN_CLAIM_MISSING', 'TOKEN_ISSUER_INVALID',
        'TOKEN_AUDIENCE_INVALID', 'TOKEN_EXPIRED', 'TOKEN_NOT_YET_VALID',
        'TOKEN_SCOPE_INVALID',
        'REFRESH_TOKEN_UNKNOWN', 'REFRESH_TOKEN_EXPIRED', 'REFRESH_TOKEN_REUSED',
    ];

    // The design doc's Error-to-HTTP Mapping, verbatim: type => [status, client message]
    // NOTE: A NULL message means the error's own msg is the client message
    // NOTE: A type absent from this map is a programming error and maps to 500 "Internal error"
    // The wire-type collapse: internal type => the type the envelope reports. A type absent from this map goes out under its own name.
    // NOTE: The type field must not discriminate what the STATUS was chosen to hide. SESSION_NOT_OWNED is mapped to 404 precisely so a caller
    //       cannot tell a session belonging to someone else from one that does not exist, and a `type` of SESSION_NOT_OWNED on the wire would
    //       tell them exactly that in the same response, for free.
    // NOTE: This map is the ONLY place the collapse happens. Operations still THROW the precise type, application code catching a core error
    //       still sees it, and server-side logs still record it — the collapse is at the emission boundary and nowhere earlier.
    // NOTE: The scoped-only holder's two 403 refusals need no entry: _requireOver already throws one type with one message on both branches.
    public const WIRE_TYPES = ['SESSION_NOT_OWNED' => 'SESSION_NOT_FOUND'];

    public const MAPPING = [
        'PERMISSION_DENIED'          => [403, 'Insufficient permissions'],
        'INVALID_CREDENTIALS'        => [403, 'Invalid credentials'],
        'ACCOUNT_LOCKED'             => [403, 'Account locked'],
        'ACCOUNT_PENDING'            => [403, 'Email address not verified'],
        'MFA_REQUIRED'               => [403, 'Second factor required'],
        'MFA_TOKEN_CONSUMED'         => [403, 'Re-authentication required'],
        'MFA_ATTEMPTS_EXCEEDED'      => [403, 'Re-authentication required'],
        'TOTP_CODE_INVALID'          => [403, 'Invalid code'],
        'TOTP_CODE_REPLAYED'         => [403, 'Invalid code'],
        'RECOVERY_CODE_INVALID'      => [403, 'Invalid code'],
        'RECOVERY_CODE_ALREADY_USED' => [403, 'Invalid code'],
        'TOO_MANY_ATTEMPTS'          => [403, 'Too many attempts'],

        'USER_NOT_FOUND'             => [404, 'Resource not found'],
        'SESSION_NOT_FOUND'          => [404, 'Resource not found'],
        'SESSION_NOT_OWNED'          => [404, 'Resource not found'],
        'ROLE_NOT_FOUND'             => [404, 'Resource not found'],
        'PERMISSION_NOT_FOUND'       => [404, 'Resource not found'],
        'GROUP_NOT_FOUND'            => [404, 'Resource not found'],

        // The four whose client message IS the type name
        'TOTP_NOT_ENABLED'           => [409, 'TOTP_NOT_ENABLED'],
        'TOTP_ALREADY_ENABLED'       => [409, 'TOTP_ALREADY_ENABLED'],
        'TOTP_SETUP_NOT_STARTED'     => [409, 'TOTP_SETUP_NOT_STARTED'],
        'EMAIL_CHANGE_NOT_PENDING'   => [409, 'EMAIL_CHANGE_NOT_PENDING'],
        'EMAIL_ALREADY_IN_USE'       => [409, 'Email address unavailable'],
        'ROLE_ALREADY_EXISTS'        => [409, 'Role already exists'],
        'GROUP_ALREADY_EXISTS'       => [409, 'Group already exists'],
        'ROLE_RESERVED'              => [409, 'Role is reserved'],
        'PERMISSION_ALREADY_EXISTS'  => [409, 'Permission already exists'],
        'PERMISSION_RESERVED'        => [409, 'Permission is reserved'],
        'ADMIN_EXISTS'               => [409, 'Already initialized'],

        'RESET_TOKEN_UNKNOWN'        => [422, 'Invalid or expired token'],
        'RESET_TOKEN_EXPIRED'        => [422, 'Invalid or expired token'],
        'RESET_TOKEN_USED'           => [422, 'Invalid or expired token'],
        'VERIFICATION_TOKEN_INVALID' => [422, 'Invalid or expired token'],
        'VERIFICATION_TOKEN_EXPIRED' => [422, 'Invalid or expired token'],

        // The five whose client message is the error's own msg
        'EMAIL_INVALID'              => [422, null],
        'PASSWORD_TOO_SHORT'         => [422, null],
        'PASSWORD_TOO_LONG'          => [422, null],
        'PASSWORD_POLICY_VIOLATION'  => [422, null],
        'INVALID_ARGUMENT'           => [422, null],

        'SIGNING_KEY_INVALID'        => [500, 'Internal error'],
    ];

    // The one media type a request body may carry, forced over whatever the deployment passed
    public const ACCEPTED_CONTENT_TYPES = ['application/json'];

    /* Instance Properties */
    private CTGAuthOps $_auth;
    private CTGAdminOps $_admin;
    private CTGJWTService $_jwt;
    private Interfaces\Clock $_clock;
    private bool $_exposeErrorDetails;

    // CONSTRUCTOR :: {auth_operations:ctgAuthOps, admin_operations:ctgAdminOps, jwt:ctgJWTService, clock:clock, expose_error_details:BOOL} -> $this
    // NOTE: Validates eagerly; every violation is INVALID_ARGUMENT at construction
    public function __construct(array $config) {
        $auth = $config['auth_operations'] ?? null;
        if (!($auth instanceof CTGAuthOps)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'auth_operations must be a CTGAuthOps');
        }
        $admin = $config['admin_operations'] ?? null;
        if (!($admin instanceof CTGAdminOps)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'admin_operations must be a CTGAdminOps');
        }
        $jwt = $config['jwt'] ?? null;
        if (!($jwt instanceof CTGJWTService)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'jwt must be a CTGJWTService');
        }
        $clock = $config['clock'] ?? null;
        if (!($clock instanceof Interfaces\Clock)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'clock must implement Clock');
        }
        $expose = $config['expose_error_details'] ?? false;
        if (!is_bool($expose)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'expose_error_details must be a boolean');
        }

        $this->_auth               = $auth;
        $this->_admin              = $admin;
        $this->_jwt                = $jwt;
        $this->_clock              = $clock;
        $this->_exposeErrorDetails = $expose;
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: VOID -> ctgAuthOps
    public function auth(): CTGAuthOps {
        return $this->_auth;
    }

    // :: VOID -> ctgAdminOps
    public function admin(): CTGAdminOps {
        return $this->_admin;
    }

    // :: VOID -> INT
    // Current time from the bound Clock — the endpoint layer's only time source
    // NOTE: never time() — Release Gate 1 confines the platform clock to CTG\Userbase\Util
    public function now(): int {
        return $this->_clock->now();
    }

    // :: ctgUserbaseError, ?BOOL -> {status:INT, envelope:ARRAY|STRING}
    // Pure mapping — the design doc's toHTTPError
    // NOTE: The envelope is the plain STRING for the thirteen authentication types and a MAP for everything else
    // NOTE: `details` is present only when the error carries data AND expose resolves true — never as a NULL
    // NOTE: The envelope's `type` is WIRE_TYPES[$e->type] ?? $e->type; nothing else reads that map, and the thrown error keeps its precise type
    public function toHTTPError(CTGUserbaseError $e, ?bool $expose = null): array {
        if (in_array($e->type, self::AUTH_TYPES, true)) {
            return ['status' => 401, 'envelope' => self::AUTH_MESSAGE];
        }

        [$status, $message] = self::MAPPING[$e->type] ?? [500, 'Internal error'];

        $envelope = [
            'type'    => self::WIRE_TYPES[$e->type] ?? $e->type,
            'message' => $message ?? $e->msg,
        ];
        if (($expose ?? $this->_exposeErrorDetails) === true && $e->data !== null) {
            $envelope['details'] = $e->data;
        }

        return ['status' => $status, 'envelope' => $envelope];
    }

    // :: STRING -> (STRING -> ARRAY)
    // Builds the onAuth verifier for one required scope
    // NOTE: Returns the claim ARRAY on success and THROWS CTGUserbaseError otherwise — api-server 2.0 turns a throw and a non-ARRAY return into the same 401
    public function verifier(string $requiredScope): callable {
        return fn(string $token): array => $this->_jwt->verify($token, $requiredScope);
    }

    // :: ARRAY, STRING -> ARRAY
    // The CTGAPIServer config map one entry-point file hands CTGAPIServer::init
    // NOTE: The one place the JSON-only posture is written — no entry point repeats it and none can widen it
    // NOTE: Every entry point gets a verifier, public ones included; it is invoked only for a method carrying ['auth' => true]
    public function buildServerConfig(array $deployment, string $requiredScope = 'full'): array {
        return [
            'cors'                 => $deployment['cors'] ?? null,
            'max_body_size'        => $deployment['max_body_size'] ?? 0,
            'expose_error_details' => $this->_exposeErrorDetails,
            'acceptedContentTypes' => self::ACCEPTED_CONTENT_TYPES,
            'onAuth'               => $this->verifier($requiredScope),
        ];
    }

    // :: MIXED, INT, ARRAY<STRING,STRING|[STRING]> -> ctgResponse
    public function success(mixed $result, int $status = 200, array $headers = []): CTGResponse {
        return CTGResponse::initJSON($result, $status, $headers);
    }

    // :: ARRAY<STRING,STRING|[STRING]> -> ctgResponse
    public function noContent(array $headers = []): CTGResponse {
        return CTGResponse::initNoContent($headers);
    }

    // :: ctgUserbaseError, ARRAY<STRING,STRING|[STRING]> -> ctgResponse
    // Turns a core error into what the client sees, dispatching on the envelope shape toHTTPError produced
    // NOTE: THROWS CTGServerError for every MAP-shaped envelope — the lifecycle emits it, gates its details against the server's expose_error_details, and sends its headers
    // NOTE: RETURNS a CTGResponse only for the plain-STRING 401 envelope, which no thrown error can produce
    // NOTE: The call site is uniform either way — `return $http->failure($e)`
    // WARNING: This is the one method in this library whose control flow depends on its argument, and it is deliberate
    public function failure(CTGUserbaseError $e, array $headers = []): CTGResponse {
        ['status' => $status, 'envelope' => $envelope] = $this->toHTTPError($e, true);

        if (is_array($envelope)) {
            throw new CTGServerError(
                $envelope['type'],
                $envelope['message'],
                $status,
                $envelope['details'] ?? null,
                $headers
            );
        }

        // The plain-STRING envelope — no thrown error can carry it
        $map = ['Content-Type' => 'application/json; charset=utf-8'];
        foreach ($headers as $name => $value) {
            // The envelope is always JSON, so the library's own Content-Type wins;
            // a caller-supplied one is skipped rather than emitted as a second, conflicting header line
            if (strcasecmp((string) $name, 'Content-Type') === 0) {
                continue;
            }
            $map[(string) $name] = $value;
        }

        return CTGResponse::initRaw(
            $status,
            (string) json_encode(['success' => false, 'result' => $envelope]),
            $map
        );
    }

    /**
     *
     * Static Methods
     *
     */

    // :: VOID -> STRING|NULL
    // The caller's IP as an opaque string — request-global state, read at the endpoint layer only
    public static function clientIp(): ?string {
        $ip = $_SERVER['REMOTE_ADDR'] ?? null;
        return is_string($ip) && $ip !== '' ? $ip : null;
    }

    // Static Factory Method :: ARRAY -> ctgUserbaseHTTP
    public static function init(array $config): static {
        return new static($config);
    }

}

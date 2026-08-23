<?php
declare(strict_types=1);

namespace CTG\Userbase\Services;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\SignatureInvalidException;

// Issues and verifies the HS256 access and challenge tokens, applying the design doc's ordered checks rather than the engine's
// NOTE: php-jwt validates exp/iat inside decode(), ahead of the issuer and audience tests this document orders before them,
//       so JWT::$leeway and JWT::$timestamp are pinned across every decode and restored in a finally
class CTGJWTService {

    /* Constants */

    public const RESERVED_CLAIMS = ['iss','aud','sub','permissions','scoped_permissions','group_ids','scope','iat','exp','jti'];
    public const GRANT_KEYS      = ['permissions','scoped_permissions','group_ids'];
    public const SCOPES          = ['full', 'mfa_pending'];

    // The value JWT::$leeway carries for the duration of a decode call, so the engine's own exp/nbf/iat comparisons can never fire
    // NOTE: Not a policy value — the configured leeway_seconds is what steps 8 and 9 of verify() apply
    // NOTE: Half of PHP_INT_MAX cannot be exceeded by any representable timestamp, and $timestamp ± ENGINE_LEEWAY stays an int
    public const ENGINE_LEEWAY = PHP_INT_MAX >> 1;

    // The one algorithm this version signs and accepts
    public const ALGORITHM = 'HS256';

    // The octet floor every keyring secret must meet — the HMAC-SHA256 output width
    public const KEY_FLOOR = 32;

    /* Instance Properties */
    private string $_algorithm;
    private array $_keyring;
    private string $_activeKeyId;
    private string $_issuer;
    private string $_audience;
    private int $_leeway;
    private Interfaces\Clock $_clock;
    private Interfaces\RandomSource $_random;

    // CONSTRUCTOR :: {algorithm:STRING, keyring:ARRAY<STRING,STRING>, active_key_id:STRING, issuer:STRING, audience:STRING, leeway_seconds:INT, clock:clock, random:randomSource} -> $this
    // NOTE: Validates eagerly — SIGNING_KEY_INVALID for the algorithm and the keyring, INVALID_ARGUMENT for everything else
    public function __construct(array $config) {
        $algorithm = $config['algorithm'] ?? self::ALGORITHM;
        if ($algorithm !== self::ALGORITHM) {
            throw new CTGUserbaseError('SIGNING_KEY_INVALID', 'algorithm must be ' . self::ALGORITHM);
        }

        $keyring = $config['keyring'] ?? null;
        if (!is_array($keyring) || $keyring === []) {
            throw new CTGUserbaseError('SIGNING_KEY_INVALID', 'keyring must be a non-empty map of key id to secret');
        }
        foreach ($keyring as $keyId => $secret) {
            if (!is_string($secret) || strlen($secret) < self::KEY_FLOOR) {
                throw new CTGUserbaseError(
                    'SIGNING_KEY_INVALID',
                    'keyring secret "' . (string) $keyId . '" is shorter than ' . self::KEY_FLOOR . ' octets'
                );
            }
        }

        $activeKeyId = $config['active_key_id'] ?? null;
        if (!is_string($activeKeyId) || !array_key_exists($activeKeyId, $keyring)) {
            throw new CTGUserbaseError('SIGNING_KEY_INVALID', 'active_key_id names no keyring entry');
        }

        $issuer = $config['issuer'] ?? null;
        if (!is_string($issuer) || $issuer === '') {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'issuer must be a non-empty string');
        }
        $audience = $config['audience'] ?? null;
        if (!is_string($audience) || $audience === '') {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'audience must be a non-empty string');
        }
        $leeway = $config['leeway_seconds'] ?? 30;
        if (!is_int($leeway) || $leeway < 0) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'leeway_seconds must be a non-negative integer');
        }

        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'clock is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'random is not bound');
        }

        $this->_algorithm   = $algorithm;
        $this->_keyring     = $keyring;
        $this->_activeKeyId = $activeKeyId;
        $this->_issuer      = $issuer;
        $this->_audience    = $audience;
        $this->_leeway      = $leeway;
        $this->_clock       = $clock;
        $this->_random      = $random;
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING, GRANTS, STRING, INT, ?ARRAY -> {token:STRING, claims:ARRAY}
    // NOTE: All three GRANT_KEYS must be present or INVALID_ARGUMENT is thrown before anything is signed
    // NOTE: The service does not resolve roles, does not read groups, and does not enforce the two lists' disjointness
    public function issue(string $subject, array $grants, string $scope, int $ttlSeconds, ?array $extraClaims = null): array {
        foreach (self::GRANT_KEYS as $key) {
            if (!array_key_exists($key, $grants)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', 'grants is missing the key "' . $key . '"');
            }
        }
        if ($subject === '') {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'subject must be a non-empty string');
        }
        if (!in_array($scope, self::SCOPES, true)) {
            throw new CTGUserbaseError('TOKEN_SCOPE_INVALID', 'scope must be one of ' . implode(', ', self::SCOPES));
        }
        if ($ttlSeconds <= 0) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'ttl_seconds must be a positive integer');
        }
        foreach (($extraClaims ?? []) as $claim => $ignored) {
            if (in_array((string) $claim, self::RESERVED_CLAIMS, true)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', 'extra_claims may not carry the reserved claim "' . (string) $claim . '"');
            }
        }

        $issuedAt = $this->_clock->now();
        $payload  = [
            'iss'                => $this->_issuer,
            'aud'                => $this->_audience,
            'sub'                => $subject,
            'permissions'        => array_values($grants['permissions']),
            'scoped_permissions' => array_values($grants['scoped_permissions']),
            'group_ids'          => array_values($grants['group_ids']),
            'scope'              => $scope,
            'iat'                => $issuedAt,
            'exp'                => $issuedAt + $ttlSeconds,
            'jti'                => bin2hex($this->_random->bytes(16)),
        ];
        if ($extraClaims !== null) {
            $payload = array_merge($payload, $extraClaims);
        }

        try {
            $token = JWT::encode($payload, $this->_keyring[$this->_activeKeyId], $this->_algorithm, $this->_activeKeyId);
        } catch (\UnexpectedValueException $error) {
            // 7.1 rejects a non-numeric nbf/iat/exp before signing; nbf is not a reserved
            // claim name, so extra_claims is the only way one can reach the engine
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'extra_claims produced a payload the signer refused: ' . $error->getMessage());
        }

        return ['token' => $token, 'claims' => $payload];
    }

    // :: STRING, ?STRING -> ARRAY
    // The design doc's eleven ordered steps: algorithm before key selection, key before signature, signature before any claim
    public function verify(string $token, ?string $requiredScope = null): array {
        $header  = $this->_header($token);

        if (($header['alg'] ?? null) !== $this->_algorithm) {
            throw new CTGUserbaseError('TOKEN_ALGORITHM_MISMATCH');
        }

        $keyId = $header['kid'] ?? null;
        if (!is_string($keyId) || !array_key_exists($keyId, $this->_keyring)) {
            throw new CTGUserbaseError('TOKEN_KEY_UNKNOWN');
        }

        $claims = $this->_decode($token, $this->_keyring[$keyId]);

        foreach (self::RESERVED_CLAIMS as $claim) {
            if (!array_key_exists($claim, $claims)) {
                throw new CTGUserbaseError('TOKEN_CLAIM_MISSING');
            }
        }

        if ($claims['iss'] !== $this->_issuer) {
            throw new CTGUserbaseError('TOKEN_ISSUER_INVALID');
        }

        $audience = $claims['aud'];
        $matches  = is_array($audience)
            ? in_array($this->_audience, $audience, true)
            : $audience === $this->_audience;
        if (!$matches) {
            throw new CTGUserbaseError('TOKEN_AUDIENCE_INVALID');
        }

        $now = $this->_clock->now();
        if ($now > ((int) $claims['exp']) + $this->_leeway) {
            throw new CTGUserbaseError('TOKEN_EXPIRED');
        }
        if (((int) $claims['iat']) > $now + $this->_leeway) {
            throw new CTGUserbaseError('TOKEN_NOT_YET_VALID');
        }

        if ($requiredScope !== null && $claims['scope'] !== $requiredScope) {
            throw new CTGUserbaseError('TOKEN_SCOPE_INVALID');
        }

        return $claims;
    }

    // :: VOID -> STRING
    // The key id used for signing; rotation adds a key and names it active while the previous one stays present for verification
    public function activeKeyId(): string {
        return $this->_activeKeyId;
    }

    /**
     *
     * Private Methods
     *
     */

    // :: STRING -> ARRAY
    // Step 1 — the JOSE header, decoded without being trusted
    // NOTE: The signature segment is allowed to be empty, because an `alg: none` token must fail on the ALGORITHM, not on its shape
    private function _header(string $token): array {
        $segments = explode('.', $token);
        if (count($segments) !== 3 || $segments[0] === '' || $segments[1] === '') {
            throw new CTGUserbaseError('TOKEN_MALFORMED');
        }
        try {
            $json = JWT::urlsafeB64Decode($segments[0]);
        } catch (\Throwable $error) {
            throw new CTGUserbaseError('TOKEN_MALFORMED');
        }
        $header = json_decode($json, true);
        if (!is_array($header)) {
            throw new CTGUserbaseError('TOKEN_MALFORMED');
        }
        return $header;
    }

    // :: STRING, STRING -> ARRAY
    // Step 4 — the engine's signature check, with its own clock and leeway neutralized and restored
    private function _decode(string $token, string $secret): array {
        $savedLeeway    = JWT::$leeway;
        $savedTimestamp = JWT::$timestamp;
        JWT::$leeway    = self::ENGINE_LEEWAY;
        JWT::$timestamp = $this->_clock->now();
        try {
            $decoded = JWT::decode($token, new Key($secret, $this->_algorithm));
        } catch (SignatureInvalidException $error) {
            throw new CTGUserbaseError('TOKEN_SIGNATURE_INVALID');
        } catch (CTGUserbaseError $error) {
            throw $error;
        } catch (\Throwable $error) {
            throw new CTGUserbaseError('TOKEN_MALFORMED');
        } finally {
            JWT::$leeway    = $savedLeeway;
            JWT::$timestamp = $savedTimestamp;
        }
        $claims = json_decode(json_encode($decoded), true);
        return is_array($claims) ? $claims : [];
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgJWTService
    public static function init(array $config): static {
        return new static($config);
    }

}

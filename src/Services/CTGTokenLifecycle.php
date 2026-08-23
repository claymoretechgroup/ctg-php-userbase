<?php
declare(strict_types=1);

namespace CTG\Userbase\Services;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;

// Rotating refresh tokens with reuse detection, the four single-use email and password tokens, and the MFA challenge JTI ledger
class CTGTokenLifecycle {

    /* Constants */

    public const ONE_TIME_PURPOSES = [
        'email_verify', 'password_reset', 'email_change', 'email_change_revert',
    ];
    public const DEFAULT_ONE_TIME_TTL = [
        'email_verify' => 86400, 'password_reset' => 1800,
        'email_change' => 86400, 'email_change_revert' => 604800,
    ];

    // The octet floor on opaque token material
    public const TOKEN_BYTES_FLOOR = 16;

    /* Instance Properties */
    private int $_refreshTTL;
    private array $_oneTimeTTL;
    private int $_tokenBytes;
    private int $_maxFailures;
    private Interfaces\RefreshTokenStorage $_refreshTokens;
    private Interfaces\OneTimeTokenStorage $_oneTimeTokens;
    private Interfaces\UsedJTIStorage $_usedJTIs;
    private Interfaces\Clock $_clock;
    private Interfaces\RandomSource $_random;

    // CONSTRUCTOR :: {refresh_ttl:INT, one_time_ttl:ARRAY<STRING,INT>, opaque_token_bytes:INT, mfa_max_failures:INT, refresh_tokens:refreshTokenStorage, one_time_tokens:oneTimeTokenStorage, used_jtis:usedJTIStorage, clock:clock, random:randomSource} -> $this
    // NOTE: Validates eagerly; every violation is INVALID_ARGUMENT at construction
    public function __construct(array $config) {
        $refreshTTL = $config['refresh_ttl'] ?? 1209600;
        if (!is_int($refreshTTL) || $refreshTTL <= 0) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'refresh_ttl must be a positive integer');
        }

        $supplied = $config['one_time_ttl'] ?? [];
        if (!is_array($supplied)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'one_time_ttl must be a map of purpose to seconds');
        }
        foreach ($supplied as $purpose => $seconds) {
            if (!in_array((string) $purpose, self::ONE_TIME_PURPOSES, true)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', 'one_time_ttl carries the unrecognized purpose "' . (string) $purpose . '"');
            }
            if (!is_int($seconds) || $seconds <= 0) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', 'one_time_ttl["' . (string) $purpose . '"] must be a positive integer');
            }
        }
        $oneTimeTTL = [];
        foreach (self::ONE_TIME_PURPOSES as $purpose) {
            $oneTimeTTL[$purpose] = $supplied[$purpose] ?? self::DEFAULT_ONE_TIME_TTL[$purpose];
        }

        $tokenBytes = $config['opaque_token_bytes'] ?? 32;
        if (!is_int($tokenBytes) || $tokenBytes < self::TOKEN_BYTES_FLOOR) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'opaque_token_bytes must be an integer of at least ' . self::TOKEN_BYTES_FLOOR);
        }
        $maxFailures = $config['mfa_max_failures'] ?? 5;
        if (!is_int($maxFailures) || $maxFailures <= 0) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'mfa_max_failures must be a positive integer');
        }

        $refreshTokens = $config['refresh_tokens'] ?? null;
        if (!$refreshTokens instanceof Interfaces\RefreshTokenStorage) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'refresh_tokens is not bound');
        }
        $oneTimeTokens = $config['one_time_tokens'] ?? null;
        if (!$oneTimeTokens instanceof Interfaces\OneTimeTokenStorage) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'one_time_tokens is not bound');
        }
        $usedJTIs = $config['used_jtis'] ?? null;
        if (!$usedJTIs instanceof Interfaces\UsedJTIStorage) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'used_jtis is not bound');
        }
        $clock = $config['clock'] ?? null;
        if (!$clock instanceof Interfaces\Clock) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'clock is not bound');
        }
        $random = $config['random'] ?? null;
        if (!$random instanceof Interfaces\RandomSource) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'random is not bound');
        }

        $this->_refreshTTL    = $refreshTTL;
        $this->_oneTimeTTL    = $oneTimeTTL;
        $this->_tokenBytes    = $tokenBytes;
        $this->_maxFailures   = $maxFailures;
        $this->_refreshTokens = $refreshTokens;
        $this->_oneTimeTokens = $oneTimeTokens;
        $this->_usedJTIs      = $usedJTIs;
        $this->_clock         = $clock;
        $this->_random        = $random;
    }

    /**
     *
     * Instance Methods
     *
     */

    // :: STRING, {ip:?STRING, user_agent:?STRING} -> {token:STRING, record:ARRAY}
    // NOTE: The device values are opaque — never parsed, resolved or geolocated
    public function issueRefreshToken(string $userId, array $device): array {
        return $this->_mintRefreshToken($userId, $device, null);
    }

    // :: STRING, {ip:?STRING, user_agent:?STRING} -> {token:STRING, record:ARRAY, previous:ARRAY}
    // NOTE: Presenting an already-revoked token is a reuse event — the whole chain is revoked and REFRESH_TOKEN_REUSED carries the count and the owner
    public function rotateRefreshToken(string $presentedToken, array $device): array {
        $record = $this->_refreshTokens->findByHash($this->_digest($presentedToken));
        if ($record === null) {
            throw new CTGUserbaseError('REFRESH_TOKEN_UNKNOWN');
        }

        $now = $this->_clock->now();
        if ($record['revoked_at'] !== null) {
            $revoked = $this->_refreshTokens->revokeChain($record['id'], $now);
            throw new CTGUserbaseError('REFRESH_TOKEN_REUSED', null, [
                'revoked_count' => $revoked,
                'user_id'       => $record['user_id'],
            ]);
        }
        if ($record['expires_at'] <= $now) {
            throw new CTGUserbaseError('REFRESH_TOKEN_EXPIRED');
        }

        $successor = $this->_mintRefreshToken($record['user_id'], $device, (string) $record['id']);
        $this->_refreshTokens->revoke((string) $record['id'], $now, (string) $successor['record']['id']);

        $record['revoked_at']     = $now;
        $record['replaced_by_id'] = (string) $successor['record']['id'];

        return [
            'token'    => $successor['token'],
            'record'   => $successor['record'],
            'previous' => $record,
        ];
    }

    // :: STRING -> VOID
    public function revokeRefreshToken(string $recordId): void {
        $this->_refreshTokens->revoke($recordId, $this->_clock->now());
    }

    // :: STRING -> INT
    // The number of records THIS call revoked; already-revoked chain members are not recounted
    public function revokeChain(string $recordId): int {
        return $this->_refreshTokens->revokeChain($recordId, $this->_clock->now());
    }

    // :: STRING, ?STRING -> INT
    public function revokeAllForUser(string $userId, ?string $exceptId = null): int {
        return $this->_refreshTokens->revokeAllForUser($userId, $this->_clock->now(), $exceptId);
    }

    // :: STRING, STRING, ?ARRAY -> {token:STRING, record:ARRAY}
    // NOTE: `mfa_pending` is a JTI purpose, not a one-time token purpose, and is rejected here like any other unrecognized value
    public function issueOneTimeToken(string $userId, string $purpose, ?array $payload = null): array {
        $this->_requireOneTimePurpose($purpose);

        $now    = $this->_clock->now();
        $token  = bin2hex($this->_random->bytes($this->_tokenBytes));
        $record = [
            'id'         => '',
            'user_id'    => $userId,
            'purpose'    => $purpose,
            'token_hash' => $this->_digest($token),
            'payload'    => $payload,
            'expires_at' => $now + $this->_oneTimeTTL[$purpose],
            'used_at'    => null,
            'created_at' => $now,
        ];
        $record['id'] = $this->_oneTimeTokens->insert($record);

        return ['token' => $token, 'record' => $record];
    }

    // :: STRING, STRING -> ARRAY
    // Validates a single-use token WITHOUT consuming it
    public function resolveOneTimeToken(string $token, string $purpose): array {
        $this->_requireOneTimePurpose($purpose);

        $record = $this->_oneTimeTokens->findByHash($purpose, $this->_digest($token));
        if ($record === null) {
            throw new CTGUserbaseError($purpose === 'password_reset' ? 'RESET_TOKEN_UNKNOWN' : 'VERIFICATION_TOKEN_INVALID');
        }
        if ($record['used_at'] !== null) {
            throw new CTGUserbaseError($purpose === 'password_reset' ? 'RESET_TOKEN_USED' : 'VERIFICATION_TOKEN_INVALID');
        }
        if ($record['expires_at'] <= $this->_clock->now()) {
            throw new CTGUserbaseError($purpose === 'password_reset' ? 'RESET_TOKEN_EXPIRED' : 'VERIFICATION_TOKEN_EXPIRED');
        }
        return $record;
    }

    // :: STRING, STRING -> ARRAY
    // NOTE: Consumption is unconditional once the token validates — a flow that fails afterwards does not resurrect it
    // NOTE: The WRITE is the arbiter, not the read. The resolve decides WHICH error to report — unknown, wrong purpose, expired, already used —
    //       and the row count decides whether THIS caller is the one that spent the token. A caller whose resolve saw the token live and whose
    //       write changed nothing lost a race, and reports the already-used error on the strength of the write alone; there is no third error
    //       type for "lost a race", because what the client can observe is the same in both cases.
    public function consumeOneTimeToken(string $token, string $purpose): array {
        $record  = $this->resolveOneTimeToken($token, $purpose);
        $changed = $this->_oneTimeTokens->markUsed((string) $record['id'], $this->_clock->now());
        if ($changed === 0) {
            throw new CTGUserbaseError($purpose === 'password_reset' ? 'RESET_TOKEN_USED' : 'VERIFICATION_TOKEN_INVALID');
        }
        return $record;
    }

    // :: STRING, STRING, STRING, INT -> VOID
    // NOTE: A JTI may be claimed exactly once; a second claim is MFA_TOKEN_CONSUMED
    // NOTE: The WRITE is the arbiter, not the read. The read exists to distinguish an already-claimed identifier early; the row count is what
    //       decides the outcome, so the insert-then-consume sequence is atomic against concurrent claims by construction rather than by convention
    public function claimJTI(string $jti, string $purpose, string $userId, int $expiresAt): void {
        $record = $this->_usedJTIs->find($jti);
        if ($record !== null && $record['consumed_at'] !== null) {
            throw new CTGUserbaseError('MFA_TOKEN_CONSUMED');
        }
        if ($record === null) {
            $this->_usedJTIs->insert([
                'jti'           => $jti,
                'purpose'       => $purpose,
                'user_id'       => $userId,
                'failure_count' => 0,
                'consumed_at'   => null,
                'expires_at'    => $expiresAt,
            ]);
        }
        $changed = $this->_usedJTIs->markConsumed($jti, $this->_clock->now());
        if ($changed === 0) {
            throw new CTGUserbaseError('MFA_TOKEN_CONSUMED');
        }
    }

    // :: STRING, STRING, STRING, INT -> INT
    // NOTE: Reaching mfa_max_failures burns the JTI, so no later attempt against this token can succeed
    public function recordJTIFailure(string $jti, string $purpose, string $userId, int $expiresAt): int {
        if ($this->_usedJTIs->find($jti) === null) {
            $this->_usedJTIs->insert([
                'jti'           => $jti,
                'purpose'       => $purpose,
                'user_id'       => $userId,
                'failure_count' => 0,
                'consumed_at'   => null,
                'expires_at'    => $expiresAt,
            ]);
        }
        $count = $this->_usedJTIs->incrementFailure($jti);
        if ($count >= $this->_maxFailures) {
            $this->_usedJTIs->markConsumed($jti, $this->_clock->now());
            throw new CTGUserbaseError('MFA_ATTEMPTS_EXCEEDED', null, ['failures' => $count]);
        }
        return $count;
    }

    /**
     *
     * Private Methods
     *
     */

    // :: STRING, {ip:?STRING, user_agent:?STRING}, ?STRING -> {token:STRING, record:ARRAY}
    // The shared mint behind issueRefreshToken and rotateRefreshToken's successor
    private function _mintRefreshToken(string $userId, array $device, ?string $parentId): array {
        $now    = $this->_clock->now();
        $token  = bin2hex($this->_random->bytes($this->_tokenBytes));
        $record = [
            'id'             => '',
            'user_id'        => $userId,
            'token_hash'     => $this->_digest($token),
            'expires_at'     => $now + $this->_refreshTTL,
            'revoked_at'     => null,
            'replaced_by_id' => null,
            'parent_id'      => $parentId,
            'user_agent'     => $device['user_agent'] ?? null,
            'ip'             => $device['ip'] ?? null,
            'created_at'     => $now,
            'last_used_at'   => null,
        ];
        $record['id'] = $this->_refreshTokens->insert($record);

        return ['token' => $token, 'record' => $record];
    }

    // :: STRING -> VOID
    // The four one-time purposes are the whole set; anything else is a caller error
    private function _requireOneTimePurpose(string $purpose): void {
        if (!in_array($purpose, self::ONE_TIME_PURPOSES, true)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'purpose "' . $purpose . '" is not a one-time token purpose');
        }
    }

    // :: STRING -> STRING
    // SHA-256 hex — 64 lowercase characters
    private function _digest(string $value): string {
        return hash('sha256', $value);
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: ARRAY -> ctgTokenLifecycle
    public static function init(array $config): static {
        return new static($config);
    }

}

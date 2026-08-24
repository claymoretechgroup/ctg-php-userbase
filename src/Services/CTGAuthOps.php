<?php
declare(strict_types=1);

namespace CTG\Userbase\Services;

use CTG\Userbase\CTGUserbaseError;
use CTG\Userbase\Interfaces;
use CTG\Userbase\Interfaces\Mailer;

// The design doc's Auth Flows table: registration, verification, login, the second factor, rotation, logout, password recovery, the email-change triangle, and the ten self-service operations
// NOTE: Every self-service check is TARGETLESS — a plain hasPermission before any storage read. This class never reads a scoped permission list, which is Release Gate 9 in its whole-file form.
class CTGAuthOps {

    /* Constants */

    public const STATUSES = ['pending', 'active', 'locked'];

    // The hard ceiling on a password, enforced whatever password_max_length is configured with
    public const PASSWORD_MAX_CEILING = 256;

    // The width `users.name` gives the column, and therefore the point past which a display name cannot be stored at all
    public const NAME_MAX_LENGTH = 255;

    // The four composition requirements, in the order details.failed reports them
    public const COMPOSITION_RULES = ['uppercase', 'lowercase', 'digit', 'special'];

    // The keys `updateProfile` refuses outright — authority, identity, and every credential field
    public const PROFILE_FORBIDDEN = [
        'email', 'roles', 'group_ids', 'status', 'id',
        'password', 'password_hash', 'current_password', 'new_password',
        'totp_enabled', 'totp_secret_enc', 'totp_last_step',
        'pending_email', 'email_verified_at',
    ];

    // The fourteen substitutable contracts, by binding key
    public const CONTRACT_BINDINGS = [
        'clock'           => Interfaces\Clock::class,
        'random'          => Interfaces\RandomSource::class,
        'hasher'          => Interfaces\PasswordHasher::class,
        'cipher'          => Interfaces\SecretCipher::class,
        'mailer'          => Interfaces\Mailer::class,
        'users'           => Interfaces\UserStorage::class,
        'roles'           => Interfaces\RoleStorage::class,
        'groups'          => Interfaces\GroupStorage::class,
        'permissions'     => Interfaces\PermissionStorage::class,
        'refresh_tokens'  => Interfaces\RefreshTokenStorage::class,
        'one_time_tokens' => Interfaces\OneTimeTokenStorage::class,
        'recovery_codes'  => Interfaces\RecoveryCodeStorage::class,
        'login_attempts'  => Interfaces\LoginAttemptStorage::class,
        'used_jtis'       => Interfaces\UsedJTIStorage::class,
    ];

    // The five collaborating services, by binding key
    public const SERVICE_BINDINGS = [
        'jwt'                => CTGJWTService::class,
        'totp'               => CTGTOTPService::class,
        'permission_service' => CTGPermissionService::class,
        'recovery'           => CTGRecoveryCodeService::class,
        'token_lifecycle'    => CTGTokenLifecycle::class,
    ];

    /* Instance Properties */
    private array $_policy;
    private Interfaces\Clock $_clock;
    private Interfaces\RandomSource $_random;
    private Interfaces\PasswordHasher $_hasher;
    private Interfaces\SecretCipher $_cipher;
    private Interfaces\Mailer $_mailer;
    private Interfaces\UserStorage $_users;
    private Interfaces\RoleStorage $_roles;
    private Interfaces\GroupStorage $_groups;
    private Interfaces\PermissionStorage $_permissionStorage;
    private Interfaces\RefreshTokenStorage $_refreshTokens;
    private Interfaces\OneTimeTokenStorage $_oneTimeTokens;
    private Interfaces\RecoveryCodeStorage $_recoveryCodes;
    private Interfaces\LoginAttemptStorage $_loginAttempts;
    private Interfaces\UsedJTIStorage $_usedJTIs;
    private CTGJWTService $_jwt;
    private CTGTOTPService $_totp;
    private CTGPermissionService $_permissions;
    private CTGRecoveryCodeService $_recovery;
    private CTGTokenLifecycle $_tokens;

    // CONSTRUCTOR :: ARRAY -> $this
    // Consumes the shared configuration map plus every contract and service
    // NOTE: Validates eagerly; every violation is INVALID_ARGUMENT at construction, naming what is wrong
    public function __construct(array $config) {
        $this->_policy = self::validateSharedConfig($config);

        $this->_clock             = $config['clock'];
        $this->_random            = $config['random'];
        $this->_hasher            = $config['hasher'];
        $this->_cipher            = $config['cipher'];
        $this->_mailer            = $config['mailer'];
        $this->_users             = $config['users'];
        $this->_roles             = $config['roles'];
        $this->_groups            = $config['groups'];
        $this->_permissionStorage = $config['permissions'];
        $this->_refreshTokens     = $config['refresh_tokens'];
        $this->_oneTimeTokens     = $config['one_time_tokens'];
        $this->_recoveryCodes     = $config['recovery_codes'];
        $this->_loginAttempts     = $config['login_attempts'];
        $this->_usedJTIs          = $config['used_jtis'];

        $this->_jwt         = $config['jwt'];
        $this->_totp        = $config['totp'];
        $this->_permissions = $config['permission_service'];
        $this->_recovery    = $config['recovery'];
        $this->_tokens      = $config['token_lifecycle'];
    }

    /**
     *
     * Instance Methods — attempt policy
     *
     */

    // :: STRING -> VOID
    // The flat delay: the first attempt_free_failures inside the window cost nothing, and every one after that must be attempt_retry_delay seconds after the last attempt
    public function checkAttempt(string $identifier): void {
        $now   = $this->_clock->now();
        $since = $now - $this->_policy['attempt_window_seconds'];

        if ($this->_loginAttempts->countFailuresSince($identifier, $since) < $this->_policy['attempt_free_failures']) {
            return;
        }
        $last = $this->_loginAttempts->lastAttemptAt($identifier);
        if ($last !== null && ($now - $last) < $this->_policy['attempt_retry_delay']) {
            throw new CTGUserbaseError('TOO_MANY_ATTEMPTS', null, [
                'retry_after' => $this->_policy['attempt_retry_delay'] - ($now - $last),
            ]);
        }
    }

    /**
     *
     * Instance Methods — session construction
     *
     */

    // :: ARRAY, {ip:?STRING, user_agent:?STRING} -> sessionState
    // Begins a rotation chain. Device novelty is evaluated FIRST, before the token that would otherwise match it exists.
    public function startSession(array $user, array $device): array {
        $now   = $this->_clock->now();
        $novel = $this->_isNovelDevice((string) $user['id'], $device, $now);

        $refresh = $this->_tokens->issueRefreshToken((string) $user['id'], $device);
        $granted = $this->_permissions->resolveGrants($user['roles'], $user['group_ids']);
        $access  = $this->_jwt->issue((string) $user['id'], $granted, 'full', $this->_policy['access_ttl']);

        // The session identity binding, minted here and in renewSession and nowhere else. The pair
        // (access token jti, refresh record) is established at issue time by the only two operations
        // that ever issue an access token, and it names exactly one record: the live end of this chain.
        $this->_refreshTokens->bindAccessJTI(
            (string) $refresh['record']['id'],
            (string) $access['claims']['jti']
        );

        if ($novel) {
            $this->_mail(Mailer::NEW_DEVICE_LOGIN, (string) $user['email'], [
                'ip'         => $device['ip'] ?? null,
                'user_agent' => $device['user_agent'] ?? null,
                'at'         => $now,
            ]);
        }

        return [
            'access_token'       => $access['token'],
            'access_expires_at'  => $access['claims']['exp'],
            'refresh_token'      => $refresh['token'],
            'refresh_expires_at' => $refresh['record']['expires_at'],
        ];
    }

    // :: ARRAY, {plaintext:STRING, record:ARRAY} -> sessionState
    // Continues an existing chain with the successor the rotation already minted — it mints nothing, takes no device, and never notifies
    public function renewSession(array $user, array $refreshToken): array {
        $granted = $this->_permissions->resolveGrants($user['roles'], $user['group_ids']);
        $access  = $this->_jwt->issue((string) $user['id'], $granted, 'full', $this->_policy['access_ttl']);

        // The binding follows the chain FORWARD onto the successor, so the newest access token
        // always names the newest live record.
        $this->_refreshTokens->bindAccessJTI(
            (string) $refreshToken['record']['id'],
            (string) $access['claims']['jti']
        );

        return [
            'access_token'       => $access['token'],
            'access_expires_at'  => $access['claims']['exp'],
            'refresh_token'      => $refreshToken['plaintext'],
            'refresh_expires_at' => $refreshToken['record']['expires_at'],
        ];
    }

    // :: ARRAY -> ARRAY|NULL
    // Session Identity: the caller's own refresh record, resolved from the presented access token's `jti` claim, or NULL when it cannot be identified.
    // NOTE: Positional, like checkAttempt / startSession / renewSession — it takes a CLAIM array, not an operation input map, and is not endpoint-reachable.
    // NOTE: A record belonging to another account is treated as NO MATCH rather than as an error: it is unreachable without a forged token, and the
    //       fail-closed answer is "spare nothing".
    // NOTE: Every consumer treats a NULL the same way — nothing is spared. An access token minted before this binding existed, a record already purged,
    //       a chain already revoked: all of them lose every session including the caller's own, which is the safe direction for an operation that ends sessions.
    public function sessionOfActor(array $actor): ?array {
        $jti = $actor['jti'] ?? null;
        if (!is_string($jti) || $jti === '') {
            return null;
        }
        $record = $this->_refreshTokens->findByAccessJTI($jti);
        if ($record === null) {
            return null;
        }
        if ((string) $record['user_id'] !== (string) ($actor['sub'] ?? '')) {
            return null;
        }
        return $record;
    }

    /**
     *
     * Instance Methods — authentication lifecycle
     *
     */

    // :: {email:STRING, password:STRING, name?:?STRING, ip:?STRING} -> {status:STRING}
    // NOTE: All four branches — fresh, pending resend, active collision, locked collision — return the identical value, and none of them overwrites an existing credential
    // NOTE: hash() runs exactly once on every branch — the fresh branch stores what it hashed, the other three discard it. Release Gate 4 audits this by counting invocations, never by timing.
    public function register(array $input): array {
        $this->_rejectGroupIds($input);

        $email = $this->_requireEmail($input['email'] ?? '');
        $this->_requirePassword((string) ($input['password'] ?? ''));
        $name = self::requireName($input['name'] ?? null);

        $now      = $this->_clock->now();
        $existing = $this->_users->findByEmail($email);

        if ($existing !== null) {
            // Hash and discard. No branch of this operation may skip the
            // KDF: a branch that answered without it would be measurably
            // faster, and the difference is an account-existence oracle on
            // an unauthenticated endpoint. The result is thrown away —
            // neither collision branch ever writes a credential.
            $this->_hasher->hash((string) $input['password']);

            if ($existing['status'] === 'pending') {
                $this->_oneTimeTokens->invalidateAllForUser((string) $existing['id'], 'email_verify', $now);
                $this->_sendVerification((string) $existing['id'], $email);
                return ['status' => 'verification_sent'];
            }
            $this->_mail(Mailer::EMAIL_ALREADY_REGISTERED_NOTICE, $email, [
                'attempted_at' => $now,
                'ip'           => $input['ip'] ?? null,
            ]);
            return ['status' => 'verification_sent'];
        }

        $userId = $this->_users->insert([
            'id'                => '',
            'email'             => $email,
            'password_hash'     => $this->_hasher->hash((string) $input['password']),
            'name'              => $name,
            'roles'             => ['user'],
            'group_ids'         => [],
            'status'            => 'pending',
            'email_verified_at' => null,
            'totp_secret_enc'   => null,
            'totp_enabled'      => false,
            'totp_last_step'    => null,
            'pending_email'     => null,
            'created_at'        => $now,
            'updated_at'        => $now,
        ]);
        $this->_sendVerification($userId, $email);

        return ['status' => 'verification_sent'];
    }

    // :: {token:STRING} -> profile
    public function verifyEmail(array $input): array {
        $record = $this->_tokens->consumeOneTimeToken((string) ($input['token'] ?? ''), 'email_verify');

        $user = $this->_users->findById((string) $record['user_id']);
        if ($user === null) {
            throw new CTGUserbaseError('VERIFICATION_TOKEN_INVALID');
        }
        if ($user['status'] !== 'pending' && $user['status'] !== 'active') {
            throw new CTGUserbaseError('ACCOUNT_LOCKED');
        }

        $now = $this->_clock->now();
        $this->_users->update((string) $user['id'], [
            'status'            => 'active',
            'email_verified_at' => $now,
            'updated_at'        => $now,
        ]);

        return $this->_profile(array_merge($user, ['status' => 'active', 'email_verified_at' => $now]));
    }

    // :: {email:STRING, password:STRING, ip:?STRING, user_agent?:?STRING} -> loginResult
    // NOTE: The password is verified unconditionally, against the dummy hash when no account was found — short-circuiting it re-enables account enumeration by timing
    public function login(array $input): array {
        $email = $this->_normalizeEmail((string) ($input['email'] ?? ''));
        $this->checkAttempt($email);

        $user = $this->_users->findByEmail($email);
        $hash = $user === null ? $this->_hasher->dummyHash() : (string) $user['password_hash'];
        $ok   = $this->_hasher->verify((string) ($input['password'] ?? ''), $hash);

        $now = $this->_clock->now();
        if ($user === null || $ok !== true) {
            $this->_loginAttempts->record($email, $input['ip'] ?? null, false, $now);
            throw new CTGUserbaseError('INVALID_CREDENTIALS');
        }

        try {
            $this->_requireFit($user, true);
        } catch (CTGUserbaseError $error) {
            $this->_loginAttempts->record($email, $input['ip'] ?? null, false, $now);
            throw $error;
        }

        $this->_loginAttempts->record($email, $input['ip'] ?? null, true, $now);

        if ($user['totp_enabled'] === true) {
            // The three list claims, all empty and all present — built from
            // GRANT_KEYS so this file names no claim key it must never read
            $challenge = $this->_jwt->issue(
                (string) $user['id'],
                array_fill_keys(CTGJWTService::GRANT_KEYS, []),
                'mfa_pending',
                $this->_policy['mfa_pending_ttl']
            );
            $this->_usedJTIs->insert([
                'jti'           => $challenge['claims']['jti'],
                'purpose'       => 'mfa_pending',
                'user_id'       => (string) $user['id'],
                'failure_count' => 0,
                'consumed_at'   => null,
                'expires_at'    => $challenge['claims']['exp'],
            ]);
            return [
                'mfa_required'   => true,
                'mfa_token'      => $challenge['token'],
                'mfa_expires_at' => $challenge['claims']['exp'],
            ];
        }

        return [
            'mfa_required' => false,
            'user'         => $this->_profile($user),
            'state'        => $this->startSession($user, $this->_device($input)),
        ];
    }

    // :: {mfa_token:STRING, code?:STRING, recovery_code?:STRING, ip:?STRING, user_agent?:?STRING} -> authenticated
    public function verifyMFA(array $input): array {
        $this->_requireExactlyOneFactor($input);

        $claims = $this->_jwt->verify((string) ($input['mfa_token'] ?? ''), 'mfa_pending');
        $this->checkAttempt((string) $claims['sub']);

        $ledger = $this->_usedJTIs->find((string) $claims['jti']);
        if ($ledger === null || $ledger['consumed_at'] !== null) {
            throw new CTGUserbaseError('MFA_TOKEN_CONSUMED');
        }

        $user = $this->_users->findById((string) $claims['sub']);
        if ($user === null) {
            throw new CTGUserbaseError('MFA_TOKEN_CONSUMED');
        }
        $this->_requireFit($user, false);

        if ($user['totp_enabled'] !== true) {
            throw new CTGUserbaseError('TOTP_NOT_ENABLED');
        }

        $now = $this->_clock->now();
        try {
            $this->_verifySecondFactor($user, $input);
        } catch (CTGUserbaseError $error) {
            $this->_loginAttempts->record((string) $claims['sub'], $input['ip'] ?? null, false, $now);
            $this->_tokens->recordJTIFailure(
                (string) $claims['jti'],
                'mfa_pending',
                (string) $claims['sub'],
                (int) $claims['exp']
            );
            throw $error;
        }

        // The claim runs BEFORE the session is started, and it is the conditional write's row count — not the
        // ledger read above — that decides whether this call may proceed. Two calls presenting the same valid
        // challenge and the same correct second factor therefore produce exactly one session; the second is
        // MFA_TOKEN_CONSUMED, with no session, no refresh chain and no access token behind it.
        $this->_tokens->claimJTI((string) $claims['jti'], 'mfa_pending', (string) $claims['sub'], (int) $claims['exp']);
        $this->_loginAttempts->record((string) $claims['sub'], $input['ip'] ?? null, true, $this->_clock->now());

        return [
            'user'  => $this->_profile($user),
            'state' => $this->startSession($user, $this->_device($input)),
        ];
    }

    // :: {refresh_token:STRING, ip:?STRING, user_agent?:?STRING} -> authenticated
    // NOTE: The reuse catch performs EXACTLY ONE storage read — the owner lookup the error's own user_id authorizes — and re-throws the same error object
    public function refresh(array $input): array {
        $device = $this->_device($input);

        try {
            $rotation = $this->_tokens->rotateRefreshToken((string) ($input['refresh_token'] ?? ''), $device);
        } catch (CTGUserbaseError $error) {
            if ($error->type === 'REFRESH_TOKEN_REUSED') {
                $owner = $this->_users->findById((string) $error->data['user_id']);
                if ($owner !== null) {
                    // A notification with nowhere to go must not turn a detected
                    // theft into a fatal error — the same reason the null-owner
                    // branch skips the dispatch rather than failing
                    try {
                        $this->_mail(Mailer::REFRESH_REUSE_DETECTED, (string) $owner['email'], [
                            'at'            => $this->_clock->now(),
                            'revoked_count' => $error->data['revoked_count'],
                        ]);
                    } catch (\Throwable) {
                    }
                }
            }
            throw $error;
        }

        $user = $this->_users->findById((string) $rotation['previous']['user_id']);
        if ($user === null || !$this->_isFit($user, false)) {
            $this->_tokens->revokeRefreshToken((string) $rotation['record']['id']);
            throw new CTGUserbaseError('ACCOUNT_LOCKED');
        }

        $this->_refreshTokens->markUsed((string) $rotation['previous']['id'], $this->_clock->now());

        return [
            'user'  => $this->_profile($user),
            'state' => $this->renewSession($user, [
                'plaintext' => $rotation['token'],
                'record'    => $rotation['record'],
            ]),
        ];
    }

    // :: {refresh_token:STRING} -> {status:STRING}
    // NOTE: Returns the same value whether or not a session existed — logout never reports what it found
    public function logout(array $input): array {
        $record = $this->_refreshTokens->findByHash($this->_digest((string) ($input['refresh_token'] ?? '')));
        if ($record !== null && $record['revoked_at'] === null) {
            $this->_tokens->revokeRefreshToken((string) $record['id']);
        }
        return ['status' => 'logged_out'];
    }

    // :: {email:STRING, ip:?STRING} -> {status:STRING}
    // NOTE: Step 4 decides only whether mail is dispatched; every branch returns the identical value, malformed addresses included
    public function forgotPassword(array $input): array {
        $email = $this->_normalizeEmail((string) ($input['email'] ?? ''));
        $this->checkAttempt($email);

        if (!$this->_isValidEmail($email)) {
            return ['status' => 'reset_sent'];
        }

        $user = $this->_users->findByEmail($email);
        if ($user !== null && ($user['status'] === 'pending' || $user['status'] === 'active')) {
            $now = $this->_clock->now();
            $this->_oneTimeTokens->invalidateAllForUser((string) $user['id'], 'password_reset', $now);
            $issued = $this->_tokens->issueOneTimeToken((string) $user['id'], 'password_reset');
            $this->_mail(Mailer::PASSWORD_RESET_LINK, (string) $user['email'], [
                'token'        => $issued['token'],
                'expires_at'   => $issued['record']['expires_at'],
                'mfa_required' => $user['totp_enabled'] === true,
            ]);
        }

        return ['status' => 'reset_sent'];
    }

    // :: {token:STRING, new_password:STRING, code?:STRING, recovery_code?:STRING, ip:?STRING} -> {status:STRING}
    // NOTE: An UNEVALUATED submission is free and an EVALUATED one is final — the token is consumed at step 5 and everything past it spends it, whatever the outcome
    public function resetPassword(array $input): array {
        $this->_requirePassword((string) ($input['new_password'] ?? ''));

        $token  = (string) ($input['token'] ?? '');
        $record = $this->_tokens->resolveOneTimeToken($token, 'password_reset');

        $user = $this->_users->findById((string) $record['user_id']);
        if ($user === null) {
            throw new CTGUserbaseError('RESET_TOKEN_UNKNOWN');
        }
        if ($user['status'] !== 'pending' && $user['status'] !== 'active') {
            throw new CTGUserbaseError('ACCOUNT_LOCKED');
        }

        $hasCode     = array_key_exists('code', $input) && $input['code'] !== null;
        $hasRecovery = array_key_exists('recovery_code', $input) && $input['recovery_code'] !== null;
        if ($user['totp_enabled'] === true) {
            if (!$hasCode && !$hasRecovery) {
                throw new CTGUserbaseError('MFA_REQUIRED');
            }
            if ($hasCode && $hasRecovery) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', 'exactly one of code and recovery_code must be supplied');
            }
        }

        $now = $this->_clock->now();
        $this->_oneTimeTokens->markUsed((string) $record['id'], $now);

        if ($user['totp_enabled'] === true) {
            $this->_verifySecondFactor($user, $input);
        }

        $fields = [
            'password_hash' => $this->_hasher->hash((string) $input['new_password']),
            'updated_at'    => $now,
        ];
        if ($user['status'] === 'pending') {
            $fields['status'] = 'active';
        }
        if ($user['email_verified_at'] === null) {
            $fields['email_verified_at'] = $now;
        }
        $this->_users->update((string) $user['id'], $fields);

        $this->_refreshTokens->revokeAllForUser((string) $user['id'], $now);
        $this->_loginAttempts->record((string) $user['email'], $input['ip'] ?? null, true, $now);
        $this->_mail(Mailer::PASSWORD_RESET_COMPLETED, (string) $user['email'], ['completed_at' => $now]);

        return ['status' => 'password_reset'];
    }

    /**
     *
     * Instance Methods — email-token operations
     *
     */

    // :: {token:STRING} -> profile
    // NOTE: Revokes EVERY session, with none spared, and takes no input by which one could be. It is unauthenticated — reached by presenting an emailed
    //       one-time token — so there is no access token, no actor and no jti from which Session Identity could resolve a caller's session.
    // NOTE: Revoking everything is the right answer and not merely the available one: the caller has proved control of the NEW mailbox, which says nothing
    //       about which live sessions are theirs, and an email change is exactly when an attacker holding a session would be locking the owner out.
    public function confirmEmailChange(array $input): array {
        $record = $this->_tokens->consumeOneTimeToken((string) ($input['token'] ?? ''), 'email_change');

        $user = $this->_users->findById((string) $record['user_id']);
        if ($user === null) {
            throw new CTGUserbaseError('VERIFICATION_TOKEN_INVALID');
        }

        $target = (string) (($record['payload'] ?? [])['new_email'] ?? '');
        if ($user['pending_email'] === null || $user['pending_email'] !== $target) {
            throw new CTGUserbaseError('EMAIL_CHANGE_NOT_PENDING');
        }
        if ($this->_users->findByEmail($target) !== null) {
            throw new CTGUserbaseError('EMAIL_ALREADY_IN_USE');
        }

        $now      = $this->_clock->now();
        $previous = (string) $user['email'];
        $this->_users->update((string) $user['id'], [
            'email'             => $target,
            'pending_email'     => null,
            'email_verified_at' => $now,
            'updated_at'        => $now,
        ]);

        $revert = $this->_tokens->issueOneTimeToken((string) $user['id'], 'email_change_revert', [
            'previous_email' => $previous,
        ]);
        $this->_mail(Mailer::EMAIL_CHANGE_NOTICE, $previous, [
            'new_email'    => $target,
            'revert_token' => $revert['token'],
            'expires_at'   => $revert['record']['expires_at'],
        ]);

        $this->_refreshTokens->revokeAllForUser((string) $user['id'], $now);

        return $this->_profile(array_merge($user, [
            'email'             => $target,
            'pending_email'     => null,
            'email_verified_at' => $now,
        ]));
    }

    // :: {token:STRING} -> {status:STRING}
    public function revertEmailChange(array $input): array {
        $record = $this->_tokens->consumeOneTimeToken((string) ($input['token'] ?? ''), 'email_change_revert');

        $user = $this->_users->findById((string) $record['user_id']);
        if ($user === null) {
            throw new CTGUserbaseError('VERIFICATION_TOKEN_INVALID');
        }

        $previous = (string) (($record['payload'] ?? [])['previous_email'] ?? '');
        $holder   = $this->_users->findByEmail($previous);
        if ($holder !== null && (string) $holder['id'] !== (string) $user['id']) {
            throw new CTGUserbaseError('EMAIL_ALREADY_IN_USE');
        }

        $now = $this->_clock->now();
        $this->_users->update((string) $user['id'], [
            'email'         => $previous,
            'pending_email' => null,
            'updated_at'    => $now,
        ]);
        $this->_refreshTokens->revokeAllForUser((string) $user['id'], $now);
        $this->_mail(Mailer::EMAIL_CHANGE_REVERTED, $previous, ['at' => $now]);

        return ['status' => 'reverted'];
    }

    /**
     *
     * Instance Methods — self-service
     *
     */

    // :: {actor:ARRAY} -> {provisioning_uri:STRING, secret:STRING}
    public function setupMFA(array $input): array {
        $user = $this->_self($input, 'mfa:manage');
        if ($user['totp_enabled'] === true) {
            throw new CTGUserbaseError('TOTP_ALREADY_ENABLED');
        }

        $secret = $this->_totp->generateSecret();
        $this->_users->update((string) $user['id'], [
            'totp_secret_enc' => $this->_cipher->encrypt($secret),
            'totp_enabled'    => false,
            'totp_last_step'  => null,
            'updated_at'      => $this->_clock->now(),
        ]);

        return [
            'provisioning_uri' => $this->_totp->provisioningURI($secret, (string) $user['email']),
            'secret'           => $secret,
        ];
    }

    // :: {actor:ARRAY, code:STRING} -> {recovery_codes:[STRING]}
    // NOTE: Uncapped and undelayed by design — the caller already holds the session, the permission, and the staged secret
    public function confirmMFA(array $input): array {
        $user = $this->_self($input, 'mfa:manage');
        if ($user['totp_enabled'] === true) {
            throw new CTGUserbaseError('TOTP_ALREADY_ENABLED');
        }
        if ($user['totp_secret_enc'] === null) {
            throw new CTGUserbaseError('TOTP_SETUP_NOT_STARTED');
        }

        $result = $this->_totp->verify(
            $this->_cipher->decrypt((string) $user['totp_secret_enc']),
            (string) ($input['code'] ?? ''),
            null
        );

        $now = $this->_clock->now();
        $this->_users->update((string) $user['id'], [
            'totp_enabled'   => true,
            'totp_last_step' => $result['time_step'],
            'updated_at'     => $now,
        ]);

        $generated = $this->_recovery->generate();
        $this->_recoveryCodes->replaceAllForUser((string) $user['id'], $generated['hashes']);
        $this->_mail(Mailer::MFA_ENABLED, (string) $user['email'], ['enabled_at' => $now]);

        return ['recovery_codes' => $generated['codes']];
    }

    // :: {actor:ARRAY, password:STRING, code?:STRING, recovery_code?:STRING} -> profile
    public function disableMFA(array $input): array {
        $user = $this->_self($input, 'mfa:manage');
        if ($user['totp_enabled'] !== true) {
            throw new CTGUserbaseError('TOTP_NOT_ENABLED');
        }
        if ($this->_hasher->verify((string) ($input['password'] ?? ''), (string) $user['password_hash']) !== true) {
            throw new CTGUserbaseError('INVALID_CREDENTIALS');
        }

        $this->_requireExactlyOneFactor($input);
        $this->_verifySecondFactor($user, $input);

        $now = $this->_clock->now();
        $this->_users->update((string) $user['id'], [
            'totp_enabled'    => false,
            'totp_secret_enc' => null,
            'totp_last_step'  => null,
            'updated_at'      => $now,
        ]);
        $this->_recoveryCodes->deleteAllForUser((string) $user['id']);
        $this->_mail(Mailer::MFA_DISABLED, (string) $user['email'], ['disabled_at' => $now]);

        return $this->_profile(array_merge($user, [
            'totp_enabled'    => false,
            'totp_secret_enc' => null,
            'totp_last_step'  => null,
        ]));
    }

    // :: {actor:ARRAY, current_password:STRING, new_password:STRING} -> {status:STRING}
    // NOTE: Spares the session sessionOfActor($actor) names; a NULL spares nothing. There is no token parameter and no conforming client could fill one —
    //       the refresh cookie is scoped to the authentication path (/auth) and is presented nowhere else.
    // NOTE: The caller keeps working and is told nothing extra — no reissued token, no cookie — because the credentials it already holds are still the live ones.
    public function changePassword(array $input): array {
        $user = $this->_self($input, 'password:change');

        if ($this->_hasher->verify((string) ($input['current_password'] ?? ''), (string) $user['password_hash']) !== true) {
            throw new CTGUserbaseError('INVALID_CREDENTIALS');
        }
        $this->_requirePassword((string) ($input['new_password'] ?? ''));

        $now = $this->_clock->now();
        $this->_users->update((string) $user['id'], [
            'password_hash' => $this->_hasher->hash((string) $input['new_password']),
            'updated_at'    => $now,
        ]);
        $mine = $this->sessionOfActor($input['actor'] ?? []);
        $this->_refreshTokens->revokeAllForUser(
            (string) $user['id'],
            $now,
            $mine === null ? null : (string) $mine['id']
        );
        $this->_mail(Mailer::PASSWORD_CHANGED, (string) $user['email'], ['changed_at' => $now]);

        return ['status' => 'password_changed'];
    }

    // :: {actor:ARRAY} -> [sessionSummary]
    // NOTE: `current` is TRUE for the record sessionOfActor($actor) names and FALSE for every other; when it names none, no summary is current
    public function listSessions(array $input): array {
        $actor = $this->_requireActor($input, 'sessions:manage');

        $mine = $this->sessionOfActor($actor);

        $summaries = [];
        foreach ($this->_refreshTokens->listActiveByUser((string) $actor['sub'], $this->_clock->now()) as $record) {
            $summaries[] = [
                'id'           => $record['id'],
                'ip'           => $record['ip'],
                'user_agent'   => $record['user_agent'],
                'created_at'   => $record['created_at'],
                'last_used_at' => $record['last_used_at'],
                'current'      => $mine !== null && (string) $record['id'] === (string) $mine['id'],
            ];
        }
        return $summaries;
    }

    // :: {actor:ARRAY, session_id:STRING} -> {status:STRING}
    public function revokeSession(array $input): array {
        $actor = $this->_requireActor($input, 'sessions:manage');

        $record = $this->_refreshTokens->findById((string) ($input['session_id'] ?? ''));
        if ($record === null) {
            throw new CTGUserbaseError('SESSION_NOT_FOUND');
        }
        if ((string) $record['user_id'] !== (string) $actor['sub']) {
            throw new CTGUserbaseError('SESSION_NOT_OWNED');
        }

        $this->_tokens->revokeRefreshToken((string) $record['id']);
        return ['status' => 'revoked'];
    }

    // :: {actor:ARRAY} -> {status:STRING, count:INT}
    // NOTE: Spares the session sessionOfActor($actor) names; a NULL spares nothing — an operation whose purpose is to end sessions fails closed
    public function revokeOtherSessions(array $input): array {
        $actor = $this->_requireActor($input, 'sessions:manage');

        $mine  = $this->sessionOfActor($actor);
        $count = $this->_refreshTokens->revokeAllForUser(
            (string) $actor['sub'],
            $this->_clock->now(),
            $mine === null ? null : (string) $mine['id']
        );
        return ['status' => 'revoked', 'count' => $count];
    }

    // :: {actor:ARRAY, new_email:STRING, password:STRING, code?:STRING, recovery_code?:STRING} -> {status:STRING}
    // NOTE: Step 6 is the ONE place this library reports address existence, and it sits behind a session, a password and a second factor
    public function requestEmailChange(array $input): array {
        $user     = $this->_self($input, 'email:change');
        $newEmail = $this->_requireEmail($input['new_email'] ?? '');

        if ($this->_hasher->verify((string) ($input['password'] ?? ''), (string) $user['password_hash']) !== true) {
            throw new CTGUserbaseError('INVALID_CREDENTIALS');
        }

        if ($user['totp_enabled'] === true) {
            $this->_requireExactlyOneFactor($input, true);
            $this->_verifySecondFactor($user, $input);
        }

        if ($this->_users->findByEmail($newEmail) !== null) {
            throw new CTGUserbaseError('EMAIL_ALREADY_IN_USE');
        }

        $now = $this->_clock->now();
        $this->_users->update((string) $user['id'], [
            'pending_email' => $newEmail,
            'updated_at'    => $now,
        ]);

        $issued = $this->_tokens->issueOneTimeToken((string) $user['id'], 'email_change', ['new_email' => $newEmail]);
        $this->_mail(Mailer::EMAIL_CHANGE_VERIFY, $newEmail, [
            'token'      => $issued['token'],
            'expires_at' => $issued['record']['expires_at'],
        ]);

        return ['status' => 'verification_sent'];
    }

    // :: {actor:ARRAY} -> profile
    public function getProfile(array $input): array {
        return $this->_profile($this->_self($input, 'profile:read'));
    }

    // :: {actor:ARRAY, name?:?STRING} -> profile
    // NOTE: Authority, identity and credential fields are not updatable here; supplying any of them is INVALID_ARGUMENT and nothing is written
    public function updateProfile(array $input): array {
        $actor = $this->_requireActor($input, 'profile:update');

        foreach (self::PROFILE_FORBIDDEN as $key) {
            if (array_key_exists($key, $input)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', 'the field "' . $key . '" is not updatable through updateProfile');
            }
        }

        $user = $this->_users->findById((string) $actor['sub']);
        if ($user === null) {
            throw new CTGUserbaseError('USER_NOT_FOUND');
        }

        if (!array_key_exists('name', $input)) {
            return $this->_profile($user);
        }

        $name = self::requireName($input['name']);
        $this->_users->update((string) $user['id'], [
            'name'       => $name,
            'updated_at' => $this->_clock->now(),
        ]);

        return $this->_profile(array_merge($user, ['name' => $name]));
    }

    /**
     *
     * Private Methods
     *
     */

    // :: ARRAY, STRING -> ARRAY
    // The targetless self-service gate, then the actor's own record. The permission is tested BEFORE any storage read.
    private function _self(array $input, string $permission): array {
        $actor = $this->_requireActor($input, $permission);

        $user = $this->_users->findById((string) $actor['sub']);
        if ($user === null) {
            throw new CTGUserbaseError('USER_NOT_FOUND');
        }
        return $user;
    }

    // :: ARRAY, STRING -> ARRAY
    // Step 0 of every self-service operation: a plain hasPermission, which no scoped grant can satisfy
    private function _requireActor(array $input, string $permission): array {
        $actor = $input['actor'] ?? null;
        if (!is_array($actor)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'actor is required');
        }
        if (!$this->_permissions->hasPermission($actor, $permission)) {
            throw new CTGUserbaseError('PERMISSION_DENIED');
        }
        return $actor;
    }

    // :: ARRAY, BOOL -> VOID
    // The fitness evaluation login step 6 states: status, then the effective role set
    private function _requireFit(array $user, bool $pendingIsDistinct): void {
        if ($user['status'] === 'pending') {
            throw new CTGUserbaseError($pendingIsDistinct ? 'ACCOUNT_PENDING' : 'ACCOUNT_LOCKED');
        }
        if ($user['status'] !== 'active') {
            throw new CTGUserbaseError('ACCOUNT_LOCKED');
        }
        if ($this->_permissions->effectiveRoles($user['roles'], $user['group_ids']) === []) {
            throw new CTGUserbaseError('ACCOUNT_LOCKED');
        }
    }

    // :: ARRAY, BOOL -> BOOL
    // The same evaluation as a predicate, for the one caller that must revoke before it throws
    private function _isFit(array $user, bool $pendingIsDistinct): bool {
        try {
            $this->_requireFit($user, $pendingIsDistinct);
            return true;
        } catch (CTGUserbaseError) {
            return false;
        }
    }

    // :: STRING, {ip:?STRING, user_agent:?STRING}, INT -> BOOL
    private function _isNovelDevice(string $userId, array $device, int $now): bool {
        $ip        = $device['ip'] ?? null;
        $userAgent = $device['user_agent'] ?? null;
        foreach ($this->_refreshTokens->listActiveByUser($userId, $now) as $record) {
            if ($record['ip'] === $ip && $record['user_agent'] === $userAgent) {
                return false;
            }
        }
        return true;
    }

    // :: ARRAY -> {ip:?STRING, user_agent:?STRING}
    private function _device(array $input): array {
        return [
            'ip'         => $input['ip'] ?? null,
            'user_agent' => $input['user_agent'] ?? null,
        ];
    }

    // :: ARRAY, BOOL -> VOID
    // Exactly one of code and recovery_code, or INVALID_ARGUMENT — MFA_REQUIRED when neither is present and the caller states that absence is its own answer
    private function _requireExactlyOneFactor(array $input, bool $absenceIsMFARequired = false): void {
        $hasCode     = array_key_exists('code', $input) && $input['code'] !== null;
        $hasRecovery = array_key_exists('recovery_code', $input) && $input['recovery_code'] !== null;

        if (!$hasCode && !$hasRecovery) {
            throw new CTGUserbaseError(
                $absenceIsMFARequired ? 'MFA_REQUIRED' : 'INVALID_ARGUMENT',
                $absenceIsMFARequired ? null : 'exactly one of code and recovery_code must be supplied'
            );
        }
        if ($hasCode && $hasRecovery) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'exactly one of code and recovery_code must be supplied');
        }
    }

    // :: ARRAY, ARRAY -> VOID
    // The second factor, verified the one way every flow verifies it: a TOTP code advances totp_last_step and dispatches nothing; a recovery code is redeemed and dispatches RECOVERY_CODE_USED
    private function _verifySecondFactor(array $user, array $input): void {
        if (array_key_exists('code', $input) && $input['code'] !== null) {
            $result = $this->_totp->verify(
                $this->_cipher->decrypt((string) $user['totp_secret_enc']),
                (string) $input['code'],
                $user['totp_last_step'] === null ? null : (int) $user['totp_last_step']
            );
            $this->_users->update((string) $user['id'], [
                'totp_last_step' => $result['time_step'],
                'updated_at'     => $this->_clock->now(),
            ]);
            return;
        }

        $this->_recovery->redeem((string) $user['id'], (string) $input['recovery_code']);
        $this->_mail(Mailer::RECOVERY_CODE_USED, (string) $user['email'], [
            'used_at'   => $this->_clock->now(),
            'remaining' => $this->_recoveryCodes->countUnused((string) $user['id']),
        ]);
    }

    // :: STRING, STRING -> VOID
    // The email_verify mint and its dispatch, shared by the fresh-registration and pending-resend branches
    private function _sendVerification(string $userId, string $email): void {
        $issued = $this->_tokens->issueOneTimeToken($userId, 'email_verify');
        $this->_mail(Mailer::EMAIL_VERIFICATION, $email, [
            'token'      => $issued['token'],
            'expires_at' => $issued['record']['expires_at'],
        ]);
    }

    // :: STRING, STRING, ARRAY -> VOID
    private function _mail(string $event, string $recipient, array $data): void {
        $this->_mailer->send($event, $recipient, $data);
    }

    // :: ARRAY -> profile
    private function _profile(array $user): array {
        return [
            'id'             => (string) $user['id'],
            'email'          => (string) $user['email'],
            'name'           => $user['name'],
            'roles'          => array_values($user['roles']),
            'group_ids'      => array_values($user['group_ids']),
            'totp_enabled'   => $user['totp_enabled'] === true,
            'email_verified' => $user['email_verified_at'] !== null,
        ];
    }

    // :: ARRAY -> VOID
    // Membership is never addressable from the user side; a present key is a rejection whatever its value
    private function _rejectGroupIds(array $input): void {
        if (array_key_exists('group_ids', $input)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'group_ids is not writable from this operation');
        }
    }

    // :: MIXED -> STRING
    private function _normalizeEmail(mixed $email): string {
        return strtolower(trim((string) $email));
    }

    // :: STRING -> BOOL
    private function _isValidEmail(string $email): bool {
        if (strlen($email) > 254 || substr_count($email, '@') !== 1) {
            return false;
        }
        [$local, $domain] = explode('@', $email, 2);
        if ($local === '' || strlen($local) > 64) {
            return false;
        }
        if ($domain === '' || strlen($domain) > 255 || !str_contains($domain, '.')) {
            return false;
        }
        return preg_match('/\s/', $email) !== 1;
    }

    // :: MIXED -> STRING
    private function _requireEmail(mixed $email): string {
        $normalized = $this->_normalizeEmail($email);
        if (!$this->_isValidEmail($normalized)) {
            throw new CTGUserbaseError('EMAIL_INVALID');
        }
        return $normalized;
    }

    // :: STRING -> VOID
    // Length first and one failure at a time, then EVERY enabled composition requirement together
    private function _requirePassword(string $password): void {
        $length = mb_strlen($password, 'UTF-8');
        if ($length < $this->_policy['password_min_length']) {
            throw new CTGUserbaseError('PASSWORD_TOO_SHORT');
        }
        if ($length > $this->_policy['password_max_length']) {
            throw new CTGUserbaseError('PASSWORD_TOO_LONG');
        }

        $failed = [];
        foreach (self::COMPOSITION_RULES as $rule) {
            if (!$this->_policy['password_require_' . $rule]) {
                continue;
            }
            if (preg_match(self::compositionPattern($rule), $password) !== 1) {
                $failed[] = $rule;
            }
        }
        if ($failed !== []) {
            throw new CTGUserbaseError('PASSWORD_POLICY_VIOLATION', null, ['failed' => $failed]);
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

    // :: MIXED -> ?STRING
    // The User Display Name rule, shared by the four operations that write the field: register, updateProfile, adminCreateUser, adminUpdateUser.
    // Returns the name unchanged — NULL stays NULL — and throws INVALID_ARGUMENT when it is longer than NAME_MAX_LENGTH code points.
    // NOTE: Length is the ONLY constraint. There is no character class, no pattern, and no normalization: a display name is a person's name.
    // NOTE: Measured in Unicode code points, because VARCHAR(255) under utf8mb4 is 255 characters and this spec measures length that way everywhere else.
    // NOTE: Validated rather than truncated — truncating would silently store a different name than the one the user typed.
    public static function requireName(mixed $name): ?string {
        if ($name === null) {
            return null;
        }
        $value = (string) $name;
        if (mb_strlen($value, 'UTF-8') > self::NAME_MAX_LENGTH) {
            throw new CTGUserbaseError(
                'INVALID_ARGUMENT',
                'name must be at most ' . self::NAME_MAX_LENGTH . ' characters'
            );
        }
        return $value;
    }

    // :: STRING -> STRING
    // The Unicode class each composition requirement is satisfied by — categories, never ASCII ranges
    public static function compositionPattern(string $rule): string {
        return match ($rule) {
            'uppercase' => '/\p{Lu}/u',
            'lowercase' => '/\p{Ll}/u',
            'digit'     => '/\p{Nd}/u',
            default     => '/[^\p{L}\p{N}\s]/u',
        };
    }

    // :: ARRAY -> ARRAY
    // Eager validation of the shared configuration map. Returns the resolved policy scalars.
    public static function validateSharedConfig(array $config): array {
        foreach (self::CONTRACT_BINDINGS as $key => $contract) {
            if (!(($config[$key] ?? null) instanceof $contract)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', $key . ' is not bound');
            }
        }
        foreach (self::SERVICE_BINDINGS as $key => $service) {
            if (!(($config[$key] ?? null) instanceof $service)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', $key . ' is not bound');
            }
        }

        foreach (['issuer', 'audience'] as $key) {
            $value = $config[$key] ?? null;
            if (!is_string($value) || $value === '') {
                throw new CTGUserbaseError('INVALID_ARGUMENT', $key . ' must be a non-empty string');
            }
        }

        $policy = [];
        foreach (['access_ttl' => 900, 'mfa_pending_ttl' => 300, 'attempt_window_seconds' => 3600, 'attempt_retry_delay' => 900] as $key => $default) {
            $value = $config[$key] ?? $default;
            if (!is_int($value) || $value <= 0) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', $key . ' must be a positive integer');
            }
            $policy[$key] = $value;
        }
        foreach (['attempt_free_failures' => 3, 'leeway_seconds' => 30] as $key => $default) {
            $value = $config[$key] ?? $default;
            if (!is_int($value) || $value < 0) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', $key . ' must be a non-negative integer');
            }
            $policy[$key] = $value;
        }

        $minLength = $config['password_min_length'] ?? 12;
        if (!is_int($minLength) || $minLength <= 0 || $minLength > self::PASSWORD_MAX_CEILING) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'password_min_length must be a positive integer no greater than ' . self::PASSWORD_MAX_CEILING);
        }
        $policy['password_min_length'] = $minLength;

        $maxLength = $config['password_max_length'] ?? self::PASSWORD_MAX_CEILING;
        if (!is_int($maxLength) || $maxLength <= 0) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'password_max_length must be a positive integer');
        }
        $policy['password_max_length'] = min($maxLength, self::PASSWORD_MAX_CEILING);

        foreach (self::COMPOSITION_RULES as $rule) {
            $key   = 'password_require_' . $rule;
            $value = $config[$key] ?? false;
            if (!is_bool($value)) {
                throw new CTGUserbaseError('INVALID_ARGUMENT', $key . ' must be a boolean');
            }
            $policy[$key] = $value;
        }

        $secretHash = $config['bootstrap_secret_hash'] ?? null;
        if ($secretHash !== null && (!is_string($secretHash) || preg_match('/^[0-9a-f]{64}$/', $secretHash) !== 1)) {
            throw new CTGUserbaseError('INVALID_ARGUMENT', 'bootstrap_secret_hash must be 64 lowercase hex characters');
        }
        $policy['bootstrap_secret_hash'] = $secretHash;

        return $policy;
    }

    // Static Factory Method :: ARRAY -> ctgAuthOps
    public static function init(array $config): static {
        return new static($config);
    }

}

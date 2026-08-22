<?php
declare(strict_types=1);

namespace CTG\Userbase;

// Typed error for every failure this library reports, carrying the design doc's type name, its integer code, and an optional details map
class CTGUserbaseError extends \Exception {

    /* Constants */

    // NOTE: Verbatim from the design doc's Error Types table — the codes are the contract and are never renumbered
    // NOTE: PASSWORD_BREACHED, REFRESH_TOKEN_REVOKED and GROUP_NAME_INVALID are deliberately absent and must not be added
    public const TYPES = [
        // 1xxx — JWT
        'TOKEN_MALFORMED'            => 1000,
        'TOKEN_SIGNATURE_INVALID'    => 1001,
        'TOKEN_ALGORITHM_MISMATCH'   => 1002,
        'TOKEN_KEY_UNKNOWN'          => 1003,
        'TOKEN_CLAIM_MISSING'        => 1004,
        'TOKEN_ISSUER_INVALID'       => 1005,
        'TOKEN_AUDIENCE_INVALID'     => 1006,
        'TOKEN_EXPIRED'              => 1007,
        'TOKEN_NOT_YET_VALID'        => 1008,
        'TOKEN_SCOPE_INVALID'        => 1009,
        'SIGNING_KEY_INVALID'        => 1010,
        // 2xxx — TOTP / MFA
        'TOTP_CODE_INVALID'          => 2000,
        'TOTP_CODE_REPLAYED'         => 2001,
        'TOTP_NOT_ENABLED'           => 2002,
        'TOTP_ALREADY_ENABLED'       => 2003,
        'TOTP_SETUP_NOT_STARTED'     => 2004,
        'RECOVERY_CODE_INVALID'      => 2005,
        'RECOVERY_CODE_ALREADY_USED' => 2006,
        'MFA_REQUIRED'               => 2007,
        'MFA_TOKEN_CONSUMED'         => 2008,
        'MFA_ATTEMPTS_EXCEEDED'      => 2009,
        // 3xxx — Token lifecycle
        'REFRESH_TOKEN_UNKNOWN'      => 3000,
        'REFRESH_TOKEN_EXPIRED'      => 3001,
        'REFRESH_TOKEN_REUSED'       => 3002,
        'RESET_TOKEN_UNKNOWN'        => 3003,
        'RESET_TOKEN_EXPIRED'        => 3004,
        'RESET_TOKEN_USED'           => 3005,
        'VERIFICATION_TOKEN_INVALID' => 3006,
        'VERIFICATION_TOKEN_EXPIRED' => 3007,
        'SESSION_NOT_FOUND'          => 3008,
        'SESSION_NOT_OWNED'          => 3009,
        // 4xxx — Flow / validation
        'INVALID_CREDENTIALS'        => 4000,
        'ACCOUNT_LOCKED'             => 4001,
        'ACCOUNT_PENDING'            => 4002,
        'EMAIL_INVALID'              => 4003,
        'PASSWORD_TOO_SHORT'         => 4004,
        'PASSWORD_TOO_LONG'          => 4005,
        'PASSWORD_POLICY_VIOLATION'  => 4006,
        'EMAIL_ALREADY_IN_USE'       => 4007,
        'USER_NOT_FOUND'             => 4008,
        'INVALID_ARGUMENT'           => 4009,
        'EMAIL_CHANGE_NOT_PENDING'   => 4010,
        // 5xxx — Attempt delay
        'TOO_MANY_ATTEMPTS'          => 5000,
        // 6xxx — Authorization / RBAC
        'PERMISSION_DENIED'          => 6000,
        'ROLE_NOT_FOUND'             => 6001,
        'ROLE_ALREADY_EXISTS'        => 6002,
        'ROLE_RESERVED'              => 6003,
        'ADMIN_EXISTS'               => 6004,
        'PERMISSION_NOT_FOUND'       => 6005,
        'PERMISSION_RESERVED'        => 6006,
        'PERMISSION_ALREADY_EXISTS'  => 6007,
        'GROUP_NOT_FOUND'            => 6008,
        'GROUP_ALREADY_EXISTS'       => 6009,
    ];

    /* Instance Properties */
    public readonly string $type;
    public readonly string $msg;
    public readonly ?array $data;

    // CONSTRUCTOR :: STRING|INT, ?STRING, ?ARRAY -> $this
    // Builds an error from either the type name or the integer code, passing the integer code up to \Exception
    // NOTE: An unrecognized name or code throws \InvalidArgumentException — PHP's native argument error, raised immediately
    // NOTE: $msg defaults to the type name when NULL is passed
    // NOTE: $data is the design doc's details map; the envelope key stays `details` and is set by toHTTPError
    public function __construct(string|int $type, ?string $msg = null, ?array $data = null) {
        $resolved = self::lookup($type);
        if ($resolved === null) {
            throw new \InvalidArgumentException(
                'CTGUserbaseError: unknown error type ' . (is_int($type) ? (string) $type : "'{$type}'")
            );
        }

        // lookup() returns the opposite half of the pair, so the name and the code are recovered from whichever was supplied
        $name = is_int($type) ? (string) $resolved : $type;
        $code = is_int($type) ? $type : (int) $resolved;

        $this->type = $name;
        $this->msg  = $msg ?? $name;
        $this->data = $data;
        parent::__construct($this->msg, $code);
    }

    /**
     *
     * Static Methods
     *
     */

    // Static Factory Method :: STRING|INT, ?STRING, ?ARRAY -> ctgUserbaseError
    // Creates an error from either the type name or the integer code
    public static function init(string|int $type, ?string $msg = null, ?array $data = null): static {
        return new static($type, $msg, $data);
    }

    // :: STRING|INT -> INT|STRING|NULL
    // Bidirectional lookup — name to code, code to name, NULL when unknown
    // NOTE: Never throws; an unrecognized key is NULL, matching the CTGDBError precedent
    public static function lookup(string|int $key): int|string|null {
        if (is_int($key)) {
            $name = array_search($key, self::TYPES, true);
            return $name === false ? null : $name;
        }
        return self::TYPES[$key] ?? null;
    }

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Interfaces;

// The closed set of account notifications the library dispatches, and the port that delivers them
interface Mailer {

    /* Constants */

    // NOTE: The symbolic name IS the wire value — every dispatch site and every conformance assertion names the constant, never a literal
    public const EMAIL_VERIFICATION              = 'EMAIL_VERIFICATION';
    public const EMAIL_ALREADY_REGISTERED_NOTICE = 'EMAIL_ALREADY_REGISTERED_NOTICE';
    public const PASSWORD_RESET_LINK             = 'PASSWORD_RESET_LINK';
    public const PASSWORD_RESET_COMPLETED        = 'PASSWORD_RESET_COMPLETED';
    public const PASSWORD_CHANGED                = 'PASSWORD_CHANGED';
    public const MFA_ENABLED                     = 'MFA_ENABLED';
    public const MFA_DISABLED                    = 'MFA_DISABLED';
    public const RECOVERY_CODE_USED              = 'RECOVERY_CODE_USED';
    public const NEW_DEVICE_LOGIN                = 'NEW_DEVICE_LOGIN';
    public const REFRESH_REUSE_DETECTED          = 'REFRESH_REUSE_DETECTED';
    public const EMAIL_CHANGE_VERIFY             = 'EMAIL_CHANGE_VERIFY';
    public const EMAIL_CHANGE_NOTICE             = 'EMAIL_CHANGE_NOTICE';
    public const EMAIL_CHANGE_REVERTED           = 'EMAIL_CHANGE_REVERTED';

    public const EVENTS = [
        self::EMAIL_VERIFICATION, self::EMAIL_ALREADY_REGISTERED_NOTICE,
        self::PASSWORD_RESET_LINK, self::PASSWORD_RESET_COMPLETED,
        self::PASSWORD_CHANGED, self::MFA_ENABLED, self::MFA_DISABLED,
        self::RECOVERY_CODE_USED, self::NEW_DEVICE_LOGIN,
        self::REFRESH_REUSE_DETECTED, self::EMAIL_CHANGE_VERIFY,
        self::EMAIL_CHANGE_NOTICE, self::EMAIL_CHANGE_REVERTED,
    ];

    // :: STRING, STRING, ARRAY<STRING,MIXED> -> VOID
    // Dispatches one account notification
    // NOTE: $event is one of the thirteen constants above — the set is closed
    // NOTE: $data keys are the design doc's Mail Events column verbatim, in snake_case
    // NOTE: Errors thrown here are caught by the calling flow and never fail it or roll back a completed state change
    public function send(string $event, string $recipient, array $data): void;

}

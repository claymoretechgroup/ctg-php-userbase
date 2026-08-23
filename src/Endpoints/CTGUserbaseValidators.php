<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGValidator;
use CTG\Userbase\Services\CTGAdminOps;
use CTG\Userbase\Services\CTGAuthOps;

// The parameter validators every producer declares its parameters with
// NOTE: All-static; never instantiated, so no constructor and no init
// WARNING: NO check predicate here throws. api-server 2.0 contains a throwing predicate as CHECK_FAILED under the fixed message 'Validation failed', which would land in the 400 field-error map in place of the validator's own — so every bespoke rule tests the value's SHAPE first and returns FALSE for a value of the wrong PHP type
class CTGUserbaseValidators {

    /* Constants */

    // The role and group name rule — one rule, shared, per Validation Rules -> Group Names
    public const NAME_PATTERN = CTGAdminOps::NAME_PATTERN;

    // A permission string is non-empty, at most this many characters, and carries no whitespace
    public const PERMISSION_MAX_LENGTH = CTGAdminOps::PERMISSION_MAX_LENGTH;

    // The exact-match allowlist of stored statuses
    public const STATUSES = CTGAuthOps::STATUSES;

    /**
     *
     * Static Methods
     *
     */

    // :: VOID -> ctgValidator
    // Normalizes (trim + lowercase) then applies the email rule
    public static function email(): CTGValidator {
        return CTGValidator::init()
            ->addPrep(static fn(mixed $value): mixed => is_string($value) ? strtolower(trim($value)) : $value)
            ->addCheck(static fn(mixed $value): bool => is_string($value) && self::isEmail($value));
    }

    // :: VOID -> ctgValidator
    // Any string, the empty string included — the core owns the error
    public static function opaque(): CTGValidator {
        return CTGValidator::string_empty();
    }

    // :: INT -> ctgValidator
    // Whitespace stripped, then exactly $digits decimal digits
    public static function totpCode(int $digits): CTGValidator {
        return CTGValidator::init()
            ->addPrep(static fn(mixed $value): mixed => is_string($value)
                ? (string) preg_replace('/\s+/', '', $value)
                : $value)
            ->addCheck(static fn(mixed $value): bool => is_string($value)
                && preg_match('/^[0-9]{' . $digits . '}$/', $value) === 1);
    }

    // :: VOID -> ctgValidator
    public static function roleName(): CTGValidator {
        return CTGValidator::init()
            ->addCheck(static fn(mixed $value): bool => self::isName($value));
    }

    // :: VOID -> ctgValidator
    // A list whose every entry satisfies the role name rule
    public static function roleNameList(): CTGValidator {
        return CTGValidator::init()
            ->addCheck(static fn(mixed $value): bool => self::isListOf($value, self::isName(...)));
    }

    // :: VOID -> ctgValidator
    // Group names share the role name rule verbatim (Validation Rules -> Group Names). It is a separate method rather than an alias so that the one sentence the design doc says to change if the rules ever diverge has exactly one call site here.
    public static function groupName(): CTGValidator {
        return CTGValidator::init()
            ->addCheck(static fn(mixed $value): bool => self::isName($value));
    }

    // :: VOID -> ctgValidator
    // A storage-assigned integer; no format rule beyond being an int. CTGValidator::int() accepts the decimal-string form a query parameter always arrives in.
    public static function groupId(): CTGValidator {
        return CTGValidator::int();
    }

    // :: VOID -> ctgValidator
    // STRICT boolean: is_bool only. NOT CTGValidator::bool(), which preps the strings "true"/"false" into booleans — the design doc requires `scoped: "true"` to be a 400 keyed `scoped`, uncoerced (Role Scope Flag). Used for `scoped` and nothing else.
    public static function strictBool(): CTGValidator {
        return CTGValidator::init()
            ->addCheck(static fn(mixed $value): bool => is_bool($value));
    }

    // :: VOID -> ctgValidator
    public static function permissionString(): CTGValidator {
        return CTGValidator::init()
            ->addCheck(static fn(mixed $value): bool => self::isPermission($value));
    }

    // :: VOID -> ctgValidator
    // A list whose every entry satisfies the permission string rule
    public static function permissionStringList(): CTGValidator {
        return CTGValidator::init()
            ->addCheck(static fn(mixed $value): bool => self::isListOf($value, self::isPermission(...)));
    }

    // :: VOID -> ctgValidator
    // Exact-match allowlist of pending | active | locked
    public static function status(): CTGValidator {
        return CTGValidator::init()
            ->addCheck(static fn(mixed $value): bool => is_string($value)
                && in_array($value, self::STATUSES, true));
    }

    // :: VOID -> ctgValidator
    // Lenient boolean for `email_verified`, whose strictness the design doc does not pin. `scoped` must NOT use it — see strictBool().
    public static function flag(): CTGValidator {
        return CTGValidator::bool();
    }

    // :: VOID -> ctgValidator
    // NOTE: does not clamp — limit and offset clamping belongs to adminListUsers, per the design doc
    public static function count(): CTGValidator {
        return CTGValidator::int();
    }

    // :: MIXED -> BOOL
    // The role and group name rule, on any PHP value
    public static function isName(mixed $value): bool {
        return is_string($value) && preg_match(self::NAME_PATTERN, $value) === 1;
    }

    // :: MIXED -> BOOL
    // The permission string rule, on any PHP value
    public static function isPermission(mixed $value): bool {
        return is_string($value)
            && $value !== ''
            && strlen($value) <= self::PERMISSION_MAX_LENGTH
            && preg_match('/\s/', $value) !== 1;
    }

    // :: MIXED -> BOOL
    // The design doc's Email Normalization and Validation rule, applied to an already-normalized address
    public static function isEmail(string $email): bool {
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

    // :: MIXED, (MIXED -> BOOL) -> BOOL
    // Whether the value is an ordered list every entry of which satisfies the rule
    // NOTE: The empty list satisfies every rule — an empty `roles` is a legitimate submission
    public static function isListOf(mixed $value, callable $rule): bool {
        if (!is_array($value) || !array_is_list($value)) {
            return false;
        }
        foreach ($value as $one) {
            if ($rule($one) !== true) {
                return false;
            }
        }
        return true;
    }

}

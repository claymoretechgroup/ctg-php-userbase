<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

// The refresh cookie's two write operations, as plain header value strings
// NOTE: All-static; never instantiated, so no constructor and no init
// NOTE: There is no reader — CTGRequest::cookies() parses the incoming header, and its rules ARE the design doc's readRefreshCookie rules
class CTGUserbaseCookie {

    /* Constants */

    // The cookie's name, fixed by the design doc
    public const NAME = 'refresh_token';

    // The authentication path — the narrowest prefix covering every endpoint specified to read the cookie: /auth/refresh and /auth/logout
    // NOTE: A narrower /auth/refresh is not a stricter version of the same rule; a conforming browser would never attach the cookie to /auth/logout, deleting that endpoint's revocation branch
    public const PATH = '/auth';

    /**
     *
     * Static Methods
     *
     */

    // :: STRING, INT -> STRING
    // Complete Set-Cookie header value with HttpOnly, Secure, SameSite=Strict, Path, and Max-Age
    public static function refreshCookie(string $token, int $maxAgeSeconds): string {
        return self::NAME . '=' . $token
            . '; Max-Age=' . $maxAgeSeconds
            . '; Path=' . self::PATH
            . '; Secure; HttpOnly; SameSite=Strict';
    }

    // :: VOID -> STRING
    // The same construction, empty value, Max-Age=0 — a cookie is only cleared by a directive matching the one that set it
    public static function clearRefreshCookie(): string {
        return self::refreshCookie('', 0);
    }

}

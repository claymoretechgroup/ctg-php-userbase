<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /auth/logout — reads the refresh cookie and clears it
class CTGUserbaseAuthLogout {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /auth/logout
    // NOTE: With no cookie the answer is the identical 200 and the operation is never called — logout reports nothing about whether a session existed
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                $clearing  = ['Set-Cookie' => CTGUserbaseCookie::clearRefreshCookie()];
                $presented = $request->cookies(CTGUserbaseCookie::NAME);
                if (!is_string($presented)) {
                    return $http->success(['status' => 'logged_out'], 200, $clearing);
                }
                try {
                    return $http->success(
                        $http->auth()->logout(['refresh_token' => $presented]),
                        200,
                        $clearing
                    );
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e, $clearing);
                }
            });
    }

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /me/email/confirm — unauthenticated; the emailed single-use token is the credential
// NOTE: The operation revokes EVERY session, so this response clears the refresh cookie — the general rule, not a per-endpoint special case
// NOTE: The directive is emitted whether or not the request carried a cookie. This endpoint is outside the cookie's path and will usually
//       receive none, and a clearing directive is correct and harmless against a cookie that was never sent
class CTGUserbaseMeEmailConfirm {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /me/email/confirm
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('token', CTGUserbaseValidators::opaque())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success(
                        $http->auth()->confirmEmailChange(['token' => $request->params('token')]),
                        200,
                        ['Set-Cookie' => CTGUserbaseCookie::clearRefreshCookie()]
                    );
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            });
    }

}

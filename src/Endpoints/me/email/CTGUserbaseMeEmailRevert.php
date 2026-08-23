<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /me/email/revert — every session was revoked, so the stored cookie is worthless and is cleared
class CTGUserbaseMeEmailRevert {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /me/email/revert
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('token', CTGUserbaseValidators::opaque())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success(
                        $http->auth()->revertEmailChange(['token' => $request->params('token')]),
                        200,
                        ['Set-Cookie' => CTGUserbaseCookie::clearRefreshCookie()]
                    );
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            });
    }

}

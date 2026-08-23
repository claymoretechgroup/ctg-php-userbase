<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /me/email/confirm — unauthenticated; the emailed single-use token is the credential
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
                    return $http->success($http->auth()->confirmEmailChange([
                        'token' => $request->params('token'),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            });
    }

}

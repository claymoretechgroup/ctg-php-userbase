<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /password/forgot
class CTGUserbasePasswordForgot {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /password/forgot
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('email', CTGUserbaseValidators::email())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->auth()->forgotPassword([
                        'email' => $request->params('email'),
                        'ip'    => CTGUserbaseHTTP::clientIp(),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            });
    }

}

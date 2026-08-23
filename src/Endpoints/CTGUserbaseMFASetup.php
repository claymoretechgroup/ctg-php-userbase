<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /mfa/setup
class CTGUserbaseMFASetup {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated POST half of /mfa/setup
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->auth()->setupMFA([
                        'actor' => $request->claims(),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

}

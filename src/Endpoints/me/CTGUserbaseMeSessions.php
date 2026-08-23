<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// GET, DELETE /me/sessions
class CTGUserbaseMeSessions {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated GET half of /me/sessions
    public static function GET(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->GET(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->auth()->listSessions([
                        'actor' => $request->claims(),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated DELETE half of /me/sessions
    public static function DELETE(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->DELETE(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->auth()->revokeOtherSessions([
                        'actor' => $request->claims(),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

}

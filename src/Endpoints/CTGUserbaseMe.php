<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\APIServer\CTGValidator;
use CTG\Userbase\CTGUserbaseError;

// GET, PATCH /me
class CTGUserbaseMe {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated GET half of /me
    public static function GET(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->GET(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->auth()->getProfile([
                        'actor' => $request->claims(),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated PATCH half of /me
    // NOTE: The actor is the token's own subject; a user_id in the body is never declared and therefore never read
    public static function PATCH(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->bodyParam('name', CTGValidator::string())
            ->PATCH(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = ['actor' => $request->claims()];
                if (array_key_exists('name', $params)) {
                    $input['name'] = $params['name'];
                }
                try {
                    return $http->success($http->auth()->updateProfile($input));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

}

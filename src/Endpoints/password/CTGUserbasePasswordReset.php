<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /password/reset
class CTGUserbasePasswordReset {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /password/reset
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('token', CTGUserbaseValidators::opaque())
            ->requiredBodyParam('new_password', CTGUserbaseValidators::opaque())
            ->bodyParam('code', CTGUserbaseValidators::opaque())
            ->bodyParam('recovery_code', CTGUserbaseValidators::opaque())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = [
                    'token'        => $request->params('token'),
                    'new_password' => $request->params('new_password'),
                    'ip'           => CTGUserbaseHTTP::clientIp(),
                ];
                foreach (['code', 'recovery_code'] as $key) {
                    if (array_key_exists($key, $params)) {
                        $input[$key] = $params[$key];
                    }
                }
                try {
                    return $http->success($http->auth()->resetPassword($input));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            });
    }

}

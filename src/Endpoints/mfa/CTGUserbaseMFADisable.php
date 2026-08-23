<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /mfa/disable
class CTGUserbaseMFADisable {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated POST half of /mfa/disable
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('password', CTGUserbaseValidators::opaque())
            ->bodyParam('code', CTGUserbaseValidators::opaque())
            ->bodyParam('recovery_code', CTGUserbaseValidators::opaque())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = [
                    'actor'    => $request->claims(),
                    'password' => $request->params('password'),
                ];
                foreach (['code', 'recovery_code'] as $key) {
                    if (array_key_exists($key, $params)) {
                        $input[$key] = $params[$key];
                    }
                }
                try {
                    return $http->success($http->auth()->disableMFA($input));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

}

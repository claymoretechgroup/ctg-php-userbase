<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\APIServer\CTGValidator;
use CTG\Userbase\CTGUserbaseError;

// POST /auth/register
class CTGUserbaseAuthRegister {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /auth/register
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('email', CTGUserbaseValidators::email())
            ->requiredBodyParam('password', CTGUserbaseValidators::opaque())
            ->bodyParam('name', CTGValidator::string())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = [
                    'email'    => $request->params('email'),
                    'password' => $request->params('password'),
                    'ip'       => CTGUserbaseHTTP::clientIp(),
                ];
                if (array_key_exists('name', $params)) {
                    $input['name'] = $params['name'];
                }
                try {
                    return $http->success($http->auth()->register($input));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            });
    }

}

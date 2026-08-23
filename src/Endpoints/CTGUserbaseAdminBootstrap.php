<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /admin/bootstrap — unauthenticated; the console setup secret is the credential
class CTGUserbaseAdminBootstrap {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /admin/bootstrap
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('secret', CTGUserbaseValidators::opaque())
            ->requiredBodyParam('email', CTGUserbaseValidators::email())
            ->requiredBodyParam('password', CTGUserbaseValidators::opaque())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->bootstrapAdmin([
                        'secret'   => $request->params('secret'),
                        'email'    => $request->params('email'),
                        'password' => $request->params('password'),
                        'ip'       => CTGUserbaseHTTP::clientIp(),
                    ]), 201);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            });
    }

}

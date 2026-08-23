<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\APIServer\CTGValidator;
use CTG\Userbase\CTGUserbaseError;

// GET, POST /admin/users — the collection; it declares no identifier at all
class CTGUserbaseAdminUsers {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated GET half of /admin/users
    // NOTE: limit and offset are left undeclared-by-default so adminListUsers' own defaults and clamping are the only ones
    public static function GET(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->queryParam('limit', CTGUserbaseValidators::count())
            ->queryParam('offset', CTGUserbaseValidators::count())
            ->GET(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = ['actor' => $request->claims()];
                foreach (['limit', 'offset'] as $key) {
                    if (array_key_exists($key, $params)) {
                        $input[$key] = $params[$key];
                    }
                }
                try {
                    return $http->success($http->admin()->adminListUsers($input));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated POST half of /admin/users
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('email', CTGUserbaseValidators::email())
            ->requiredBodyParam('password', CTGUserbaseValidators::opaque())
            ->bodyParam('name', CTGValidator::string())
            ->bodyParam('roles', CTGUserbaseValidators::roleNameList())
            ->bodyParam('status', CTGUserbaseValidators::status())
            ->bodyParam('email_verified', CTGUserbaseValidators::flag())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = [
                    'actor'    => $request->claims(),
                    'email'    => $request->params('email'),
                    'password' => $request->params('password'),
                ];
                foreach (['name', 'roles', 'status', 'email_verified'] as $key) {
                    if (array_key_exists($key, $params)) {
                        $input[$key] = $params[$key];
                    }
                }
                try {
                    return $http->success($http->admin()->adminCreateUser($input), 201);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

}

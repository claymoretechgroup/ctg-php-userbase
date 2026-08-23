<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\APIServer\CTGValidator;
use CTG\Userbase\CTGUserbaseError;

// GET, PATCH, DELETE /admin/user?id= — the item; its identifier rides in the query string and nowhere else
class CTGUserbaseAdminUser {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated GET half of /admin/user?id=
    public static function GET(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGValidator::string())
            ->GET(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->adminGetUser([
                        'actor'   => $request->claims(),
                        'user_id' => $request->params('id'),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated PATCH half of /admin/user?id=
    public static function PATCH(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGValidator::string())
            ->bodyParam('name', CTGValidator::string())
            ->bodyParam('status', CTGUserbaseValidators::status())
            ->bodyParam('roles', CTGUserbaseValidators::roleNameList())
            ->PATCH(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = [
                    'actor'   => $request->claims(),
                    'user_id' => $request->params('id'),
                ];
                foreach (['name', 'status', 'roles'] as $key) {
                    if (array_key_exists($key, $params)) {
                        $input[$key] = $params[$key];
                    }
                }
                try {
                    return $http->success($http->admin()->adminUpdateUser($input));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated DELETE half of /admin/user?id=
    public static function DELETE(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGValidator::string())
            ->DELETE(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    $http->admin()->adminDeleteUser([
                        'actor'   => $request->claims(),
                        'user_id' => $request->params('id'),
                    ]);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
                return $http->noContent();
            }, ['auth' => true]);
    }

}

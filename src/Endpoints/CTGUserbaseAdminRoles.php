<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// GET, POST /admin/roles
class CTGUserbaseAdminRoles {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated GET half of /admin/roles
    public static function GET(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->GET(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->listRoles([
                        'actor' => $request->claims(),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated POST half of /admin/roles
    // NOTE: `scoped` is REQUIRED and strictly boolean — an absent one is a 400 keyed `scoped` and the operation never runs
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('name', CTGUserbaseValidators::roleName())
            ->requiredBodyParam('permissions', CTGUserbaseValidators::permissionStringList())
            ->requiredBodyParam('scoped', CTGUserbaseValidators::strictBool())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->createRole([
                        'actor'       => $request->claims(),
                        'name'        => $request->params('name'),
                        'permissions' => $request->params('permissions'),
                        'scoped'      => $request->params('scoped'),
                    ]), 201);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

}

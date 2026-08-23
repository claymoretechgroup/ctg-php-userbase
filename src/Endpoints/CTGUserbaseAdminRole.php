<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// PUT, DELETE /admin/role?name=
class CTGUserbaseAdminRole {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated PUT half of /admin/role?name= — the body is the role's complete intended state
    public static function PUT(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('name', CTGUserbaseValidators::roleName())
            ->requiredBodyParam('permissions', CTGUserbaseValidators::permissionStringList())
            ->requiredBodyParam('scoped', CTGUserbaseValidators::strictBool())
            ->PUT(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->updateRole([
                        'actor'       => $request->claims(),
                        'name'        => $request->params('name'),
                        'permissions' => $request->params('permissions'),
                        'scoped'      => $request->params('scoped'),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated DELETE half of /admin/role?name=
    public static function DELETE(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('name', CTGUserbaseValidators::roleName())
            ->DELETE(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    $http->admin()->deleteRole([
                        'actor' => $request->claims(),
                        'name'  => $request->params('name'),
                    ]);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
                return $http->noContent();
            }, ['auth' => true]);
    }

}

<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// PUT, DELETE /admin/permission?name=
class CTGUserbaseAdminPermission {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated PUT half of /admin/permission?name=
    // NOTE: `name` carries the permission string rule too, so a malformed one is a 400 keyed `name` and never a lookup miss
    public static function PUT(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('name', CTGUserbaseValidators::permissionString())
            ->requiredBodyParam('new_name', CTGUserbaseValidators::permissionString())
            ->PUT(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->updatePermission([
                        'actor'    => $request->claims(),
                        'name'     => $request->params('name'),
                        'new_name' => $request->params('new_name'),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated DELETE half of /admin/permission?name=
    public static function DELETE(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('name', CTGUserbaseValidators::permissionString())
            ->DELETE(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    $http->admin()->deletePermission([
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

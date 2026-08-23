<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// GET, POST /admin/groups
class CTGUserbaseAdminGroups {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated GET half of /admin/groups
    public static function GET(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->GET(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->listGroups([
                        'actor' => $request->claims(),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated POST half of /admin/groups
    // NOTE: `roles` is optional and defaults in createGroup, never here — declaring the default at the endpoint would leave the core's own default unexercised
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('name', CTGUserbaseValidators::groupName())
            ->bodyParam('roles', CTGUserbaseValidators::roleNameList())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = [
                    'actor' => $request->claims(),
                    'name'  => $request->params('name'),
                ];
                if (array_key_exists('roles', $params)) {
                    $input['roles'] = $params['roles'];
                }
                try {
                    return $http->success($http->admin()->createGroup($input), 201);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

}

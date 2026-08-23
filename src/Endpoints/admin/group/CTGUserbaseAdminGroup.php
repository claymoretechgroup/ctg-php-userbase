<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// GET, PATCH, DELETE /admin/group?id=
// NOTE: All three declare `id`; under composition each declaration belongs to its own producer, so there is nothing to deduplicate and no collision
class CTGUserbaseAdminGroup {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated GET half of /admin/group?id=
    public static function GET(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGUserbaseValidators::groupId())
            ->GET(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->getGroup([
                        'actor'    => $request->claims(),
                        'group_id' => $request->params('id'),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated PATCH half of /admin/group?id=
    // NOTE: PATCH governs which fields are addressed, not how a present list is applied — a present `roles` still replaces the stored list wholesale
    public static function PATCH(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGUserbaseValidators::groupId())
            ->bodyParam('name', CTGUserbaseValidators::groupName())
            ->bodyParam('roles', CTGUserbaseValidators::roleNameList())
            ->PATCH(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = [
                    'actor'    => $request->claims(),
                    'group_id' => $request->params('id'),
                ];
                foreach (['name', 'roles'] as $key) {
                    if (array_key_exists($key, $params)) {
                        $input[$key] = $params[$key];
                    }
                }
                try {
                    return $http->success($http->admin()->updateGroup($input));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated DELETE half of /admin/group?id=
    public static function DELETE(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGUserbaseValidators::groupId())
            ->DELETE(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    $http->admin()->deleteGroup([
                        'actor'    => $request->claims(),
                        'group_id' => $request->params('id'),
                    ]);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
                return $http->noContent();
            }, ['auth' => true]);
    }

}

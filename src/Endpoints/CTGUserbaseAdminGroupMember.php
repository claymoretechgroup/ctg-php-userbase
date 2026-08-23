<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\APIServer\CTGValidator;
use CTG\Userbase\CTGUserbaseError;

// POST, DELETE /admin/group/member?id=&user_id= — the relationship endpoint; `id` is the GROUP, because the group is what the operation authorizes against
class CTGUserbaseAdminGroupMember {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated POST half of /admin/group/member
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGUserbaseValidators::groupId())
            ->requiredQueryParam('user_id', CTGValidator::string())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    return $http->success($http->admin()->addGroupMember([
                        'actor'    => $request->claims(),
                        'group_id' => $request->params('id'),
                        'user_id'  => $request->params('user_id'),
                    ]));
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
            }, ['auth' => true]);
    }

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated DELETE half of /admin/group/member
    // NOTE: 204 with no body at all — the core's `member_removed` shape is discarded, exactly as revokeSession's is
    public static function DELETE(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGUserbaseValidators::groupId())
            ->requiredQueryParam('user_id', CTGValidator::string())
            ->DELETE(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    $http->admin()->removeGroupMember([
                        'actor'    => $request->claims(),
                        'group_id' => $request->params('id'),
                        'user_id'  => $request->params('user_id'),
                    ]);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
                return $http->noContent();
            }, ['auth' => true]);
    }

}

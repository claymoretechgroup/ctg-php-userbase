<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\APIServer\CTGValidator;
use CTG\Userbase\CTGUserbaseError;

// DELETE /me/session?id=
class CTGUserbaseMeSession {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the authenticated DELETE half of /me/session?id=
    // NOTE: 204 with no body at all — the core's `revoked` status shape is discarded, like every other item DELETE
    public static function DELETE(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredQueryParam('id', CTGValidator::string())
            ->DELETE(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    $http->auth()->revokeSession([
                        'actor'      => $request->claims(),
                        'session_id' => $request->params('id'),
                    ]);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
                return $http->noContent();
            }, ['auth' => true]);
    }

}

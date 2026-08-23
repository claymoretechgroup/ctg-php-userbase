<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /auth/login
class CTGUserbaseAuthLogin {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /auth/login
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->requiredBodyParam('email', CTGUserbaseValidators::email())
            ->requiredBodyParam('password', CTGUserbaseValidators::opaque())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                try {
                    $result = $http->auth()->login([
                        'email'      => $request->params('email'),
                        'password'   => $request->params('password'),
                        'ip'         => CTGUserbaseHTTP::clientIp(),
                        'user_agent' => $request->headers('user-agent'),
                    ]);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
                }
                if ($result['mfa_required'] === true) {
                    return $http->success($result);            // no cookie
                }
                return $http->success(
                    [
                        'user'              => $result['user'],
                        'access_token'      => $result['state']['access_token'],
                        'access_expires_at' => $result['state']['access_expires_at'],
                    ],
                    200,
                    ['Set-Cookie' => CTGUserbaseCookie::refreshCookie(
                        $result['state']['refresh_token'],
                        $result['state']['refresh_expires_at'] - $http->now()
                    )]
                );
            });
    }

}

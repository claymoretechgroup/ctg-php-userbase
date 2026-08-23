<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /auth/mfa/verify — the one path whose server asks for the mfa_pending scope
class CTGUserbaseAuthMFAVerify {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the mfa_pending-scoped POST half of /auth/mfa/verify
    // NOTE: The challenge token is the bearer credential — it is read from the request's token and never from the body
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->bodyParam('code', CTGUserbaseValidators::opaque())
            ->bodyParam('recovery_code', CTGUserbaseValidators::opaque())
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                $params = $request->params() ?? [];
                $input  = [
                    'mfa_token'  => $request->token(),
                    'ip'         => CTGUserbaseHTTP::clientIp(),
                    'user_agent' => $request->headers('user-agent'),
                ];
                foreach (['code', 'recovery_code'] as $key) {
                    if (array_key_exists($key, $params)) {
                        $input[$key] = $params[$key];
                    }
                }
                try {
                    $result = $http->auth()->verifyMFA($input);
                } catch (CTGUserbaseError $e) {
                    return $http->failure($e);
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
            }, ['auth' => true]);
    }

}

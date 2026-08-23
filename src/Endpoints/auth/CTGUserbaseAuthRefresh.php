<?php
declare(strict_types=1);

namespace CTG\Userbase\Endpoints;

use CTG\APIServer\CTGEndpoint;
use CTG\APIServer\CTGRequest;
use CTG\APIServer\CTGResponse;
use CTG\Userbase\CTGUserbaseError;

// POST /auth/refresh — the refresh cookie is the credential, so the method is public and step 6 never runs
class CTGUserbaseAuthRefresh {

    /**
     *
     * Static Methods
     *
     */

    // :: ctgUserbaseHTTP -> ctgEndpoint
    // Declares the public POST half of /auth/refresh
    // NOTE: A missing cookie is a missing credential — 401 with the plain-STRING envelope, and the operation is never called
    public static function POST(CTGUserbaseHTTP $http): CTGEndpoint {
        return CTGEndpoint::init()
            ->POST(function (CTGRequest $request) use ($http): CTGResponse {
                $presented = $request->cookies(CTGUserbaseCookie::NAME);
                if (!is_string($presented)) {
                    return $http->failure(new CTGUserbaseError('REFRESH_TOKEN_UNKNOWN'));
                }

                try {
                    $result = $http->auth()->refresh([
                        'refresh_token' => $presented,
                        'ip'            => CTGUserbaseHTTP::clientIp(),
                        'user_agent'    => $request->headers('user-agent'),
                    ]);
                } catch (CTGUserbaseError $e) {
                    $headers = $e->type === 'REFRESH_TOKEN_REUSED'
                        ? ['Set-Cookie' => CTGUserbaseCookie::clearRefreshCookie()]
                        : [];
                    return $http->failure($e, $headers);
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

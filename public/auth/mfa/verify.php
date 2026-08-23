<?php
declare(strict_types=1);

// POST /auth/mfa/verify

require dirname(__DIR__, 3) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAuthMFAVerify;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 3) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment, 'mfa_pending'))
    ->compose([CTGUserbaseAuthMFAVerify::POST($http)])
    ->run();

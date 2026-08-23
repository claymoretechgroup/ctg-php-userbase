<?php
declare(strict_types=1);

// POST /password/forgot

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbasePasswordForgot;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 2) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([CTGUserbasePasswordForgot::POST($http)])
    ->run();

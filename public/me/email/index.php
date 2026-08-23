<?php
declare(strict_types=1);

// POST /me/email

require dirname(__DIR__, 3) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseMeEmail;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 3) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([CTGUserbaseMeEmail::POST($http)])
    ->run();

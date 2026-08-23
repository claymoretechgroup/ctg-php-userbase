<?php
declare(strict_types=1);

// GET, PATCH /me

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseMe;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 2) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([
        CTGUserbaseMe::GET($http),
        CTGUserbaseMe::PATCH($http),
    ])
    ->run();

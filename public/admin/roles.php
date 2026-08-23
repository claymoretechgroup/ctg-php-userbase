<?php
declare(strict_types=1);

// GET, POST /admin/roles

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAdminRoles;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 2) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([
        CTGUserbaseAdminRoles::GET($http),
        CTGUserbaseAdminRoles::POST($http),
    ])
    ->run();

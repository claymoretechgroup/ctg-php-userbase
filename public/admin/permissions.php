<?php
declare(strict_types=1);

// GET, POST /admin/permissions

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAdminPermissions;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 2) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([
        CTGUserbaseAdminPermissions::GET($http),
        CTGUserbaseAdminPermissions::POST($http),
    ])
    ->run();

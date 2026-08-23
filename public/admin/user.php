<?php
declare(strict_types=1);

// GET, PATCH, DELETE /admin/user?id=

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAdminUser;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 2) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([
        CTGUserbaseAdminUser::GET($http),
        CTGUserbaseAdminUser::PATCH($http),
        CTGUserbaseAdminUser::DELETE($http),
    ])
    ->run();

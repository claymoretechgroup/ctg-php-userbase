<?php
declare(strict_types=1);

// GET, PATCH, DELETE /admin/group?id=

require dirname(__DIR__, 3) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAdminGroup;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 3) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([
        CTGUserbaseAdminGroup::GET($http),
        CTGUserbaseAdminGroup::PATCH($http),
        CTGUserbaseAdminGroup::DELETE($http),
    ])
    ->run();

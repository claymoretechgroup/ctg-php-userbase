<?php
declare(strict_types=1);

// POST, DELETE /admin/group/member?id=&user_id=

require dirname(__DIR__, 3) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseAdminGroupMember;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 3) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([
        CTGUserbaseAdminGroupMember::POST($http),
        CTGUserbaseAdminGroupMember::DELETE($http),
    ])
    ->run();

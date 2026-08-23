<?php
declare(strict_types=1);

// POST /mfa/confirm

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use CTG\APIServer\CTGAPIServer;
use CTG\Userbase\Endpoints\CTGUserbaseMFAConfirm;

/**
 * @var CTG\Userbase\Endpoints\CTGUserbaseHTTP $http
 * @var array $deployment
 */
[$http, $deployment] = require dirname(__DIR__, 2) . '/bootstrap.php';

CTGAPIServer::init($http->buildServerConfig($deployment))
    ->compose([CTGUserbaseMFAConfirm::POST($http)])
    ->run();

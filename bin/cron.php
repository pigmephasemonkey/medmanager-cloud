<?php
// Hourly cleanup from cPanel cron:  php /home/<user>/repos/medmanager-cloud/bin/cron.php
require dirname(__DIR__) . '/src/bootstrap.php';
$c = \MmCloud\config();
$app = new \MmCloud\App(\MmCloud\connect($c), $c);
echo json_encode($app->cleanup()), "\n";

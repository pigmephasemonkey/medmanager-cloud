<?php
// Front controller. On the host, the docroot's index.php requires this file from the deployed repo.
require dirname(__DIR__) . '/src/bootstrap.php';
\MmCloud\serve();

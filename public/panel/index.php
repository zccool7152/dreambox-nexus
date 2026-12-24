<?php
declare(strict_types=1);

if (empty($_GET['r'])) {
    $_GET['r'] = '/panel';
}
require_once dirname(__DIR__) . '/index.php';

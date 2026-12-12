<?php
declare(strict_types=1);

if (empty($_GET['r'])) {
    $_GET['r'] = '/api/v1/sandbox/inspect';
}
require_once dirname(__DIR__, 4) . '/index.php';

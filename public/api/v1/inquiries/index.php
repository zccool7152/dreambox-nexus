<?php
declare(strict_types=1);

if (empty($_GET['r'])) {
    $_GET['r'] = '/api/v1/inquiries';
}
require_once dirname(__DIR__, 3) . '/index.php';

<?php
declare(strict_types=1);

/**
 * Dreambox Nexus: Physical Route Bridge for /api/v1/sandbox/inspect
 */

$_GET['r'] = '/api/v1/sandbox/inspect';
require_once dirname(__DIR__, 4) . '/public/index.php';

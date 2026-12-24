<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

$suites = [
    __DIR__ . '/Security/BrokerFuzzTest.php',
    __DIR__ . '/Security/PrivilegeBoundaryTest.php',
    __DIR__ . '/Security/RollbackSafetyTest.php',
];

$allOk = true;
$passedSuites = 0;
$failedSuites = 0;

foreach ($suites as $script) {
    $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script);
    passthru($cmd, $rc);
    if ($rc === 0) {
        $passedSuites++;
    } else {
        $failedSuites++;
        $allOk = false;
    }
}

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passedSuites} Passed\033[0m | \033[0;31m{$failedSuites} Failed\033[0m\n\n";
exit($allOk ? 0 : 1);

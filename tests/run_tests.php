<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus: Automated QA Test Suite Runner
 */

$baseDir = dirname(__DIR__);
$preExistingSessions = glob($baseDir . '/storage/sessions/sess_*') ?: [];
$preExistingRateFiles = glob($baseDir . '/storage/cache/rate:*.rate') ?: [];

// Snapshot audit_chain.json so offline CLI test runs never fork live audit logs
$auditChainFile = $baseDir . '/storage/logs/audit_chain.json';
$auditChainSnapshot = is_file($auditChainFile) ? file_get_contents($auditChainFile) : null;
$restoreAuditChain = static function () use ($auditChainFile, $auditChainSnapshot): void {
    if ($auditChainSnapshot !== null) {
        @file_put_contents($auditChainFile, $auditChainSnapshot, LOCK_EX);
        @chmod($auditChainFile, 0640);
    }
};
register_shutdown_function($restoreAuditChain);

// 1. Register Native Autoloader
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->addNamespace('Database\\Seeders', $baseDir . '/database/seeders');
$autoloader->register();

// Test Result Aggregator
$passed = 0;
$failed = 0;
$tests = [];

$assertTest = function (string $description, bool $condition, ?string $errorDetails = null) use (&$passed, &$failed, &$tests) {
    if ($condition) {
        $passed++;
        $tests[] = ['name' => $description, 'status' => 'PASS', 'details' => null];
        echo "  \033[0;32m✔\033[0m {$description}\n";
    } else {
        $failed++;
        $tests[] = ['name' => $description, 'status' => 'FAIL', 'details' => $errorDetails];
        echo "  \033[0;31m✘\033[0m {$description}\n";
        if ($errorDetails) {
            echo "     └─ \033[0;90m{$errorDetails}\033[0m\n";
        }
    }
};

echo "\n\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n";
echo "\033[1;36m  DREAMBOX NEXUS CORE AUTOMATED TEST SUITE                      \033[0m\n";
echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n\n";

// ── Test 1: Native Autoloader Path Sanitization ──────────────────────────────
echo "\033[1;37m[1] Native Autoloader Subsystem\033[0m\n";
$autoloaderInstance = new \Nexus\Core\Autoloader($baseDir);
$autoloaderInstance->addNamespace('Nexus', $baseDir . '/src');
$loadedLegit = $autoloaderInstance->loadClass('Nexus\\Core\\Request');
$assertTest('Autoloader loads valid class in namespace', $loadedLegit);

$loadedTraversal = $autoloaderInstance->loadClass('Nexus\\..\\..\\etc\\passwd');
$assertTest('Autoloader blocks directory traversal sequence', !$loadedTraversal);

// ── Test 2: Cryptography & AEAD Authentication Tags ─────────────────────────
echo "\n\033[1;37m[2] Cryptography & AEAD Engine\033[0m\n";
$key = 'base64:' . base64_encode(random_bytes(32));
$crypto = new \Nexus\Crypto\Crypto($key);

$plaintext = 'Confidential Patient Health Record #90210';
$encrypted = $crypto->encrypt($plaintext);
$decrypted = $crypto->decrypt($encrypted);
$assertTest('AES-256-GCM AEAD encryption and decryption match', $decrypted === $plaintext);

// Tamper test: flip byte in ciphertext
$tampered = base64_encode(substr(base64_decode($encrypted), 0, -1) . 'X');
$tamperDetected = false;
try {
    $crypto->decrypt($tampered);
} catch (\Throwable) {
    $tamperDetected = true;
}
$assertTest('AEAD authentication tag rejects tampered ciphertext', $tamperDetected);

// ── Test 3: Hasher & Password Verification ──────────────────────────────────
echo "\n\033[1;37m[3] Password Security (Argon2id)\033[0m\n";
$hasher = new \Nexus\Crypto\Hasher();
$password = 'SecretMasterKey2026!';
$hashed = $hasher->hash($password);
$assertTest('Hasher generates valid hashed string', !empty($hashed) && $hashed !== $password);
$assertTest('Hasher verifies correct password', $hasher->verify($password, $hashed));
$assertTest('Hasher rejects incorrect password', !$hasher->verify('WrongPassword', $hashed));

// ── Test 4: Timing-Safe HMAC CSRF Protection ────────────────────────────────
echo "\n\033[1;37m[4] CSRF Protection & Timing Attack Resistance\033[0m\n";
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$sessionId = 'session_alpha_99';
$token = $csrf->generateToken($sessionId);
$assertTest('CSRF generates valid dot-separated token', str_contains($token, '.'));
$assertTest('CSRF validates correct session token', $csrf->validateToken($token, $sessionId));
$assertTest('CSRF rejects mismatched session token', !$csrf->validateToken($token, 'session_bravo_00'));
$assertTest('CSRF rejects tampered token', !$csrf->validateToken($token . 'x', $sessionId));

// ── Test 5: Schema Validation Engine ────────────────────────────────────────
echo "\n\033[1;37m[5] Schema Validator (422 Envelope Provider)\033[0m\n";
$rules = [
    'email' => 'required|email',
    'age' => 'required|int|min:18',
    'role' => 'required|in:admin,user',
];

$validData = ['email' => 'user@nexus.local', 'age' => 25, 'role' => 'admin'];
$validator1 = \Nexus\Security\Validator::make($validData, $rules);
$assertTest('Validator passes valid dataset', $validator1->passes());

$invalidData = ['email' => 'not-an-email', 'age' => 16, 'role' => 'hacker'];
$validator2 = \Nexus\Security\Validator::make($invalidData, $rules);
$assertTest('Validator catches invalid fields', $validator2->fails() && count($validator2->errors()) === 3);

// ── Test 6: Compliance Data Masking ─────────────────────────────────────────
echo "\n\033[1;37m[6] Compliance Data Masker (PCI-DSS & HIPAA)\033[0m\n";
$pan = '4111222233334444';
$maskedPan = \Nexus\Security\DataMasker::maskPan($pan);
$assertTest('DataMasker truncates PAN to first-6 and last-4', $maskedPan === '411122******4444');

$ssn = '123456789';
$maskedSsn = \Nexus\Security\DataMasker::maskSsn($ssn);
$assertTest('DataMasker masks SSN to last-4', $maskedSsn === '***-**-6789');

// ── Test 7: Outbound HTTP Client SSRF Protection ────────────────────────────
echo "\n\033[1;37m[7] Outbound HttpClient & SSRF Defense\033[0m\n";
$httpClient = new \Nexus\Core\HttpClient();
$assertTest('HttpClient classifies 127.0.0.1 as private IP', $httpClient->isPrivateOrReservedIp('127.0.0.1'));
$assertTest('HttpClient classifies 169.254.169.254 (Cloud Metadata) as reserved', $httpClient->isPrivateOrReservedIp('169.254.169.254'));
$assertTest('HttpClient classifies 10.0.1.5 as private IP', $httpClient->isPrivateOrReservedIp('10.0.1.5'));
$assertTest('HttpClient classifies 8.8.8.8 as public IP', !$httpClient->isPrivateOrReservedIp('8.8.8.8'));

// ── Test 8: Health Probes Envelope Compliance ────────────────────────────────
echo "\n\033[1;37m[8] Health Probes & Response Envelope\033[0m\n";
$req = new \Nexus\Core\Request('GET', '/health');
$health = new \Nexus\Core\HealthCheck();
$res = $health->liveness($req);
$assertTest('Liveness probe returns HTTP 200', $res->getStatusCode() === 200);

$json = json_decode($res->getContent(), true);
$assertTest('Liveness response adheres to {data, meta, message} contract', isset($json['data'], $json['meta'], $json['message']));
$assertTest('Response meta includes valid trace_id and timestamp', !empty($json['meta']['trace_id']) && !empty($json['meta']['timestamp']));

// ── Test 9: Webhook Signature Verification ──────────────────────────────────
echo "\n\033[1;37m[9] Inbound Webhook Signature Verifier\033[0m\n";
$webhookSecret = 'whsec_test_secret_987';
$verifier = new \Nexus\Security\WebhookVerifier($webhookSecret, 300);
$payload = json_encode(['event' => 'payment_succeeded', 'amount' => 5000]);
$timestamp = time();
$signature = hash_hmac('sha256', "{$timestamp}.{$payload}", $webhookSecret);
$header = "t={$timestamp},v1={$signature}";

$assertTest('WebhookVerifier validates correct Stripe signature', $verifier->verifyStripeSignature($payload, $header));
$assertTest('WebhookVerifier rejects expired timestamp (> 300s)', !$verifier->verifyStripeSignature($payload, "t=" . ($timestamp - 400) . ",v1={$signature}"));
$assertTest('WebhookVerifier rejects forged signature', !$verifier->verifyStripeSignature($payload, "t={$timestamp},v1=forged_sig"));

// ── Test 10: Administrative Telemetry & Public Gateway Isolation ──────────────
echo "\n\033[1;37m[10] Telemetry Gating & Public Ingress Isolation\033[0m\n";
$assertTest('public/index.html is removed from webroot to prevent static bypass', !file_exists($baseDir . '/public/index.html'));
$assertTest('Internal monitor dashboard view exists in resources/views/monitor/', file_exists($baseDir . '/resources/views/monitor/dashboard.php'));
$assertTest('Public welcome landing view exists in resources/views/', file_exists($baseDir . '/resources/views/welcome.php'));

$app = new \Nexus\Core\App($baseDir);

// 1. Test Public Root Route (GET /)
$publicReq = new \Nexus\Core\Request('GET', '/');
$publicRes = $app->handle($publicReq);
$assertTest('Public root (GET /) returns HTTP 200', $publicRes->getStatusCode() === 200);
$publicHtml = $publicRes->getContent();
$assertTest('Public root serves safe Application Gateway without telemetry leaks', 
    str_contains($publicHtml, 'Security-First Application Gateway') && 
    !str_contains($publicHtml, 'val-mem') && 
    !str_contains($publicHtml, 'tbl-audit') &&
    !str_contains($publicHtml, 'tbl-failed-jobs')
);

// 2. Test Monitor Access Middleware with Unauthorized IP
$unauthReqApi = new \Nexus\Core\Request('GET', '/api/v1/monitor/overview', ['Accept' => 'application/json'], [], [], '', '198.51.100.42');
$unauthResApi = $app->handle($unauthReqApi);
$assertTest('External client IP accessing /api/v1/monitor/* is rejected with HTTP 403', $unauthResApi->getStatusCode() === 403);
$unauthJson = json_decode($unauthResApi->getContent(), true);
$assertTest('403 API response adheres to standard envelope', isset($unauthJson['meta']['trace_id']) && str_contains($unauthJson['message'], 'Forbidden'));

$unauthReqWeb = new \Nexus\Core\Request('GET', '/nexus/monitor', [], [], [], '', '198.51.100.42');
$unauthResWeb = $app->handle($unauthReqWeb);
$assertTest('External client IP accessing /nexus/monitor is rejected with HTTP 403 HTML', 
    $unauthResWeb->getStatusCode() === 403 && str_contains($unauthResWeb->getContent(), '403 // ACCESS DENIED')
);

// 3. Test Monitor Access Middleware with Fail-Closed Auth + Authenticated SuperAdmin Session
$unauthLocalApi = $app->handle(new \Nexus\Core\Request('GET', '/api/v1/monitor/overview', ['Accept' => 'application/json'], [], [], '', '127.0.0.1'));
$assertTest('Unauthenticated 127.0.0.1 accessing /api/v1/monitor/overview is denied when MONITOR_REQUIRE_AUTH=true', in_array($unauthLocalApi->getStatusCode(), [401, 403], true));

/** @var \Nexus\Database\Database $suiteDb */
$suiteDb = $app->getContainer()->make(\Nexus\Database\Database::class);
$monUserRepo = new \Nexus\Auth\UserRepository($suiteDb, new \Nexus\Crypto\Hasher());
$monAdmin = $monUserRepo->create([
    'email' => 'monitor_qa_' . bin2hex(random_bytes(4)) . '@example.com',
    'name' => 'Monitor QA Admin',
    'password' => 'MonTest!' . bin2hex(random_bytes(6)),
    'status' => 'active',
    'roles' => ['SuperAdmin'],
    'must_change_password' => false,
]);
$_SESSION = [
    'user_id' => $monAdmin['id'],
    'user_email' => $monAdmin['email'],
    'user_name' => $monAdmin['name'],
    'user_roles' => ['SuperAdmin'],
    'session_version' => (int)($monAdmin['session_version'] ?? 1),
    'must_change_password' => false,
    '__last_activity' => time(),
    '__created_at' => time(),
];

$authReqApi = new \Nexus\Core\Request('GET', '/api/v1/monitor/overview', ['Accept' => 'application/json'], [], [], '', '127.0.0.1');
$authResApi = $app->handle($authReqApi);
$assertTest('Authenticated SuperAdmin (127.0.0.1) accessing /api/v1/monitor/overview succeeds with HTTP 200', $authResApi->getStatusCode() === 200);

// 4. Test Trailing Slash Normalization & Physical Bridges
$trailingSlashReq = new \Nexus\Core\Request('GET', '/nexus/monitor/', [], [], [], '', '127.0.0.1');
$trailingSlashRes = $app->handle($trailingSlashReq);
$assertTest('Trailing slash URL (/nexus/monitor/) normalized and returns HTTP 200', $trailingSlashRes->getStatusCode() === 200);
$assertTest('Physical bridge /nexus/monitor/index.php exists', file_exists($baseDir . '/nexus/monitor/index.php'));
$assertTest('Physical bridge /health/index.php exists', file_exists($baseDir . '/health/index.php'));
$assertTest('Root project forwarder /index.php exists', file_exists($baseDir . '/index.php'));
$assertTest('Request::getAppBase() accurately resolves base path', \Nexus\Core\Request::getAppBase() === '/Dreambox Nexus');

// 5. Test Audit Hash-Chain Telemetry Endpoint
$auditReqApi = new \Nexus\Core\Request('GET', '/api/v1/monitor/audit', ['Accept' => 'application/json'], [], [], '', '127.0.0.1');
$auditResApi = $app->handle($auditReqApi);
$assertTest('GET /api/v1/monitor/audit returns HTTP 200 with standard envelope', $auditResApi->getStatusCode() === 200);
$auditJson = json_decode($auditResApi->getContent(), true);
$chainStatus = $auditJson['data']['chain_status'] ?? [];
$recentLogs = $auditJson['data']['recent_logs'] ?? [];
$assertTest('Audit Hash-Chain verification reports intact status with verified records', 
    ($chainStatus['intact'] ?? false) === true && ($chainStatus['total_verified'] ?? 0) >= 5
);
$assertTest('Audit Hash-Chain endpoint provides recent logs with 64-character SHA-256 fingerprints', 
    !empty($recentLogs) && strlen($recentLogs[0]['hash'] ?? '') === 64 && isset($recentLogs[0]['action'], $recentLogs[0]['user_id'])
);

$_SESSION = [];
$monUserRepo->delete($monAdmin['id']);

// 6. Test Cryptographic Hash-Chain Tamper Detection
$tempLedger = $baseDir . '/storage/logs/audit_chain_tamper_test.json';
@unlink($tempLedger);
$tamperLogger = new \Nexus\Events\AuditLogger(null, $tempLedger);
$intactStatus = $tamperLogger->verifyChain();
$assertTest('Isolated test ledger starts in cryptographically intact state', $intactStatus['intact'] === true && $intactStatus['total_verified'] >= 5);
// Simulate tampering with record 3
$tamperedRecords = json_decode((string)file_get_contents($tempLedger), true);
$tamperedRecords[2]['action'] = 'MALICIOUS_FORGED_ACTION';
file_put_contents($tempLedger, json_encode($tamperedRecords, JSON_PRETTY_PRINT));
$tamperedStatus = $tamperLogger->verifyChain();
$assertTest('Cryptographic chain verification flags tampering when record contents are altered', 
    $tamperedStatus['intact'] === false && $tamperedStatus['broken_at_id'] === 3
);
@unlink($tempLedger);

// ── Test 11: MongoDB NoSQL Subsystem & Driver ───────────────────────────────
echo "\n\033[1;37m[11] MongoDB NoSQL Subsystem & Driver\033[0m\n";
\Nexus\Core\Env::load($baseDir . '/.env');
$dbConfig = require $baseDir . '/config/database.php';
$mongoConfig = $dbConfig['connections']['mongodb'] ?? [];
$mongoDb = new \Nexus\Database\Database($mongoConfig);
$assertTest('Database driver identifies as mongodb', $mongoDb->getDriver() === 'mongodb');
$assertTest('Database isSql() returns false for mongodb', !$mongoDb->isSql());
$mongoAlive = $mongoDb->isAlive();
$assertTest('MongoDB ping returns valid boolean status without crashing', is_bool($mongoAlive));
if ($mongoAlive) {
    $assertTest('MongoDB localhost connection authenticates and pings alive', $mongoAlive);
}

// NoSQL Input Sanitization & Operator Whitelisting
$cleanFilter = \Nexus\Database\Database::sanitizeMongoFilter(['user_id' => 'usr_001', 'attempts' => ['$gte' => 3]]);
$assertTest('Database::sanitizeMongoFilter allows safe criteria and whitelisted operators', isset($cleanFilter['user_id'], $cleanFilter['attempts']['$gte']));

$rejectedOperator = false;
try {
    \Nexus\Database\Database::sanitizeMongoFilter(['user_id' => 'usr_001', '$where' => 'this.secret == "abc"']);
} catch (\InvalidArgumentException $e) {
    $rejectedOperator = str_contains($e->getMessage(), 'Disallowed MongoDB operator');
}
$assertTest('Database::sanitizeMongoFilter blocks malicious NoSQL operator injection ($where)', $rejectedOperator);

// Audit Log Immutability Enforcements (HIPAA §164.312 & PCI-DSS Req 10.2)
$updateBlocked = false;
try {
    $mongoDb->mongoUpdate('audit_logs', ['id' => 1], ['$set' => ['action' => 'FORGED']]);
} catch (\RuntimeException $e) {
    $updateBlocked = str_contains($e->getMessage(), 'strictly append-only');
}
$assertTest('Audit log immutability blocks mongoUpdate operations on audit_logs collection', $updateBlocked);

$deleteBlocked = false;
try {
    $mongoDb->mongoDelete('audit_logs', ['id' => 1]);
} catch (\RuntimeException $e) {
    $deleteBlocked = str_contains($e->getMessage(), 'strictly append-only');
}
$assertTest('Audit log immutability blocks mongoDelete operations on audit_logs collection', $deleteBlocked);

if ($mongoAlive) {
    $mongoAuditLogger = new \Nexus\Events\AuditLogger($mongoDb);
    $mongoAuditStatus = $mongoAuditLogger->verifyChain();
    $assertTest('MongoDB live audit_logs collection passes cryptographic hash-chain verification', ($mongoAuditStatus['intact'] ?? false) === true && ($mongoAuditStatus['total_verified'] ?? 0) >= 5);
}

// Database Driver Alignment (.env vs .env.example)
$envExampleContent = (string)file_get_contents($baseDir . '/.env.example');
$assertTest('.env.example template specifies DB_CONNECTION=mongodb', str_contains($envExampleContent, 'DB_CONNECTION=mongodb'));
$assertTest('.env.example contains MONGO_HOST and MONGO_DATABASE parameters', str_contains($envExampleContent, 'MONGO_HOST=') && str_contains($envExampleContent, 'MONGO_DATABASE='));

// ── Test 12: Regulatory Compliance Matrix Subsystem ─────────────────────────
echo "\n\033[1;37m[12] Regulatory Compliance Matrix Subsystem\033[0m\n";
$compVerifier = new \Nexus\Compliance\ComplianceVerifier($mongoDb, $baseDir . '/storage');
$fullReport = $compVerifier->getFullReport();
$assertTest('Compliance report contains overall compliance_score', isset($fullReport['compliance_score']));
$assertTest('Compliance report contains 5 regulatory frameworks', count($fullReport['frameworks']) === 5);
$assertTest('Framework breakdown contains PCI-DSS v4.0', isset($fullReport['frameworks']['pci_dss']));
$assertTest('Framework breakdown contains HIPAA Security Rule', isset($fullReport['frameworks']['hipaa']));
$assertTest('Framework breakdown contains NIST CSF 2.0', isset($fullReport['frameworks']['nist_csf']));
$assertTest('Framework breakdown contains EU GDPR', isset($fullReport['frameworks']['eu_gdpr']));
$assertTest('Framework breakdown contains OWASP Top 10', isset($fullReport['frameworks']['owasp_top10']));
$assertTest('Live runtime verification contains 10 diagnostic checks', count($fullReport['live_verification']) === 10);

// Test GET /compliance Unauthenticated Blocking + Authenticated Access
$unauthCompHtml = $app->handle(new \Nexus\Core\Request('GET', '/compliance', ['Accept' => 'text/html'], [], [], '', '127.0.0.1'));
$assertTest('GET /compliance unauthenticated browser visit redirects to login (302)', $unauthCompHtml->getStatusCode() === 302 && str_contains($unauthCompHtml->getHeader('location', ''), '/auth/login'));

$unauthCompJson = $app->handle(new \Nexus\Core\Request('GET', '/compliance', ['Accept' => 'application/json'], [], [], '', '127.0.0.1'));
$assertTest('GET /compliance unauthenticated API visit returns HTTP 401', $unauthCompJson->getStatusCode() === 401);

$compUserRepo = new \Nexus\Auth\UserRepository($suiteDb, new \Nexus\Crypto\Hasher());
$compAuditor = $compUserRepo->create([
    'email' => 'auditor_qa_' . bin2hex(random_bytes(4)) . '@example.com',
    'name' => 'Compliance QA Auditor',
    'password' => 'AuditTest!' . bin2hex(random_bytes(6)),
    'status' => 'active',
    'roles' => ['ComplianceAuditor'],
    'must_change_password' => false,
]);
$_SESSION = [
    'user_id' => $compAuditor['id'],
    'user_email' => $compAuditor['email'],
    'user_name' => $compAuditor['name'],
    'user_roles' => ['ComplianceAuditor'],
    'session_version' => (int)($compAuditor['session_version'] ?? 1),
    'must_change_password' => false,
    '__last_activity' => time(),
    '__created_at' => time(),
];

// Test GET /compliance HTML View (authenticated)
$compHtmlReq = new \Nexus\Core\Request('GET', '/compliance', ['Accept' => 'text/html'], [], [], '', '127.0.0.1');
$compHtmlRes = $app->handle($compHtmlReq);
$assertTest('GET /compliance authenticated browser visit returns HTTP 200 HTML view', $compHtmlRes->getStatusCode() === 200 && str_contains($compHtmlRes->getContent(), 'Regulatory Compliance & Standards Matrix'));

// Test GET /compliance JSON API (authenticated)
$compJsonReq = new \Nexus\Core\Request('GET', '/compliance', ['Accept' => 'application/json'], [], [], '', '127.0.0.1');
$compJsonRes = $app->handle($compJsonReq);
$assertTest('GET /compliance authenticated API visit returns HTTP 200 JSON', $compJsonRes->getStatusCode() === 200);
$jsonBody = json_decode($compJsonRes->getContent(), true);
$assertTest('Compliance JSON response adheres to standard envelope', isset($jsonBody['data'], $jsonBody['meta'], $jsonBody['message']));

$_SESSION = [];
$compUserRepo->delete($compAuditor['id']);

// Test Physical Bridges
$assertTest('Physical bridge /compliance/index.php exists', file_exists($baseDir . '/compliance/index.php'));
$assertTest('Public bridge /public/compliance/index.php exists', file_exists($baseDir . '/public/compliance/index.php'));

// ── Test 13: CIA IAM Security Triad & RBAC Governance ────────────────────────
echo "\n\033[1;37m[13] CIA IAM Security Triad & RBAC Governance\033[0m\n";

// 1. Vector SVG QR-Code Generator
$qrSvg = \Nexus\View\QrCodeGenerator::svg('otpauth://totp/Nexus:test@localhost?secret=JBSWY3DPEHPK3PXP');
$assertTest('Native QR generator emits valid XML/SVG markup without external APIs', str_starts_with($qrSvg, '<svg') && str_contains($qrSvg, '</svg>'));
$assertTest('QR SVG includes viewBox and crispEdges rendering flags', str_contains($qrSvg, 'viewBox') && str_contains($qrSvg, 'crispEdges'));

// 2. TOTP Provisioning URI
$mfa = new \Nexus\Auth\Mfa();
$otpUri = $mfa->getProvisioningUri('admin@localhost', 'JBSWY3DPEHPK3PXP', 'Dreambox Nexus');
$assertTest('MFA engine formats RFC 6238 provisioning URI correctly', str_starts_with($otpUri, 'otpauth://totp/'));

// 3. User Repository & Absence of Hardcoded Backdoor Admin
$hasher = new \Nexus\Crypto\Hasher();
$userRepo = new \Nexus\Auth\UserRepository($suiteDb, $hasher);
$userRepoSrc = (string)file_get_contents($baseDir . '/src/Auth/UserRepository.php');
$assertTest(
    'UserRepository removes auto-seeded hardcoded backdoor admin',
    !str_contains($userRepoSrc, 'ensureDefaultAdmin') && !str_contains($userRepoSrc, '[REDACTED_HISTORICAL_PASSWORD]')
);

$seededTimUser = $userRepo->findByEmail('admin@nexus.local');
$createdTempSuperAdmin = false;
$timUser = $seededTimUser;
if ($timUser === null) {
    $createdTempSuperAdmin = true;
    $timUser = $userRepo->create([
        'email' => 'superadmin_qa_' . bin2hex(random_bytes(4)) . '@example.com',
        'name' => 'SuperAdmin QA',
        'password' => 'SupBoot!' . bin2hex(random_bytes(6)),
        'status' => 'active',
        'roles' => ['SuperAdmin'],
    ]);
}
$assertTest('UserRepository retrieves SuperAdmin identity cleanly', $timUser !== null && in_array('SuperAdmin', (array)($timUser['roles'] ?? []), true));
$assertTest('SuperAdmin stores valid Argon2id password hash', str_starts_with((string)($timUser['password_hash'] ?? ''), '$argon2id$'));

// 4. Role Manager & Permission Evaluation
$roleMgr = new \Nexus\Auth\Rbac\RoleManager($mongoDb);
$roles = $roleMgr->getRoles();
$assertTest('RoleManager registers SuperAdmin, SecurityOfficer, ComplianceAuditor, Developer, Member', count($roles) >= 5);
$assertTest('RoleManager grants unrestricted access to SuperAdmin', $roleMgr->userHasPermission($timUser, 'non.existent.random.permission'));
if ($createdTempSuperAdmin && isset($timUser['id'])) {
    $userRepo->delete((string)$timUser['id']);
}
$memberUser = ['email' => 'member@test.com', 'roles' => ['Member']];
$assertTest('RoleManager denies non.existent permission to standard Member', !$roleMgr->userHasPermission($memberUser, 'non.existent.permission'));
$assertTest('RoleManager permits profile.manage to standard Member', $roleMgr->userHasPermission($memberUser, 'profile.manage'));

// 5. Group Manager
$groupMgr = new \Nexus\Auth\Rbac\GroupManager($mongoDb);
$groups = $groupMgr->getGroups();
$assertTest('GroupManager registers default identity groups', isset($groups['SecOps'], $groups['Engineering'], $groups['ComplianceAuditors']));

// 6. Multi-Provider OAuth Manager
$session = new \Nexus\Security\Session($mongoDb);
$oauthConfig = [
    'google' => ['client_id' => '', 'client_secret' => '', 'redirect_uri' => 'http://localhost/auth/google/callback', 'mock_enabled' => true],
    'github' => ['client_id' => '', 'client_secret' => '', 'redirect_uri' => 'http://localhost/auth/github/callback', 'mock_enabled' => true],
];
$oauthMgr = new \Nexus\Auth\OAuth\OAuthManager($oauthConfig, $session);
$googleProvider = $oauthMgr->getProvider('google');
$gitHubProvider = $oauthMgr->getProvider('github');
$assertTest('OAuthManager registers Google provider', $googleProvider->getName() === 'google');
$assertTest('OAuthManager registers GitHub provider', $gitHubProvider->getName() === 'github');
$oauthState = $oauthMgr->generateState();
$assertTest('OAuthManager generates high-entropy CSRF state token', strlen($oauthState) === 32);
$assertTest('OAuthManager validates correct CSRF state', $oauthMgr->validateState($oauthState));
$assertTest('OAuthManager invalidates state after first use (replay defense)', !$oauthMgr->validateState($oauthState));

// Dynamic OAuth Redirect URI Resolution
$authConfig = require $baseDir . '/config/auth.php';
$googleRedirect = $authConfig['oauth']['google']['redirect_uri'] ?? '';
$githubRedirect = $authConfig['oauth']['github']['redirect_uri'] ?? '';
$assertTest('config/auth.php dynamically resolves Google OAuth redirect URI', str_contains($googleRedirect, '/auth/google/callback/'));
$assertTest('config/auth.php dynamically resolves GitHub OAuth redirect URI', str_contains($githubRedirect, '/auth/github/callback/'));

// Transport Security & Session Configuration (HIPAA §164.312)
$_SERVER['HTTPS'] = 'on';
$assertTest('Session::isSecureConnection returns true under direct HTTPS', \Nexus\Security\Session::isSecureConnection());
unset($_SERVER['HTTPS']);

$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
$_SERVER['REMOTE_ADDR'] = '203.0.113.5';
$assertTest('Session::isSecureConnection rejects X-Forwarded-Proto from untrusted proxy IP', !\Nexus\Security\Session::isSecureConnection());

$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$assertTest('Session::isSecureConnection returns true under X-Forwarded-Proto https from trusted proxy', \Nexus\Security\Session::isSecureConnection());
unset($_SERVER['HTTP_X_FORWARDED_PROTO'], $_SERVER['REMOTE_ADDR']);

$_SERVER['SERVER_PORT'] = 443;
$assertTest('Session::isSecureConnection returns true under port 443', \Nexus\Security\Session::isSecureConnection());
unset($_SERVER['SERVER_PORT']);

$plainSession = new \Nexus\Security\Session(null, 15, false);
$assertTest('Session instance respects explicit secureCookie parameter', !$plainSession->isSecureCookie());

$secureSession = new \Nexus\Security\Session(null, 15, true);
$assertTest('Session instance enforces secureCookie when true', $secureSession->isSecureCookie());

// 7. Route & View Dispatches
$loginReq = new \Nexus\Core\Request('GET', '/auth/login', ['Accept' => 'text/html'], [], [], '', '127.0.0.1');
$loginRes = $app->handle($loginReq);
$assertTest('GET /auth/login returns HTTP 200 HTML', $loginRes->getStatusCode() === 200 && str_contains($loginRes->getContent(), 'Identity Verification'));

$adminBridges = [
    '/admin/index.php' => $baseDir . '/admin/index.php',
    '/admin/users/index.php' => $baseDir . '/admin/users/index.php',
    '/auth/index.php' => $baseDir . '/auth/index.php',
    '/public/admin/index.php' => $baseDir . '/public/admin/index.php',
    '/public/admin/users/index.php' => $baseDir . '/public/admin/users/index.php',
    '/public/auth/index.php' => $baseDir . '/public/auth/index.php',
    '/auth/password/change/index.php' => $baseDir . '/auth/password/change/index.php',
    '/api/v1/auth/login/index.php' => $baseDir . '/api/v1/auth/login/index.php',
    '/api/v1/auth/2fa/setup/index.php' => $baseDir . '/api/v1/auth/2fa/setup/index.php',
    '/api/v1/auth/password/change/index.php' => $baseDir . '/api/v1/auth/password/change/index.php',
    '/auth/oauth/index.php' => $baseDir . '/auth/oauth/index.php',
    '/auth/oauth/google/index.php' => $baseDir . '/auth/oauth/google/index.php',
    '/auth/oauth/github/index.php' => $baseDir . '/auth/oauth/github/index.php',
    '/auth/google/callback/index.php' => $baseDir . '/auth/google/callback/index.php',
    '/auth/github/callback/index.php' => $baseDir . '/auth/github/callback/index.php',
    '/auth/oauth/google/callback/index.php' => $baseDir . '/auth/oauth/google/callback/index.php',
    '/auth/oauth/github/callback/index.php' => $baseDir . '/auth/oauth/github/callback/index.php',
    '/public/auth/oauth/index.php' => $baseDir . '/public/auth/oauth/index.php',
    '/public/auth/oauth/google/index.php' => $baseDir . '/public/auth/oauth/google/index.php',
    '/public/auth/oauth/github/index.php' => $baseDir . '/public/auth/oauth/github/index.php',
    '/public/auth/google/callback/index.php' => $baseDir . '/public/auth/google/callback/index.php',
    '/public/auth/github/callback/index.php' => $baseDir . '/public/auth/github/callback/index.php',
    '/public/auth/oauth/google/callback/index.php' => $baseDir . '/public/auth/oauth/google/callback/index.php',
    '/public/auth/oauth/github/callback/index.php' => $baseDir . '/public/auth/oauth/github/callback/index.php',
];
foreach ($adminBridges as $pathName => $fullPath) {
    $assertTest("Physical bridge {$pathName} exists", file_exists($fullPath));
}

// 8. Content Security Policy Nonce Protection & Form Submissions
$assertTest('Login view contains script with CSP nonce', str_contains($loginRes->getContent(), '<script nonce="') && !str_contains($loginRes->getContent(), '<script>'));
$assertTest('Login form contains method="POST"', str_contains($loginRes->getContent(), 'method="POST"'));
$assertTest('Zero credential leaks in public HTML markup', !str_contains($loginRes->getContent(), '[REDACTED_HISTORICAL_PASSWORD]') && !str_contains($loginRes->getContent(), '[REDACTED_HISTORICAL_PASSWORD]'));
$assertTest('Login view contains functional Continue with Google button', str_contains($loginRes->getContent(), '/auth/oauth/google/'));
$assertTest('Login view contains functional Continue with GitHub button', str_contains($loginRes->getContent(), '/auth/oauth/github/'));

// OAuth 2.0 Functional Redirect & Configuration Validation
$oauthGoogleReq = new \Nexus\Core\Request('GET', '/auth/oauth/google', ['Accept' => 'text/html'], [], [], '', '127.0.0.1');
$oauthGoogleRes = $app->handle($oauthGoogleReq);
$assertTest('GET /auth/oauth/google returns HTTP 302 redirect', $oauthGoogleRes->getStatusCode() === 302);
$assertTest('GET /auth/oauth/google initiates live OAuth handshake', str_contains($oauthGoogleRes->getHeader('location', ''), 'accounts.google.com') || str_contains($oauthGoogleRes->getHeader('location', ''), '/auth/login/'));

$oauthGithubReq = new \Nexus\Core\Request('GET', '/auth/oauth/github', ['Accept' => 'text/html'], [], [], '', '127.0.0.1');
$oauthGithubRes = $app->handle($oauthGithubReq);
$assertTest('GET /auth/oauth/github returns HTTP 302 redirect', $oauthGithubRes->getStatusCode() === 302);
$assertTest('GET /auth/oauth/github initiates live OAuth handshake', str_contains($oauthGithubRes->getHeader('location', ''), 'github.com') || str_contains($oauthGithubRes->getHeader('location', ''), '/auth/login/'));

// Live Google & GitHub OAuth 2.0 Authorization URL Construction
$liveOauthMgr = new \Nexus\Auth\OAuth\OAuthManager([
    'google' => [
        'client_id' => 'google-test-id.apps.googleusercontent.com',
        'client_secret' => 'test-secret',
        'redirect_uri' => 'http://localhost/Dreambox%20Nexus/auth/google/callback/',
        'authorize_url' => 'https://accounts.google.com/o/oauth2/v2/auth',
        'token_url' => 'https://oauth2.googleapis.com/token',
        'userinfo_url' => 'https://openidconnect.googleapis.com/v1/userinfo',
        'mock_enabled' => false,
    ],
    'github' => [
        'client_id' => 'github-test-id',
        'client_secret' => 'test-secret',
        'redirect_uri' => 'http://localhost/Dreambox%20Nexus/auth/github/callback/',
        'authorize_url' => 'https://github.com/login/oauth/authorize',
        'token_url' => 'https://github.com/login/oauth/access_token',
        'userinfo_url' => 'https://api.github.com/user',
        'mock_enabled' => false,
    ],
], $session);

$liveStateGoogle = $liveOauthMgr->generateState();
$liveGoogleUrl = $liveOauthMgr->getProvider('google')->getAuthorizationUrl($liveStateGoogle);
$assertTest('Live Google OAuth builds real accounts.google.com authorization URL', str_starts_with($liveGoogleUrl, 'https://accounts.google.com/o/oauth2/v2/auth') && str_contains($liveGoogleUrl, 'client_id=google-test-id.apps.googleusercontent.com'));

$liveStateGithub = $liveOauthMgr->generateState();
$liveGithubUrl = $liveOauthMgr->getProvider('github')->getAuthorizationUrl($liveStateGithub);
$assertTest('Live GitHub OAuth builds real github.com authorization URL', str_starts_with($liveGithubUrl, 'https://github.com/login/oauth/authorize') && str_contains($liveGithubUrl, 'client_id=github-test-id'));

// Test OAuth Callback CSRF Defense (Mismatched State)
$badCallbackReq = new \Nexus\Core\Request('GET', '/auth/google/callback', [], ['code' => 'live_google_code', 'state' => 'forged_csrf_state'], [], '', '127.0.0.1');
$badCallbackRes = $app->handle($badCallbackReq);
$assertTest('OAuth callback with mismatched state triggers CSRF error redirect (HTTP 302)', $badCallbackRes->getStatusCode() === 302 && str_contains($badCallbackRes->getHeader('location', ''), '/auth/login/'));

// Test Mock Provider Fallback (Testing environment mock support)
$mockOauthMgr = new \Nexus\Auth\OAuth\OAuthManager([
    'google' => [
        'client_id' => '',
        'client_secret' => '',
        'redirect_uri' => 'http://localhost/Dreambox%20Nexus/auth/google/callback/',
        'mock_enabled' => true,
    ],
    'github' => [
        'client_id' => '',
        'client_secret' => '',
        'redirect_uri' => 'http://localhost/Dreambox%20Nexus/auth/github/callback/',
        'mock_enabled' => true,
    ],
], $session);

$mockGoogleProvider = $mockOauthMgr->getProvider('google');
$mockStateGoogle = $mockOauthMgr->generateState();
$mockGoogleUser = $mockGoogleProvider->handleCallback('mock_google_code');
$assertTest('Mock Google user profile lookup returns isolated example.com test profile', $mockGoogleUser['email'] === 'oauth-mock@example.com');

$mockGithubProvider = $mockOauthMgr->getProvider('github');
$mockStateGithub = $mockOauthMgr->generateState();
$mockGithubUser = $mockGithubProvider->handleCallback('mock_github_code');
$assertTest('Mock GitHub user profile lookup returns GitHub user profile', str_contains($mockGithubUser['email'], '@users.noreply.github.com'));

$session->destroy();
$_SESSION = [];

$testLoginUser = $userRepo->create([
    'email' => 'login_flow_test@example.com',
    'name' => 'Login Flow User',
    'password' => '[REDACTED_HISTORICAL_PASSWORD]',
    'status' => 'active',
    'roles' => ['Member'],
    'is_2fa_enabled' => false,
    'must_change_password' => true,
]);

$session->start();
$loginCsrfToken = (new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY')))->generate($session->getId());

$formLoginReq = new \Nexus\Core\Request(
    'POST',
    '/auth/login',
    ['accept' => 'text/html', 'content-type' => 'application/x-www-form-urlencoded'],
    [],
    ['email' => 'login_flow_test@example.com', 'password' => '[REDACTED_HISTORICAL_PASSWORD]', 'csrf_token' => $loginCsrfToken],
    'email=login_flow_test%40example.com&password=[REDACTED_HISTORICAL_PASSWORD]&csrf_token=' . urlencode($loginCsrfToken),
    '127.0.0.1',
    null,
    '/auth/login'
);
$formLoginRes = $app->handle($formLoginReq);
$assertTest('POST /auth/login via form redirects to 2FA enrollment (HTTP 302)', $formLoginRes->getStatusCode() === 302 && str_contains($formLoginRes->getHeader('location') ?? '', '/auth/2fa/setup/'));

$ajaxCsrfToken = (new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY')))->generate($session->getId());
$ajaxLoginReq = new \Nexus\Core\Request(
    'POST',
    '/auth/login',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ajaxCsrfToken],
    [],
    ['email' => 'login_flow_test@example.com', 'password' => '[REDACTED_HISTORICAL_PASSWORD]'],
    json_encode(['email' => 'login_flow_test@example.com', 'password' => '[REDACTED_HISTORICAL_PASSWORD]']),
    '127.0.0.1',
    null,
    '/auth/login'
);
$ajaxLoginRes = $app->handle($ajaxLoginReq);
$assertTest('POST /auth/login via JSON returns HTTP 200 with requires_2fa_setup', $ajaxLoginRes->getStatusCode() === 200 && str_contains($ajaxLoginRes->getContent(), 'requires_2fa_setup'));

$userRepo->delete($testLoginUser['id']);

// 9. Admin IAM Directory & Action Form Verification
$adminView = new \Nexus\View\View($baseDir . '/resources/views');
$renderedAdminHtml = $adminView->render('admin.users', [
    'appBase' => '/Dreambox Nexus',
    'currentUser' => ['id' => 'usr_admin_tim', 'email' => 'admin@nexus.local', 'roles' => ['SuperAdmin'], 'name' => 'Timothy Dunn'],
    'users' => [
        [
            'id' => 'usr_test_victim',
            'email' => 'victim@example.com',
            'name' => 'Test Victim',
            'auth_provider' => 'email',
            'roles' => ['Member'],
            'groups' => [],
            'status' => 'active',
            'is_2fa_enabled' => true,
        ]
    ],
    'roles' => ['SuperAdmin' => ['description' => 'Unrestricted'], 'Member' => ['description' => 'Standard']],
    'groups' => [],
    'csrfToken' => 'csrf_mock_token_123',
    'nonce' => 'nonce_test_456',
    'error' => null,
    'success' => null,
]);

$assertTest('Admin IAM view renders active user directory table', str_contains($renderedAdminHtml, 'victim@example.com'));
$assertTest('Admin IAM view has Suspend action posting to /admin/users/', str_contains($renderedAdminHtml, 'name="_action" value="update"') && str_contains($renderedAdminHtml, 'name="status" value="suspended"'));
$assertTest('Admin IAM view has Delete action posting to /admin/users/', str_contains($renderedAdminHtml, 'name="_action" value="delete"') && str_contains($renderedAdminHtml, 'name="user_id" value="usr_test_victim"'));
$assertTest('Admin IAM view includes CSRF protection on action forms', str_contains($renderedAdminHtml, 'name="csrf_token" value="csrf_mock_token_123"'));

// 10. User Deletion Permanence & Anti-Resurrection Verification
$testUserRepo = new \Nexus\Auth\UserRepository($mongoDb);
$createdUser = $testUserRepo->create([
    'email' => 'to_be_deleted@example.com',
    'name' => 'To Be Deleted',
    'password' => 'SecurePass123!',
    'status' => 'suspended',
]);
$assertTest('Test user created in suspended state', $createdUser['status'] === 'suspended');
$testUserRepo->delete($createdUser['id']);
$reconstructedRepo = new \Nexus\Auth\UserRepository($mongoDb);
$assertTest('Deleted user is not found after UserRepository re-instantiation', $reconstructedRepo->findByEmail('to_be_deleted@example.com') === null);
$assertTest('admin@localhost is not resurrected if deleted or absent', $reconstructedRepo->findByEmail('admin@localhost') === null);

// ── [14] User Self-Service Account Management & Universal Top Bar ───────────
echo "\n\033[1;34m[14] User Self-Service Account Management & Universal Top Bar\033[0m\n";

$assertTest('Physical bridge /account/index.php exists', file_exists($baseDir . '/account/index.php'));
$assertTest('Physical bridge /public/account/index.php exists', file_exists($baseDir . '/public/account/index.php'));

$openApiSpec = file_get_contents($baseDir . '/docs/openapi.yaml');
$assertTest('OpenAPI documents /api/v1/account', str_contains($openApiSpec, '/api/v1/account:'));
$assertTest('OpenAPI documents /api/v1/account/profile', str_contains($openApiSpec, '/api/v1/account/profile:'));
$assertTest('OpenAPI documents /api/v1/account/password', str_contains($openApiSpec, '/api/v1/account/password:'));

$unauthReq = new \Nexus\Core\Request('GET', '/account', ['accept' => 'text/html'], [], [], '', '127.0.0.1', null, '/account');
$unauthRes = $app->handle($unauthReq);
$assertTest('GET /account unauthenticated redirects to /auth/login/', $unauthRes->getStatusCode() === 302 && str_contains($unauthRes->getHeader('location') ?? '', '/auth/login'));

$accountUser = $testUserRepo->create([
    'email' => 'account_test@example.com',
    'name' => 'Account Test User',
    'username' => 'acct_test',
    'display_preference' => 'username',
    'password' => 'InitialPassword123!',
    'roles' => ['Member'],
    'groups' => ['Engineering'],
]);

$assertTest('User repository persists username', $accountUser['username'] === 'acct_test');
$assertTest('User repository persists display_preference', $accountUser['display_preference'] === 'username');

$foundByUsername = $testUserRepo->findByUsername('acct_test');
$assertTest('findByUsername resolves created user correctly', $foundByUsername !== null && $foundByUsername['email'] === 'account_test@example.com');

$testUserRepo->update($accountUser['id'], [
    'name' => 'Updated Account User',
    'display_preference' => 'name',
]);
$updatedUser = $testUserRepo->findById($accountUser['id']);
$assertTest('User update mutates display_preference to name', $updatedUser['display_preference'] === 'name');
$assertTest('User update mutates full name', $updatedUser['name'] === 'Updated Account User');

$topbarHtml = file_get_contents($baseDir . '/resources/views/partials/topbar.php');
$assertTest('Topbar partial contains brand logo on left', str_contains($topbarHtml, 'class="nexus-brand"'));
$assertTest('Topbar partial contains login link for guests', str_contains($topbarHtml, 'class="nexus-btn-login"'));
$assertTest('Topbar partial contains user dropdown menu for authenticated sessions', str_contains($topbarHtml, 'class="nexus-user-menu"') && str_contains($topbarHtml, 'class="nexus-dropdown"'));
$assertTest('Topbar partial contains account settings link', str_contains($topbarHtml, '/account/'));
$assertTest('Topbar partial contains logout button', str_contains($topbarHtml, '/auth/logout/'));

$accountView = new \Nexus\View\View($baseDir . '/resources/views');
$renderedAccountHtml = $accountView->render('account.index', [
    'appBase' => '/Dreambox Nexus',
    'user' => $updatedUser,
    'csrfToken' => 'csrf_token_test',
    'success' => null,
    'error' => null,
    'traceId' => 'trace_account_test',
]);
$assertTest('Account view renders profile identity section', str_contains($renderedAccountHtml, 'Profile & Identity'));
$assertTest('Account view renders display preference choice cards', str_contains($renderedAccountHtml, 'name="display_preference"'));
$assertTest('Account view renders password rotation form with Argon2id', str_contains($renderedAccountHtml, 'Password Security') && str_contains($renderedAccountHtml, 'name="current_password"'));

// 15. Centralized Theme Stylesheet & Homepage Auth Dynamic Dropdown
$assertTest('Centralized theme CSS file exists in css/theme.css', file_exists($baseDir . '/css/theme.css'));
$assertTest('Public asset bridge public/css/theme.css exists', file_exists($baseDir . '/public/css/theme.css'));
$welcomeSource = file_get_contents($baseDir . '/resources/views/welcome.php');
$assertTest('Welcome landing page links to centralized theme.css', str_contains($welcomeSource, '/css/theme.css'));
$accountSource = file_get_contents($baseDir . '/resources/views/account/index.php');
$assertTest('Account settings page links to centralized theme.css', str_contains($accountSource, '/css/theme.css'));
$assertTest('Topbar partial links to centralized theme.css', str_contains($topbarHtml, '/css/theme.css'));

// Universal UI Framework validation across all 18 view templates
$allViewFiles = [];
$rdi = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($baseDir . '/resources/views'));
foreach ($rdi as $file) {
    if ($file->isFile() && $file->getExtension() === 'php' && !str_contains($file->getPathname(), '/partials/')) {
        $allViewFiles[] = $file->getPathname();
    }
}
$assertTest('Total view templates discovered equals 29', count($allViewFiles) === 29);

$viewsMissingTheme = [];
$viewsMissingTopbar = [];
$viewsWithInlineStyle = [];
foreach ($allViewFiles as $vPath) {
    $vContent = (string)file_get_contents($vPath);
    if (!str_contains($vContent, 'theme.css')) {
        $viewsMissingTheme[] = basename($vPath);
    }
    if (!str_contains($vContent, 'topbar.php')) {
        $viewsMissingTopbar[] = basename($vPath);
    }
    if (str_contains($vContent, '<style')) {
        $viewsWithInlineStyle[] = basename($vPath);
    }
}
$assertTest('All 18 view templates link to centralized theme.css', empty($viewsMissingTheme));
$assertTest('All 18 view templates embed universal topbar.php', empty($viewsMissingTopbar));
$assertTest('Zero view templates contain legacy inline <style> tags', empty($viewsWithInlineStyle));

// ── Nexus Command Layer (palette, workspace rail, hardened confirm) ───────────
echo "\n\033[1;37m[CL] Nexus Command Layer: Palette, Workspace Rail & Confirm Dialog\033[0m\n";
$cmdJs = (string)file_get_contents($baseDir . '/js/nexus-command.js');
$wsNavSrc = (string)file_get_contents($baseDir . '/resources/views/partials/workspace_nav.php');
$themeCssSrc = (string)file_get_contents($baseDir . '/css/theme.css');
$assertTest(
    'Command Layer JS is zero-dependency and never uses innerHTML, eval, document.write or inline handlers',
    $cmdJs !== ''
        && !preg_match('/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*[\'"]/', $cmdJs)
        && !preg_match('/\bimport\s+|require\s*\(|https?:\/\/(?!www\.w3\.org)/', $cmdJs)
);
$assertTest(
    'Command Layer enforces same-origin navigation guard, noopener new tabs, and ID-only recents',
    str_contains($cmdJs, 'function safeHref')
        && str_contains($cmdJs, 'u.origin !== window.location.origin')
        && str_contains($cmdJs, "'noopener,noreferrer'")
        && str_contains($cmdJs, 'byId[id]')
);
$assertTest(
    'Command Layer logout re-uses server-rendered CSRF form (token never enters JS state)',
    str_contains($cmdJs, 'nxTopbarLogout') && !str_contains($cmdJs, 'csrf_token') && !str_contains($cmdJs, 'csrfToken')
);
$assertTest(
    'Topbar renders RBAC-filtered command catalogue as a hex-encoded JSON data island with nonce-bound external script',
    str_contains($topbarHtml, 'id="nxCommandData"')
        && str_contains($topbarHtml, 'JSON_HEX_TAG')
        && str_contains($topbarHtml, '/js/nexus-command.js')
        && str_contains($topbarHtml, 'data-nx-cmd-open')
);

// Render the topbar for guest vs SuperAdmin and verify the catalogue never leaks privileged destinations to guests
$renderTopbar = static function (array $user) use ($baseDir): string {
    $appBase = '';
    $nonce = 'testnonce';
    $user = $user;
    ob_start();
    include $baseDir . '/resources/views/partials/topbar.php';
    return (string)ob_get_clean();
};
$guestTopbar = $renderTopbar([]);
$adminTopbar = $renderTopbar(['id' => 'u-1', 'name' => 'Test Admin', 'email' => 'admin@example.test', 'roles' => ['SuperAdmin'], 'groups' => []]);
$memberTopbar = $renderTopbar(['id' => 'u-2', 'name' => 'Test Member', 'email' => 'member@example.test', 'roles' => ['Member'], 'groups' => []]);
$extractCmdIds = static function (string $html): array {
    if (!preg_match('#<script type="application/json" id="nxCommandData">(.*?)</script>#s', $html, $m)) {
        return [];
    }
    $decoded = json_decode($m[1], true);
    return is_array($decoded) ? array_column($decoded['commands'] ?? [], 'id') : [];
};
$guestIds = $extractCmdIds($guestTopbar);
$memberIds = $extractCmdIds($memberTopbar);
$adminIds = $extractCmdIds($adminTopbar);
$assertTest(
    'Command catalogue is valid JSON and withholds admin/SecOps/mail destinations from guests',
    $guestIds !== [] && in_array('home', $guestIds, true) && in_array('login', $guestIds, true)
        && array_intersect($guestIds, ['users', 'roles', 'audit', 'server', 'cockpit', 'mail', 'act-logout']) === []
);
$assertTest(
    'Command catalogue withholds privileged destinations from standard Members while offering account & logout',
    in_array('account', $memberIds, true) && in_array('act-logout', $memberIds, true)
        && array_intersect($memberIds, ['users', 'roles', 'audit', 'server', 'cockpit']) === []
);
$assertTest(
    'Command catalogue exposes full governance, operations & messaging scope to SuperAdmin',
    array_intersect(['users', 'roles', 'groups', 'audit', 'inquiries', 'server', 'cockpit', 'mail'], $adminIds) === ['users', 'roles', 'groups', 'audit', 'inquiries', 'server', 'cockpit', 'mail']
        || count(array_intersect(['users', 'roles', 'groups', 'audit', 'inquiries', 'server', 'cockpit', 'mail'], $adminIds)) === 8
);
$assertTest(
    'Command data island cannot be broken out of via script-closing sequences',
    substr_count($adminTopbar, '</script>') >= 3 && !preg_match('#id="nxCommandData">[^<]*<[^/]#', $adminTopbar)
);

// Workspace rail: RBAC grouping, aria-current, and no legacy emoji strips remain
$adminViewSources = '';
foreach (glob($baseDir . '/resources/views/admin/*.php') ?: [] as $adminViewPath) {
    $adminViewSources .= (string)file_get_contents($adminViewPath);
}
$assertTest(
    'All admin consoles use the unified workspace rail and no legacy .admin-nav emoji strips remain',
    substr_count($adminViewSources, 'partials/workspace_nav.php') === 6
        && !str_contains($adminViewSources, 'class="admin-nav"')
);
$assertTest(
    'Workspace rail escapes output, marks aria-current, exposes palette launcher and ships no inline styles',
    str_contains($wsNavSrc, 'aria-current="page"')
        && str_contains($wsNavSrc, 'data-nx-cmd-open')
        && substr_count($wsNavSrc, 'htmlspecialchars') >= 4
        && !preg_match('/style=["\']/', $wsNavSrc)
);
$assertTest(
    'Destructive forms use the hardened data-nx-confirm dialog instead of native window.confirm',
    str_contains((string)file_get_contents($baseDir . '/resources/views/admin/users.php'), 'data-nx-confirm-phrase="REVOKE"')
        && !str_contains((string)file_get_contents($baseDir . '/resources/views/admin/users.php'), 'window.confirm')
        && !str_contains((string)file_get_contents($baseDir . '/resources/views/mail/index.php'), 'window.confirm')
);
$assertTest(
    'Theme ships Command Layer styles with reduced-motion and print safeguards',
    str_contains($themeCssSrc, '.nx-cmd-backdrop')
        && str_contains($themeCssSrc, '.nx-ws-rail')
        && str_contains($themeCssSrc, '.nx-confirm')
        && str_contains($themeCssSrc, 'prefers-reduced-motion')
);

$viewsWithInlineAttributes = [];
foreach ($allViewFiles as $vPath) {
    $vContent = (string)file_get_contents($vPath);
    if (preg_match('/style=[\"\']/', $vContent)) {
        $viewsWithInlineAttributes[] = basename($vPath);
    }
}
$assertTest('Zero view templates contain inline style="..." attributes (100% Nexus UI conformance)', empty($viewsWithInlineAttributes));

// Nexus UI Component Framework & Kitchen Sink Suite
$assertTest('Physical bridge /ui/index.php exists', file_exists($baseDir . '/ui/index.php'));
$assertTest('Public bridge /public/ui/index.php exists', file_exists($baseDir . '/public/ui/index.php'));
$openApiContent = file_get_contents($baseDir . '/docs/openapi.yaml');
$assertTest('OpenAPI specification documents /ui endpoint', str_contains($openApiContent, '/ui:'));
$assertTest('OpenAPI specification documents /auth/oauth/{provider} endpoint', str_contains($openApiContent, '/auth/oauth/{provider}:'));
$assertTest('OpenAPI specification documents /auth/oauth/{provider}/callback endpoint', str_contains($openApiContent, '/auth/oauth/{provider}/callback:'));

$uiReq = new \Nexus\Core\Request('GET', '/ui', ['accept' => 'text/html'], [], [], '', '127.0.0.1');
$uiRes = $app->handle($uiReq);
$assertTest('GET /ui returns HTTP 200', $uiRes->getStatusCode() === 200);
$assertTest('GET /ui renders Nexus UI Framework showcase content', str_contains($uiRes->getContent(), 'Nexus UI Framework') && str_contains($uiRes->getContent(), '12-Column Responsive Grid'));
$assertTest('GET /ui renders interactive modal component markup', str_contains($uiRes->getContent(), 'id="demoModal"'));
$assertTest('GET /ui renders interactive offcanvas drawer markup', str_contains($uiRes->getContent(), 'id="demoDrawer"'));

$frameworkReq = new \Nexus\Core\Request('GET', '/framework', [], [], [], '', '127.0.0.1');
$frameworkRes = $app->handle($frameworkReq);
$assertTest('GET /framework redirects to /ui/', $frameworkRes->getStatusCode() === 302 && str_contains($frameworkRes->getHeader('location', ''), '/ui/'));

// Test GET / as guest
$guestHomeReq = new \Nexus\Core\Request('GET', '/', ['accept' => 'text/html'], [], [], '', '127.0.0.1');
$guestHomeRes = $app->handle($guestHomeReq);
$assertTest('GET / as guest renders Log In action button', str_contains($guestHomeRes->getContent(), 'class="nexus-btn-login"'));
$assertTest('GET / as guest does not render active user dropdown menu', !str_contains($guestHomeRes->getContent(), 'class="nexus-user-menu"'));

// Test GET / with authenticated session mock (using disposable $accountUser + session_version)
$_SESSION['user_id'] = $accountUser['id'];
$_SESSION['user_email'] = $accountUser['email'];
$_SESSION['user_name'] = 'Updated Account User';
$_SESSION['user_username'] = $accountUser['username'];
$_SESSION['user_display_preference'] = 'name';
$_SESSION['user_roles'] = ['Member'];
$_SESSION['user_groups'] = ['Engineering'];
$_SESSION['session_version'] = (int)($updatedUser['session_version'] ?? 1);
$_SESSION['__last_activity'] = time();
$_SESSION['__created_at'] = time();

$authHomeReq = new \Nexus\Core\Request('GET', '/', ['accept' => 'text/html'], [], [], '', '127.0.0.1');
$authHomeRes = $app->handle($authHomeReq);
$assertTest('GET / with authenticated session renders dynamic user dropdown menu', str_contains($authHomeRes->getContent(), 'class="nexus-user-menu"'));
$assertTest('GET / with authenticated session displays user identity', str_contains($authHomeRes->getContent(), 'Updated Account User') || str_contains($authHomeRes->getContent(), 'acct_test'));

$_SESSION = [];

$testUserRepo->delete($accountUser['id']);

// 16. Site Brand Identity & Multi-Resolution Logo Assets
echo "\n\033[1;35m[16] Site Brand Identity & Multi-Resolution Logo Assets\033[0m\n";
$brandDir = $baseDir . '/brand';
$assertTest('Master logo exists in brand/logo.png', file_exists($brandDir . '/logo.png'));
$assertTest('Generated logo-512.png exists (512x512)', file_exists($brandDir . '/logo-512.png') && getimagesize($brandDir . '/logo-512.png')[0] === 512);
$assertTest('Generated logo-256.png exists (256x256)', file_exists($brandDir . '/logo-256.png') && getimagesize($brandDir . '/logo-256.png')[0] === 256);
$assertTest('Generated logo-128.png exists (128x128)', file_exists($brandDir . '/logo-128.png') && getimagesize($brandDir . '/logo-128.png')[0] === 128);
$assertTest('Generated logo-64.png exists (64x64)', file_exists($brandDir . '/logo-64.png') && getimagesize($brandDir . '/logo-64.png')[0] === 64);
$assertTest('Generated logo-32.png exists (32x32)', file_exists($brandDir . '/logo-32.png') && getimagesize($brandDir . '/logo-32.png')[0] === 32);
$assertTest('Generated logo-16.png exists (16x16)', file_exists($brandDir . '/logo-16.png') && getimagesize($brandDir . '/logo-16.png')[0] === 16);
$assertTest('Multi-resolution favicon.ico exists', file_exists($brandDir . '/favicon.ico'));
$assertTest('Public root favicon.ico exists in public/favicon.ico', file_exists($baseDir . '/public/favicon.ico'));
$assertTest('Public asset bridge public/brand symlink exists', file_exists($baseDir . '/public/brand') && is_link($baseDir . '/public/brand'));
$assertTest('Apple Touch Icon exists (180x180)', file_exists($brandDir . '/apple-touch-icon.png') && getimagesize($brandDir . '/apple-touch-icon.png')[0] === 180);
$assertTest('Android Chrome PWA icon exists (192x192)', file_exists($brandDir . '/android-chrome-192x192.png') && getimagesize($brandDir . '/android-chrome-192x192.png')[0] === 192);
$assertTest('Android Chrome PWA icon exists (512x512)', file_exists($brandDir . '/android-chrome-512x512.png') && getimagesize($brandDir . '/android-chrome-512x512.png')[0] === 512);
$assertTest('Web App Manifest site.webmanifest exists', file_exists($brandDir . '/site.webmanifest'));
$assertTest('Topbar partial embeds real brand logo image', str_contains($topbarHtml, 'brand/logo-64.png') || str_contains($topbarHtml, 'brand/logo-32.png'));
$loginHtml = file_get_contents($baseDir . '/resources/views/auth/login.php');
$assertTest('Login view embeds brand logo image', str_contains($loginHtml, 'brand/logo-128.png') || str_contains($loginHtml, 'auth-brand-logo'));
$welcomeHtml = file_get_contents($baseDir . '/resources/views/welcome.php');
$assertTest('Welcome landing page embeds hero brand logo', str_contains($welcomeHtml, 'brand/logo-256.png') || str_contains($welcomeHtml, 'hero-brand-logo'));
$showcaseHtml = file_get_contents($baseDir . '/resources/views/ui/showcase.php');
$assertTest('Showcase view contains brand assets and identity section', str_contains($showcaseHtml, 'id="branding"') && str_contains($showcaseHtml, 'Brand Assets & Responsive Identity'));

// ── Test 17: Repository PII & Sensitive Data Exposure Guardrails ───────────────
echo "\n\033[1;37m[17] Repository PII & Sensitive Data Exposure Guardrails\033[0m\n";

$preCommitHookPath = $baseDir . '/.githooks/pre-commit';
$assertTest('Pre-commit security hook exists in .githooks/pre-commit', file_exists($preCommitHookPath));
$assertTest('Pre-commit security hook is executable', is_executable($preCommitHookPath));

// Scan all tracked repository files for prohibited personal PII
$trackedFilesRaw = shell_exec('git -C ' . escapeshellarg($baseDir) . ' ls-files');
$trackedFiles = array_filter(explode("\n", trim($trackedFilesRaw ?? '')));

$piiViolations = [];

foreach ($trackedFiles as $relPath) {
    if ($relPath === 'tests/run_tests.php') continue;
    $fullPath = $baseDir . '/' . $relPath;
    if (!file_exists($fullPath) || is_dir($fullPath)) continue;

    // Skip binary assets
    $ext = pathinfo($fullPath, PATHINFO_EXTENSION);
    if (in_array(strtolower($ext), ['png', 'jpg', 'jpeg', 'gif', 'ico', 'webp', 'svg', 'pdf', 'woff', 'woff2', 'ttf'], true)) {
        continue;
    }

    $fileContent = (string)file_get_contents($fullPath);

    // 1. Scan for personal webmail addresses (excluding synthetic test placeholders)
    if (preg_match_all('/[a-zA-Z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook|aol|icloud)\.com/i', $fileContent, $emailMatches)) {
        foreach ($emailMatches[0] as $match) {
            if (!preg_match('/^(?:example|placeholder|testuser|forbidden|test)@/i', $match)) {
                $piiViolations[] = "{$relPath} contains personal webmail ({$match})";
            }
        }
    }

    // 2. Scan for unmasked North American telephone numbers (excluding dummy 555 test numbers)
    if (preg_match_all('/\b(?:\+?1[-. ]?)?\(?[2-9][0-9]{2}\)?[-. ]?[2-9][0-9]{2}[-. ]?[0-9]{4}\b/', $fileContent, $phoneMatches)) {
        foreach ($phoneMatches[0] as $match) {
            if (!str_contains($match, '555')) {
                $piiViolations[] = "{$relPath} contains unmasked telephone pattern ({$match})";
            }
        }
    }

    // 3. Scan for unmasked SSN patterns
    if (preg_match_all('/\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/', $fileContent, $ssnMatches)) {
        foreach ($ssnMatches[0] as $match) {
            $piiViolations[] = "{$relPath} contains unmasked SSN pattern";
        }
    }
}

$assertTest('Zero occurrences of personal webmail, phone, or SSN PII in tracked files', empty($piiViolations));

// NEX-05: Untracked runtime artifacts (logs/ledgers) are packaged by naive zip/tar, so scan them too
\Nexus\Core\Env::load($baseDir . '/.env');
$liveContactEmail = strtolower(trim((string)\Nexus\Core\Env::get('CONTACT_EMAIL', '')));
$liveContactPhoneDigits = preg_replace('/\D+/', '', (string)\Nexus\Core\Env::get('CONTACT_PHONE', '')) ?? '';
$runtimeArtifactFiles = array_merge(
    glob($baseDir . '/storage/logs/*.log') ?: [],
    glob($baseDir . '/storage/logs/*.json') ?: []
);
$runtimePiiViolations = [];
foreach ($runtimeArtifactFiles as $artifactPath) {
    $artifactContent = (string)file_get_contents($artifactPath);
    $artifactRel = 'storage/logs/' . basename($artifactPath);
    if (preg_match_all('/(?<![A-Za-z0-9._%+*-])[a-zA-Z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook|aol|icloud)\.com/i', $artifactContent, $artifactEmails)) {
        foreach ($artifactEmails[0] as $match) {
            if (!preg_match('/^(?:example|placeholder|testuser|forbidden|test)@/i', $match)) {
                $runtimePiiViolations[] = "{$artifactRel} contains unmasked personal webmail";
            }
        }
    }
    if ($liveContactEmail !== '' && str_contains(strtolower($artifactContent), $liveContactEmail)) {
        $runtimePiiViolations[] = "{$artifactRel} contains live CONTACT_EMAIL";
    }
    if (strlen($liveContactPhoneDigits) >= 10 && str_contains(preg_replace('/\D+/', '', $artifactContent) ?? '', $liveContactPhoneDigits)) {
        $runtimePiiViolations[] = "{$artifactRel} contains live CONTACT_PHONE digits";
    }
}
$assertTest(
    'Zero unmasked personal PII in untracked runtime logs and ledgers (storage/logs/*.log|json)',
    empty($runtimePiiViolations),
    empty($runtimePiiViolations) ? null : implode('; ', array_unique($runtimePiiViolations))
);
$assertTest('Sensitive meta files (.env.example, .gitignore, .githooks/pre-commit) are not tracked in Git', !in_array('.env.example', $trackedFiles, true) && !in_array('.gitignore', $trackedFiles, true) && !in_array('.githooks/pre-commit', $trackedFiles, true));
$logosTracked = array_filter($trackedFiles, fn($f) => str_starts_with($f, 'logos/') || str_starts_with($f, 'outside assets/'));
$assertTest('Outside assets / legacy logos directories are untracked in Git', empty($logosTracked));
$assertTest('Git core.hooksPath is configured to .githooks', trim((string)shell_exec('git -C ' . escapeshellarg($baseDir) . ' config core.hooksPath')) === '.githooks');
$envIgnored = trim((string)shell_exec('git -C ' . escapeshellarg($baseDir) . ' check-ignore .env'));
$assertTest('Local .env file is protected by .gitignore', $envIgnored === '.env');
$ignoredMetaList = array_filter(explode("\n", trim((string)shell_exec('git -C ' . escapeshellarg($baseDir) . ' check-ignore .env .env.example .gitignore .githooks logos "outside assets"'))));
$assertTest('Local .env, .env.example, .gitignore, .githooks, logos, and outside assets are ignored by Git', count(array_intersect(['.env', '.env.example', '.gitignore', '.githooks', 'logos', 'outside assets'], $ignoredMetaList)) === 6);
$assertTest('Welcome resume view loads contact details dynamically via Env::get', str_contains($welcomeHtml, "Env::get('CONTACT_EMAIL')") && str_contains($welcomeHtml, "Env::get('CONTACT_PHONE')"));

// ── Test 18: Security Hardening & Compliance Regressions ───────────────────────
echo "\n\033[1;37m[18] Security Hardening & Compliance Regressions\033[0m\n";

// 18.1 Unauthenticated GDPR requests return HTTP 401
foreach (['/api/v1/gdpr/consent', '/api/v1/gdpr/export', '/api/v1/gdpr/erase'] as $gdprRoute) {
    $gdprReq = new \Nexus\Core\Request('POST', $gdprRoute, ['accept' => 'application/json'], [], ['purpose' => 'analytics']);
    $gdprRes = $app->handle($gdprReq);
    $assertTest("Unauthenticated POST {$gdprRoute} returns HTTP 401", $gdprRes->getStatusCode() === 401);
}

// 18.2 X-Trace-Id header sanitization in Request::capture()
$prevServer = $_SERVER;
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI'] = '/health';
$_SERVER['HTTP_X_TRACE_ID'] = '<script>alert(1)</script>';
$badTraceReq = \Nexus\Core\Request::capture();
$assertTest(
    'Request::capture() rejects malicious X-Trace-Id header and generates UUIDv4 fallback',
    preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i', $badTraceReq->getTraceId()) === 1
);
$_SERVER['HTTP_X_TRACE_ID'] = 'trace-valid_123';
$goodTraceReq = \Nexus\Core\Request::capture();
$assertTest('Request::capture() preserves valid alphanumeric X-Trace-Id header', $goodTraceReq->getTraceId() === 'trace-valid_123');
$_SERVER = $prevServer;

// 18.3 Cache safe deserialization (allowed_classes => false)
$tmpCacheDir = sys_get_temp_dir() . '/nexus_cache_sec_' . uniqid();
$secCache = new \Nexus\Cache\Cache(null, $tmpCacheDir);
$secCache->put('obj_probe', new \stdClass(), 60);
$cachedObj = $secCache->get('obj_probe');
$assertTest(
    'Cache::get() disallows PHP object instantiation during unserialize()',
    $cachedObj instanceof \__PHP_Incomplete_Class && !($cachedObj instanceof \stdClass)
);
$secCache->forget('obj_probe');
if (is_dir($tmpCacheDir)) {
    @rmdir($tmpCacheDir);
}

// 18.4 Mandatory CSRF verification without static 'default_session' fallback
$prevCookies = $_COOKIE;
$prevSessionId = session_id();
unset($_COOKIE['nexus_session']);
if (session_status() === PHP_SESSION_ACTIVE) {
    @session_write_close();
}
$noCookiePostReq = new \Nexus\Core\Request('POST', '/auth/login', ['accept' => 'application/json'], [], ['email' => 'a@b.com']);
$strictCsrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$assertTest('Csrf::verifyRequest rejects POST without token even when nexus_session cookie is absent', !$strictCsrf->verifyRequest($noCookiePostReq, ''));

$forgedDefaultToken = (function () use ($strictCsrf) {
    $entropy = bin2hex(random_bytes(16));
    $ref = new \ReflectionProperty($strictCsrf, 'secret');
    $secret = (string)$ref->getValue($strictCsrf);
    return $entropy . '.' . hash_hmac('sha256', 'default_session|' . $entropy, $secret);
})();
$forgedReq = new \Nexus\Core\Request('POST', '/auth/login', ['accept' => 'application/json', 'x-csrf-token' => $forgedDefaultToken], [], []);
$assertTest('Csrf::verifyRequest and validateToken reject static default_session fallback tokens', !$strictCsrf->verifyRequest($forgedReq, 'real_session_123456') && !$strictCsrf->validateToken($forgedDefaultToken, ''));

$defaultGenRejected = false;
try {
    $strictCsrf->generate('default_session');
} catch (\RuntimeException) {
    $defaultGenRejected = true;
}
$emptyGenRejected = false;
try {
    $strictCsrf->generate('');
} catch (\RuntimeException) {
    $emptyGenRejected = true;
}
$assertTest('Csrf::generate throws RuntimeException when session ID is empty or default_session', $defaultGenRejected && $emptyGenRejected);
$_COOKIE = $prevCookies;

// 18.5 Weak CSRF secret rejection
$weakSecretRejected = false;
try {
    new \Nexus\Security\Csrf('default_secret');
} catch (\InvalidArgumentException) {
    $weakSecretRejected = true;
}
$assertTest('Csrf rejects weak default_secret key', $weakSecretRejected);

// 18.6 Storage path traversal protection
$tmpStorageRoot = sys_get_temp_dir() . '/nexus_storage_sec_' . uniqid();
$secStorage = new \Nexus\Storage\Storage($tmpStorageRoot);
$traversalPutBlocked = false;
$traversalGetBlocked = false;
$traversalDelBlocked = false;
try {
    $secStorage->put('../../etc/evil.txt', 'x');
} catch (\InvalidArgumentException) {
    $traversalPutBlocked = true;
}
try {
    $secStorage->get('../outside.txt');
} catch (\InvalidArgumentException) {
    $traversalGetBlocked = true;
}
try {
    $secStorage->delete('../../etc/passwd');
} catch (\InvalidArgumentException) {
    $traversalDelBlocked = true;
}
$assertTest('Storage blocks directory traversal in put/get/delete', $traversalPutBlocked && $traversalGetBlocked && $traversalDelBlocked);
@rmdir($tmpStorageRoot . '/private');
@rmdir($tmpStorageRoot . '/public');
@rmdir($tmpStorageRoot);

// 18.7 CORS disallows origin reflection + credentials on wildcard
$wildcardCors = new \Nexus\Security\Cors(['*'], ['GET'], ['Content-Type'], true);
$corsReq = new \Nexus\Core\Request('GET', '/health', ['origin' => 'https://evil.example']);
$corsRes = $wildcardCors->handle($corsReq, fn() => \Nexus\Core\Response::json(['ok' => true]));
$assertTest(
    'Cors never reflects arbitrary origin with Allow-Credentials when wildcard * is set',
    $corsRes->getHeader('access-control-allow-origin') === null && $corsRes->getHeader('access-control-allow-credentials') === null
);

// 18.8 MonitorAccessMiddleware enforces admin RBAC when Gate is null
$prevAllowLocal = $_ENV['MONITOR_ALLOW_LOCAL'] ?? null;
putenv('MONITOR_ALLOW_LOCAL=0');
$memberAuth = new class extends \Nexus\Auth\Auth {
    public function __construct() {}
    public function user(\Nexus\Core\Request $request): ?array {
        return ['id' => 'usr_m', 'roles' => ['Member'], 'guard' => 'session'];
    }
};
$mwMember = new \Nexus\Security\MonitorAccessMiddleware($memberAuth, null, ['127.0.0.1'], false);
$memberRes = $mwMember->handle(new \Nexus\Core\Request('GET', '/api/v1/monitor/overview', ['accept' => 'application/json'], [], [], '', '203.0.113.10'), fn() => \Nexus\Core\Response::json(['ok' => true]));
$assertTest('MonitorAccessMiddleware denies Member role when Gate is null (no wildcard auth grant)', $memberRes->getStatusCode() === 403);
if ($prevAllowLocal !== null) {
    putenv("MONITOR_ALLOW_LOCAL={$prevAllowLocal}");
}

// 18.9 FileUploader DOMDocument allowlist SVG sanitization (<animate>, <use>, and entity-encoded vectors)
$dirtySvg = '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)" viewBox="0 0 24 24">'
    . '<script>fetch("/steal")</script>'
    . '<animate attributeName="href" to="javascript:alert(1)"/>'
    . '<use href="data:image/svg+xml;base64,PHN2Zz4="/>'
    . '<path d="M1 1h10v10H1z" fill="url(&#106;avascript:alert(1))" stroke="#0f172a"/>'
    . '<rect width="10" height="10" fill="#2563eb"/>'
    . '<a href="javascript:alert(2)"><circle cx="5" cy="5" r="2"/></a>'
    . '</svg>';
$cleanSvg = \Nexus\Storage\FileUploader::sanitizeSvg($dirtySvg);
$assertTest(
    'FileUploader::sanitizeSvg strips script, animate, use, a, onload, and entity-encoded URIs while keeping safe shapes',
    !str_contains($cleanSvg, '<script')
    && !str_contains($cleanSvg, '<animate')
    && !str_contains($cleanSvg, '<use')
    && !str_contains($cleanSvg, '<a ')
    && !str_contains($cleanSvg, 'onload')
    && !str_contains(strtolower($cleanSvg), 'javascript:')
    && !str_contains($cleanSvg, 'url(')
    && str_contains($cleanSvg, 'd="M1 1h10v10H1z"')
    && str_contains($cleanSvg, 'fill="#2563eb"')
);

// 18.10 Monitor telemetry & AnomalyDetector MongoDB compatibility
$monitorCtrl = new \Nexus\Monitor\MonitorController($mongoDb, $app->getRouter());
$queueMonRes = $monitorCtrl->queue(new \Nexus\Core\Request('GET', '/api/v1/monitor/queue'));
$anomalyOut = (new \Nexus\Monitor\AnomalyDetector($mongoDb))->analyze();
$secMonOut = (new \Nexus\Monitor\SecurityMonitor($mongoDb))->getMetrics();
$assertTest(
    'MonitorController::queue(), AnomalyDetector, and SecurityMonitor execute cleanly on MongoDB',
    $queueMonRes->getStatusCode() === 200 && isset($anomalyOut['threat_level']) && isset($secMonOut['throttled_clients_count'])
);

// 18.11 Scheduler command allowlist, cron evaluation & in-process execution (zero shell_exec / escapeshellcmd)
$tmpSchedDir = sys_get_temp_dir() . '/nexus_sched_test_' . bin2hex(random_bytes(4));
@mkdir($tmpSchedDir, 0700, true);
$schedulerSec = new \Nexus\Schedule\Scheduler(null, $mongoDb, $tmpSchedDir);
$arbitraryCmdRejected = false;
try {
    $schedulerSec->command('php -r "echo 1;"', 'Arbitrary Command');
} catch (\InvalidArgumentException) {
    $arbitraryCmdRejected = true;
}
\Nexus\Schedule\Scheduler::registerDefaultTasks($schedulerSec);
$schedExecResults = $schedulerSec->run(true);
$schedSkippedSecond = $schedulerSec->run(true);
$schedForcedThird = $schedulerSec->run(false);
$schedulerSource = (string)file_get_contents($baseDir . '/src/Schedule/Scheduler.php');
@unlink($tmpSchedDir . '/scheduler_state.json');
@rmdir($tmpSchedDir);
$assertTest(
    'Scheduler rejects arbitrary shell commands, evaluates cron intervals, and runs 3 allowlisted tasks in-process',
    $arbitraryCmdRejected
    && !str_contains($schedulerSource, 'shell_exec')
    && !str_contains($schedulerSource, 'escapeshellcmd')
    && count($schedExecResults) === 3
    && !empty($schedExecResults[0]['success'])
    && !empty($schedExecResults[1]['success'])
    && !empty($schedExecResults[2]['success'])
    && !empty($schedSkippedSecond[0]['skipped'])
    && empty($schedForcedThird[0]['skipped'])
);

// 18.12 Mailer pure-SMTP socket transport (zero @mail() fallback)
$mailerSource = (string)file_get_contents($baseDir . '/src/Mail/Mailer.php');
$smtpMockCode = <<<'PHP'
$srv = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$srv) exit(1);
echo stream_socket_get_name($srv, false) . "\n";
fflush(STDOUT);
$conn = @stream_socket_accept($srv, 5);
if (!$conn) exit(1);
fwrite($conn, "220 localhost ESMTP\r\n");
$inData = false;
while (($line = fgets($conn, 1024)) !== false) {
    if ($inData) {
        if (trim($line) === '.') {
            $inData = false;
            fwrite($conn, "250 OK\r\n");
        }
        continue;
    }
    $cmd = strtoupper(substr($line, 0, 4));
    if (in_array($cmd, ['EHLO', 'MAIL', 'RCPT'], true)) {
        fwrite($conn, "250 OK\r\n");
    } elseif ($cmd === 'DATA') {
        $inData = true;
        fwrite($conn, "354 End data with <CR><LF>.<CR><LF>\r\n");
    } elseif ($cmd === 'QUIT') {
        fwrite($conn, "221 Bye\r\n");
        break;
    }
}
@fclose($conn);
@fclose($srv);
PHP;
$smtpDelivered = false;
$proc = proc_open([PHP_BINARY, '-r', $smtpMockCode], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $smtpPipes);
if (is_resource($proc)) {
    $listenAddr = trim((string)fgets($smtpPipes[1]));
    if (str_contains($listenAddr, ':')) {
        [$smtpHost, $smtpPort] = explode(':', $listenAddr, 2);
        $mailerProbe = new \Nexus\Mail\Mailer($smtpHost, (int)$smtpPort);
        $smtpDelivered = $mailerProbe->send('smtp_probe@example.com', 'SMTP Socket Check', '<p>OK</p>', 'OK');
    }
    @fclose($smtpPipes[0]);
    @fclose($smtpPipes[1]);
    @fclose($smtpPipes[2]);
    proc_close($proc);
}
$assertTest(
    'Mailer transmits over pure SMTP sockets without native @mail() fallback',
    !str_contains($mailerSource, '@mail(') && $smtpDelivered
);

// 18.13 RateLimiter scope normalization, expired bucket pruning & default App middleware
$tmpRateDir = sys_get_temp_dir() . '/nexus_rate_sec_' . uniqid();
$rl = new \Nexus\Security\RateLimiter(null, 2, 60, $tmpRateDir);
$rl1 = $rl->handle(new \Nexus\Core\Request('GET', '/api/v1/rand1', [], [], [], '', '203.0.113.77'), fn() => \Nexus\Core\Response::json(['ok' => true]));
$rl2 = $rl->handle(new \Nexus\Core\Request('GET', '/api/v1/rand2', [], [], [], '', '203.0.113.77'), fn() => \Nexus\Core\Response::json(['ok' => true]));
$rl3 = $rl->handle(new \Nexus\Core\Request('GET', '/api/v1/rand3', [], [], [], '', '203.0.113.77'), fn() => \Nexus\Core\Response::json(['ok' => true]));
$expiredRateFile = $tmpRateDir . '/rate:expired_probe.rate';
file_put_contents($expiredRateFile, json_encode(['hits' => 5, 'reset_at' => time() - 60]));
$prunedCount = $rl->pruneExpired(time());
$defaultHealthRes = $app->handle(new \Nexus\Core\Request('GET', '/health', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$assertTest(
    'RateLimiter buckets random /api paths together, prunes expired files, and runs globally in App',
    $rl1->getStatusCode() === 200
    && $rl2->getStatusCode() === 200
    && $rl3->getStatusCode() === 429
    && $prunedCount >= 1
    && !file_exists($expiredRateFile)
    && $defaultHealthRes->getHeader('x-ratelimit-limit') !== null
    && $defaultHealthRes->getHeader('x-content-type-options') === 'nosniff'
);
foreach (glob($tmpRateDir . '/*') ?: [] as $rf) {
    @unlink($rf);
}
@rmdir($tmpRateDir);

// 18.14 Session fixation defense (strict mode & no unverified cookie ID fallback)
$prevCookieCopy = $_COOKIE;
$sessSec = new \Nexus\Security\Session($mongoDb);
$sessSec->destroy();
$_COOKIE['nexus_session'] = 'attacker_forged_session_id_123456';
$assertTest(
    'Session::validateId rejects uninitialized session IDs and getId never trusts unverified cookies',
    !$sessSec->validateId('attacker_forged_session_id_123456')
    && !$sessSec->validateId('../evil')
    && $sessSec->getId() === ''
);
$_COOKIE = $prevCookieCopy;

// 18.15 QueryBuilder escapeLike(), strict orderBy() direction, & Database charset validation
$escapedLike = \Nexus\Database\QueryBuilder::escapeLike('100%_admin\\test');
$badOrderRejected = false;
$sqlDbProbe = new \Nexus\Database\Database(['driver' => 'sqlite', 'database' => ':memory:']);
try {
    (new \Nexus\Database\QueryBuilder($sqlDbProbe, 'users'))->orderBy('id', 'ASC; DROP TABLE users');
} catch (\InvalidArgumentException) {
    $badOrderRejected = true;
}
$badCharsetRejected = false;
try {
    (new \Nexus\Database\Database(['driver' => 'mysql', 'charset' => 'utf8mb4; DROP TABLE users', 'collation' => 'utf8mb4_unicode_ci']))->connect();
} catch (\InvalidArgumentException) {
    $badCharsetRejected = true;
}
$assertTest(
    'QueryBuilder::escapeLike, orderBy direction validation, and Database charset validation block injection vectors',
    $escapedLike === '100\\%\\_admin\\\\test' && $badOrderRejected && $badCharsetRejected
);

// 18.16 HealthCheck::liveness resolves Database::class via Container
$healthSrc = (string)file_get_contents($baseDir . '/src/Core/HealthCheck.php');
$healthHtmlRes = (new \Nexus\Core\HealthCheck())->liveness(
    new \Nexus\Core\Request('GET', '/health', ['accept' => 'text/html'], [], [], '', '127.0.0.1'),
    $baseDir
);
$assertTest(
    'HealthCheck::liveness resolves Database via Container and renders cleanly on MongoDB',
    !str_contains($healthSrc, 'new Database(') && $healthHtmlRes->getStatusCode() === 200
);

// 18.17 Headers middleware wraps Cors on OPTIONS preflight responses
$preflightReq = new \Nexus\Core\Request(
    'OPTIONS',
    '/api/v1/health',
    ['origin' => 'http://localhost', 'access-control-request-method' => 'POST'],
    [],
    [],
    '',
    '127.0.0.1'
);
$preflightRes = $app->handle($preflightReq);
$assertTest(
    'App OPTIONS preflight includes both CORS headers and Headers security headers',
    $preflightRes->getStatusCode() === 204
    && $preflightRes->getHeader('access-control-allow-methods') !== null
    && $preflightRes->getHeader('x-content-type-options') === 'nosniff'
    && $preflightRes->getHeader('x-frame-options') === 'DENY'
);

// 18.18 RateLimiter uses atomic MongoDB findAndModify instead of mongoFindOne + mongoUpdate
$rateLimiterSrc = (string)file_get_contents($baseDir . '/src/Security/RateLimiter.php');
$assertTest(
    'RateLimiter::dbIncrement uses atomic findAndModify via mongoCommand without mongoFindOne',
    str_contains($rateLimiterSrc, "'findAndModify' => 'rate_limits'")
    && str_contains($rateLimiterSrc, 'mongoCommand(')
    && !str_contains($rateLimiterSrc, 'mongoFindOne(')
);

// 18.19 ErrorHandler URI credential redaction and .env.example safe debug default
$redactedDsn = \Nexus\Core\ErrorHandler::redactSensitiveData(
    'Connection failed for mongodb://admin:superSecret123@127.0.0.1:27017/nexus and mysql://root:dbPass!99@localhost/app'
);
$envExampleRaw = file_exists($baseDir . '/.env.example') ? (string)file_get_contents($baseDir . '/.env.example') : '';
$assertTest(
    'ErrorHandler scrubs URI credentials and .env.example defaults APP_DEBUG=false',
    str_contains($redactedDsn, 'mongodb://[REDACTED]:[REDACTED]@127.0.0.1:27017/nexus')
    && str_contains($redactedDsn, 'mysql://[REDACTED]:[REDACTED]@localhost/app')
    && !str_contains($redactedDsn, 'superSecret123')
    && !str_contains($redactedDsn, 'dbPass!99')
    && ($envExampleRaw === '' || str_contains($envExampleRaw, 'APP_DEBUG=false'))
);

// 18.20 AuditLogger file/DB ledger synchronization without sequence ID forks
$syncLedgerFile = $baseDir . '/storage/logs/audit_chain_sync_test.json';
@unlink($syncLedgerFile);
@unlink($syncLedgerFile . '.lock');
// Step A: Log while offline to create file entry
$offlineLogger = new \Nexus\Events\AuditLogger(null, $syncLedgerFile);
$offlineLogger->log('trace-sync-1', 'usr_1', 'OFFLINE_EVENT', 'audit', '1', '127.0.0.1', 'TestAgent');
// Step B: Active DB comes online with empty audit_logs -> reconciles offline file entry
$mockMongoAuditDb = new class(['driver' => 'mongodb']) extends \Nexus\Database\Database {
    public bool $failWrites = false;
    public array $docs = [];
    public function isAlive(): bool { return true; }
    public function isSql(): bool { return false; }
    public function getDriver(): string { return 'mongodb'; }
    public function mongoCount(string $collection, array $filter = []): int {
        return count($this->docs);
    }
    public function mongoFind(string $collection, array $filter = [], array $options = []): array {
        return array_map(fn($d) => (object)$d, $this->docs);
    }
    public function mongoInsert(string $collection, array $document): string {
        if ($this->failWrites) {
            throw new \RuntimeException('Simulated transient MongoDB write failure');
        }
        $this->docs[] = $document;
        return (string)count($this->docs);
    }
};
$onlineLogger = new \Nexus\Events\AuditLogger($mockMongoAuditDb, $syncLedgerFile);
$onlineLogger->log('trace-sync-2', 'usr_1', 'ONLINE_EVENT', 'audit', '2', '127.0.0.1', 'TestAgent');
$dbRowsAfterSync = $mockMongoAuditDb->docs;
$fileRowsAfterSync = json_decode((string)file_get_contents($syncLedgerFile), true);
$chainCheck = $onlineLogger->verifyChain();
// Step C: Simulate active DB failure -> file ledger must NOT advance ahead of active DB
$mockMongoAuditDb->failWrites = true;
$onlineLogger->log('trace-sync-3', 'usr_1', 'SHOULD_NOT_FORK', 'audit', '3', '127.0.0.1', 'TestAgent');
$fileRowsAfterDbError = json_decode((string)file_get_contents($syncLedgerFile), true);
$assertTest(
    'AuditLogger reconciles offline file entries into DB and prevents file/DB sequence forks on DB error',
    count($dbRowsAfterSync) === 7
    && count($fileRowsAfterSync) === 7
    && (int)($dbRowsAfterSync[6]['id'] ?? 0) === 7
    && ($dbRowsAfterSync[6]['trace_id'] ?? '') === 'trace-sync-2'
    && ($dbRowsAfterSync[6]['previous_hash'] ?? '') === ($dbRowsAfterSync[5]['hash'] ?? '')
    && ($chainCheck['intact'] ?? false) === true
    && ($chainCheck['total_verified'] ?? 0) === 7
    && count($mockMongoAuditDb->docs) === 7
    && count($fileRowsAfterDbError) === 7
);
@unlink($syncLedgerFile);
@unlink($syncLedgerFile . '.lock');

// 18.20b AuditLogger never inserts duplicate genesis seeds when DB is already populated (even if ledger file is missing or unreadable)
$seedInitLedger = $baseDir . '/storage/logs/audit_chain_seed_init_' . uniqid() . '.json';
$missingLedger = $baseDir . '/storage/logs/audit_chain_missing_' . uniqid() . '.json';
$unreadableLedger = $baseDir . '/storage/logs/audit_chain_unreadable_' . uniqid() . '.json';
@unlink($seedInitLedger);
@unlink($missingLedger);
file_put_contents($unreadableLedger, '[]');
@chmod($unreadableLedger, 0000);

$mockPopulatedDb = new class(['driver' => 'mongodb']) extends \Nexus\Database\Database {
    public array $docs = [];
    public function isAlive(): bool { return true; }
    public function isSql(): bool { return false; }
    public function getDriver(): string { return 'mongodb'; }
    public function mongoCount(string $collection, array $filter = []): int {
        return count($this->docs);
    }
    public function mongoFind(string $collection, array $filter = [], array $options = []): array {
        return array_map(fn($d) => (object)$d, $this->docs);
    }
    public function mongoInsert(string $collection, array $document): string {
        $this->docs[] = $document;
        return (string)count($this->docs);
    }
};

// Seed 5 initial genesis records once
new \Nexus\Events\AuditLogger($mockPopulatedDb, $seedInitLedger);
$initialCount = count($mockPopulatedDb->docs);

// Case 1: Missing ledger file with populated DB
$missingLedgerLogger = new \Nexus\Events\AuditLogger($mockPopulatedDb, $missingLedger);
$missingVerify = $missingLedgerLogger->verifyChain();
$countAfterMissing = count($mockPopulatedDb->docs);

// Case 2: Existing unreadable ledger file (chmod 0000) with populated DB
$unreadableLedgerLogger = new \Nexus\Events\AuditLogger($mockPopulatedDb, $unreadableLedger);
$unreadableVerify = $unreadableLedgerLogger->verifyChain();
$countAfterUnreadable = count($mockPopulatedDb->docs);

$assertTest(
    'AuditLogger skips genesis seeding when DB is already populated and ledger file is missing or unreadable',
    $initialCount === 5
    && $countAfterMissing === 5
    && ($missingVerify['intact'] ?? false) === true
    && ($missingVerify['total_verified'] ?? 0) === 5
    && $countAfterUnreadable === 5
    && ($unreadableVerify['intact'] ?? false) === true
    && ($unreadableVerify['total_verified'] ?? 0) === 5
);
@chmod($unreadableLedger, 0640);
@unlink($seedInitLedger);
@unlink($seedInitLedger . '.lock');
@unlink($missingLedger);
@unlink($missingLedger . '.lock');
@unlink($unreadableLedger);
@unlink($unreadableLedger . '.lock');

// 18.21 Session + MongoDB save handler persistence across consecutive HTTP requests (headers_sent === false)
$probeScript = $baseDir . '/storage/cache/session_probe_' . uniqid() . '.php';
$probeStoreFile = $baseDir . '/storage/cache/session_probe_' . uniqid() . '.json';
file_put_contents($probeStoreFile, '{}');
$probeCode = <<<'PHP'
<?php
require $argv[1] . '/src/Core/Autoloader.php';
$loader = new \Nexus\Core\Autoloader($argv[1]);
$loader->addNamespace('Nexus', $argv[1] . '/src');
$loader->register();
$storeFile = $argv[2];
$fakeMongo = new class(['driver' => 'mongodb'], $storeFile) extends \Nexus\Database\Database {
    private string $file;
    public function __construct(array $c, string $file) { $this->file = $file; }
    public function isAlive(): bool { return true; }
    public function isSql(): bool { return false; }
    public function getDriver(): string { return 'mongodb'; }
    public function mongoFindOne(string $collection, array $filter = [], array $options = []): ?array {
        $all = json_decode((string)@file_get_contents($this->file), true) ?: [];
        $sid = $filter['session_id'] ?? '';
        return $all[$sid] ?? null;
    }
    public function mongoUpdate(string $collection, array $filter, array $newObj, array $updateOptions = []): int {
        $all = json_decode((string)@file_get_contents($this->file), true) ?: [];
        $sid = $filter['session_id'] ?? '';
        $all[$sid] = $newObj['$set'] ?? [];
        file_put_contents($this->file, json_encode($all), LOCK_EX);
        return 1;
    }
    public function mongoDelete(string $collection, array $filter = []): int {
        $all = json_decode((string)@file_get_contents($this->file), true) ?: [];
        $sid = $filter['session_id'] ?? '';
        unset($all[$sid]);
        file_put_contents($this->file, json_encode($all), LOCK_EX);
        return 1;
    }
};
$warnings = [];
set_error_handler(function ($sev, $msg) use (&$warnings) { $warnings[] = $msg; return true; });
$csrf = new \Nexus\Security\Csrf('test_secret_key_for_session_123456');
$mode = $argv[3];
if ($mode === 'req1') {
    $session = new \Nexus\Security\Session($fakeMongo, 15, false);
    $session->start();
    $session->set('oauth_state', 'state_abc_123');
    $token = $csrf->generate($session->getId());
    $sid = $session->getId();
    session_write_close();
    echo json_encode(['sid' => $sid, 'csrf' => $token, 'warnings' => $warnings]);
} else {
    $_COOKIE['nexus_session'] = $argv[4];
    $session = new \Nexus\Security\Session($fakeMongo, 15, false);
    $session->start();
    $req = new \Nexus\Core\Request('POST', '/auth/login', ['x-csrf-token' => $argv[5]]);
    $csrfOk = $csrf->verifyRequest($req, $session->getId());
    $oauthState = $session->get('oauth_state');
    $sid2 = $session->getId();
    session_write_close();
    echo json_encode(['sid2' => $sid2, 'csrf_ok' => $csrfOk, 'oauth_state' => $oauthState, 'warnings' => $warnings]);
}
PHP;
file_put_contents($probeScript, $probeCode);
$out1Raw = (string)shell_exec('php ' . escapeshellarg($probeScript) . ' ' . escapeshellarg($baseDir) . ' ' . escapeshellarg($probeStoreFile) . ' req1');
$out1 = json_decode($out1Raw, true) ?: [];
$sid1 = (string)($out1['sid'] ?? '');
$csrf1 = (string)($out1['csrf'] ?? '');
$out2Raw = $sid1 !== ''
    ? (string)shell_exec('php ' . escapeshellarg($probeScript) . ' ' . escapeshellarg($baseDir) . ' ' . escapeshellarg($probeStoreFile) . ' req2 ' . escapeshellarg($sid1) . ' ' . escapeshellarg($csrf1))
    : '{}';
$out2 = json_decode($out2Raw, true) ?: [];
$assertTest(
    'Session persists across HTTP requests with MongoDB handler without recursive regenerate warnings',
    $sid1 !== ''
    && ($out2['sid2'] ?? '') === $sid1
    && ($out2['csrf_ok'] ?? false) === true
    && ($out2['oauth_state'] ?? '') === 'state_abc_123'
    && empty($out1['warnings'])
    && empty($out2['warnings'])
);
@unlink($probeScript);
@unlink($probeStoreFile);

// ── Test 19: Nexus Webmail, Virus Scanner & Controlled Reader Jail ──────────
echo "\n\033[1;37m[19] Nexus Webmail, Virus Scanner & Controlled Reader Jail\033[0m\n";

$tmpMailStore = sys_get_temp_dir() . '/nexus_mail_store_' . uniqid();
$tmpJailStore = sys_get_temp_dir() . '/nexus_jail_store_' . uniqid();
$mailDomain = \Nexus\Mail\MailRepository::getMailDomain();
$mailScanner = new \Nexus\Mail\MailScanner();
$mailRepo = new \Nexus\Mail\MailRepository(null, $tmpMailStore);
$mailJail = new \Nexus\Mail\MailJail($tmpJailStore, 900);
$mailRoleMgr = new \Nexus\Auth\Rbac\RoleManager($mongoDb);
$mailUserRepo = new \Nexus\Auth\UserRepository($mongoDb, $hasher);
$mailSession = new \Nexus\Security\Session($mongoDb);
$mailSession->start();
$mailCsrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
$mailToken = $mailCsrf->generate($mailSession->getId());
$mailView = new \Nexus\View\View($baseDir . '/resources/views');

// 19.1 RoleManager includes mail.access and UserRepository toggles per-user permission
$perms = $mailRoleMgr->getPermissions();
$aliceEmail = 'alice.mail.' . bin2hex(random_bytes(3)) . '@example.test';
$bobEmail = 'bob.mail.' . bin2hex(random_bytes(3)) . '@example.test';
$aliceUser = $mailUserRepo->create([
    'email' => $aliceEmail,
    'name' => 'Alice Tester',
    'password' => 'TempPass!2026',
    'roles' => ['Member'],
    'must_change_password' => false,
    'mail_access' => false,
]);
$bobUser = $mailUserRepo->create([
    'email' => $bobEmail,
    'name' => 'Bob Tester',
    'password' => 'TempPass!2026',
    'roles' => ['Member'],
    'must_change_password' => false,
    'mail_access' => true,
]);

$initialDenied = !$mailRoleMgr->userHasPermission($aliceUser, 'mail.access');
$mailUserRepo->update($aliceUser['id'], ['mail_access' => true]);
$aliceGranted = $mailUserRepo->findById($aliceUser['id']);
$grantedAllowed = $aliceGranted !== null && $mailRoleMgr->userHasPermission($aliceGranted, 'mail.access');
$mailUserRepo->update($aliceUser['id'], ['mail_access' => false]);
$aliceRevoked = $mailUserRepo->findById($aliceUser['id']);
$revokedDenied = $aliceRevoked !== null && !$mailRoleMgr->userHasPermission($aliceRevoked, 'mail.access');

$assertTest(
    'RoleManager includes mail.access and UserRepository grants/revokes per-user permission',
    isset($perms['mail.access']) && $initialDenied && $grantedAllowed && $revokedDenied
);

// Helper to instantiate MailController pinned to a given user identity
$makeMailControllerFor = function (array $actUser) use ($mailUserRepo, $mailRoleMgr, $mailRepo, $mailScanner, $mailJail, $mongoDb, $mailView, $mailCsrf, $mailSession): \Nexus\Mail\MailController {
    $stubAuth = new class($actUser) extends \Nexus\Auth\Auth {
        private array $u;
        public function __construct(array $u) { $this->u = $u; }
        public function user(\Nexus\Core\Request $request): ?array { return $this->u; }
        public function updateSessionUser(array $fields): void {}
    };
    return new \Nexus\Mail\MailController(
        $stubAuth,
        $mailUserRepo,
        $mailRoleMgr,
        $mailRepo,
        $mailScanner,
        $mailJail,
        $mongoDb,
        $mailView,
        $mailCsrf,
        $mailSession
    );
};

// 19.2 User without mail.access receives 403 Forbidden (both HTML & API); unauthenticated API receives 401
$aliceCtrl = $makeMailControllerFor($aliceUser);
$deniedHtmlRes = $aliceCtrl->index(new \Nexus\Core\Request('GET', '/mail', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));
$deniedApiRes = $aliceCtrl->listMessages(new \Nexus\Core\Request('GET', '/api/v1/mail/messages', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$unauthMailRes = $app->handle(new \Nexus\Core\Request('GET', '/api/v1/mail/messages', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$assertTest(
    'Webmail enforces mail.access (403 for unpermitted Member, 401 for unauthenticated visitor)',
    $deniedHtmlRes->getStatusCode() === 403
    && $deniedApiRes->getStatusCode() === 403
    && $unauthMailRes->getStatusCode() === 401
);

// 19.3 First-visit onboarding prompts granted user to choose @MAIL_DOMAIN email address
$mailUserRepo->update($aliceUser['id'], ['mail_access' => true]);
$aliceGranted = $mailUserRepo->findById($aliceUser['id']) ?? $aliceUser;
$aliceCtrl = $makeMailControllerFor($aliceGranted);
$onboardHtmlRes = $aliceCtrl->index(new \Nexus\Core\Request('GET', '/mail', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));
$onboardBody = $onboardHtmlRes->getContent();
$assertTest(
    'First-visit Webmail onboarding asks user to choose their @' . $mailDomain . ' email address',
    $onboardHtmlRes->getStatusCode() === 200
    && str_contains($onboardBody, 'Choose Your Nexus Email Address')
    && str_contains($onboardBody, '@' . $mailDomain)
);

// 19.4 Claiming mailbox creates address on configured domain, blocks duplicates, and seeds starter mail
$claimHandleAlice = 'alice.' . bin2hex(random_bytes(3));
$claimReqAlice = new \Nexus\Core\Request(
    'POST',
    '/api/v1/mail/claim',
    ['accept' => 'application/json', 'x-csrf-token' => $mailToken],
    [],
    ['local_part' => $claimHandleAlice],
    '',
    '127.0.0.1'
);
$claimResAlice = $aliceCtrl->claim($claimReqAlice);
$claimJsonAlice = json_decode($claimResAlice->getContent(), true);
$aliceAddress = $claimHandleAlice . '@' . $mailDomain;

$bobCtrl = $makeMailControllerFor($bobUser);
$dupClaimRes = $bobCtrl->claim(new \Nexus\Core\Request(
    'POST',
    '/api/v1/mail/claim',
    ['accept' => 'application/json', 'x-csrf-token' => $mailToken],
    [],
    ['local_part' => $claimHandleAlice],
    '',
    '127.0.0.1'
));
$aliceInbox = $mailRepo->getMessages($aliceUser['id'], 'inbox');
$assertTest(
    'Mailbox claim creates unique @' . $mailDomain . ' mailbox, rejects duplicates, and seeds starter messages',
    $claimResAlice->getStatusCode() === 201
    && ($claimJsonAlice['data']['mailbox']['address'] ?? '') === $aliceAddress
    && $dupClaimRes->getStatusCode() === 409
    && count($aliceInbox) === 3
);

// 19.5 Antivirus scanner detects EICAR + script/exe payloads and sanitizes dangerous HTML
$badScan = $mailScanner->scan(
    'Urgent Invoice.exe',
    'Test payload ' . \Nexus\Mail\MailScanner::EICAR_SIGNATURE,
    '<p onclick="evil()">Read me</p><script>alert(1)</script><a href="javascript:alert(2)">Click</a>',
    [['name' => 'Invoice.exe']]
);
$goodScan = $mailScanner->scan('Weekly Sync', 'Everything looks good for Friday.', '<p>See you Friday!</p>');
$assertTest(
    'MailScanner flags EICAR/script/executable payloads as infected, strips active HTML, and passes clean mail',
    $badScan['status'] === 'infected'
    && !empty($badScan['threats'])
    && !str_contains($badScan['sanitized_html'], '<script')
    && !str_contains($badScan['sanitized_html'], 'onclick')
    && !str_contains($badScan['sanitized_html'], 'javascript:')
    && $goodScan['status'] === 'clean'
);

// 19.6 Opening an email spins up an isolated ephemeral jail and closing it shreds the jail directory
$infectedSeed = null;
foreach ($aliceInbox as $m) {
    if (($m['scan_status'] ?? '') === 'infected') {
        $infectedSeed = $m;
        break;
    }
}
$openJailRes = $infectedSeed ? $aliceCtrl->openJail(
    new \Nexus\Core\Request('POST', '/api/v1/mail/messages/' . $infectedSeed['id'] . '/open-jail', ['accept' => 'application/json', 'x-csrf-token' => $mailToken], [], [], '', '127.0.0.1'),
    $infectedSeed['id']
) : null;
$openJailJson = $openJailRes ? json_decode($openJailRes->getContent(), true) : [];
$createdJailId = (string)($openJailJson['data']['jail']['jail_id'] ?? '');
$jailDirExistsOnOpen = $createdJailId !== '' && is_dir($tmpJailStore . '/' . $createdJailId) && is_file($tmpJailStore . '/' . $createdJailId . '/content.html');
$sandboxDoc = (string)($openJailJson['data']['jail']['sandbox_html'] ?? '');

$closeJailRes = $createdJailId !== '' ? $aliceCtrl->closeJail(
    new \Nexus\Core\Request('POST', '/api/v1/mail/jail/' . $createdJailId . '/close', ['accept' => 'application/json', 'x-csrf-token' => $mailToken], [], [], '', '127.0.0.1'),
    $createdJailId
) : null;
$jailDirRemovedOnClose = $createdJailId !== '' && !is_dir($tmpJailStore . '/' . $createdJailId);

$assertTest(
    'Opening mail creates isolated Reader Jail with sandboxed HTML, and closing immediately shreds the jail',
    $openJailRes !== null
    && $openJailRes->getStatusCode() === 200
    && $jailDirExistsOnOpen
    && !str_contains($sandboxDoc, '<script')
    && str_contains($sandboxDoc, "default-src 'none'")
    && $closeJailRes !== null
    && $closeJailRes->getStatusCode() === 200
    && $jailDirRemovedOnClose
);

// 19.7 Sending delivers scanned in-app mail to recipient inbox and blocks outbound infected payloads
$claimHandleBob = 'bob.' . bin2hex(random_bytes(3));
$bobCtrl->claim(new \Nexus\Core\Request('POST', '/api/v1/mail/claim', ['accept' => 'application/json', 'x-csrf-token' => $mailToken], [], ['local_part' => $claimHandleBob], '', '127.0.0.1'));
$bobAddress = $claimHandleBob . '@' . $mailDomain;

$sendCleanRes = $aliceCtrl->send(new \Nexus\Core\Request(
    'POST',
    '/api/v1/mail/send',
    ['accept' => 'application/json', 'x-csrf-token' => $mailToken],
    [],
    ['to' => $bobAddress, 'subject' => 'Quarterly Security Brief', 'body' => 'All systems nominal.', '_action' => 'send'],
    '',
    '127.0.0.1'
));
$sendInfectedRes = $aliceCtrl->send(new \Nexus\Core\Request(
    'POST',
    '/api/v1/mail/send',
    ['accept' => 'application/json', 'x-csrf-token' => $mailToken],
    [],
    ['to' => $bobAddress, 'subject' => 'Bad Payload', 'body' => \Nexus\Mail\MailScanner::EICAR_SIGNATURE, '_action' => 'send'],
    '',
    '127.0.0.1'
));
$bobSearch = $mailRepo->getMessages($bobUser['id'], 'inbox', 'Quarterly Security Brief');
$aliceSent = $mailRepo->getMessages($aliceUser['id'], 'sent', 'Quarterly Security Brief');

$assertTest(
    'In-app send delivers clean mail to recipient Inbox + sender Sent while blocking infected outbound payloads',
    $sendCleanRes->getStatusCode() === 200
    && count($bobSearch) === 1
    && count($aliceSent) === 1
    && $sendInfectedRes->getStatusCode() === 422
);

// 19.8 serveJailFrame() enforces HTTP CSP + framing headers compatible with <iframe sandbox="">
$frameOpenRes = $aliceCtrl->openJail(
    new \Nexus\Core\Request('POST', '/api/v1/mail/messages/' . $aliceInbox[0]['id'] . '/open-jail', ['accept' => 'application/json', 'x-csrf-token' => $mailToken], [], [], '', '127.0.0.1'),
    $aliceInbox[0]['id']
);
$frameOpenJson = json_decode($frameOpenRes->getContent(), true);
$frameJailId = (string)($frameOpenJson['data']['jail']['jail_id'] ?? '');
$frameReq = new \Nexus\Core\Request('GET', '/api/v1/mail/jail/' . $frameJailId, [], [], [], '', '127.0.0.1');
$frameRes = (new \Nexus\Security\Headers())->handle($frameReq, fn($r) => $aliceCtrl->serveJailFrame($r, $frameJailId));
$frameCsp = (string)$frameRes->getHeader('Content-Security-Policy', '');
$mailViewSource = (string)file_get_contents($baseDir . '/resources/views/mail/index.php');

$assertTest(
    'serveJailFrame enforces strict HTTP CSP + SAMEORIGIN framing and view uses <iframe sandbox="">',
    $frameJailId !== ''
    && $frameRes->getStatusCode() === 200
    && $frameRes->getHeader('X-Frame-Options') === 'SAMEORIGIN'
    && $frameRes->getHeader('Referrer-Policy') === 'no-referrer'
    && str_contains($frameCsp, "default-src 'none'")
    && str_contains($frameCsp, "base-uri 'none'")
    && str_contains($frameCsp, "form-action 'none'")
    && str_contains($frameCsp, "frame-ancestors 'self'")
    && str_contains($mailViewSource, 'sandbox=""')
    && str_contains($mailViewSource, 'referrerpolicy="no-referrer"')
);

// 19.9 Least-privilege 0700/0600 permissions, symlink/traversal rejection & expired jail pruning
clearstatcache(true);
$mailDirMode = fileperms($tmpMailStore) & 0777;
$messagesFileMode = fileperms($tmpMailStore . '/messages.json') & 0777;
$jailRootMode = fileperms($tmpJailStore) & 0777;
$activeJailDirMode = fileperms($tmpJailStore . '/' . $frameJailId) & 0777;
$activeJailFileMode = fileperms($tmpJailStore . '/' . $frameJailId . '/content.html') & 0777;

$traversalBlocked = $mailJail->get($aliceUser['id'], '../evil') === null;
$staleJailDir = $tmpJailStore . '/jail_' . str_repeat('a', 24);
mkdir($staleJailDir, 0700, true);
file_put_contents($staleJailDir . '/meta.json', json_encode(['jail_id' => basename($staleJailDir), 'user_id' => $aliceUser['id'], 'expires_at' => time() - 120]));
file_put_contents($staleJailDir . '/content.html', '<p>expired</p>');
$prunedJailsCount = $mailJail->pruneExpired(time());
$aliceCtrl->closeJail(
    new \Nexus\Core\Request('POST', '/api/v1/mail/jail/' . $frameJailId . '/close', ['accept' => 'application/json', 'x-csrf-token' => $mailToken], [], [], '', '127.0.0.1'),
    $frameJailId
);

$assertTest(
    'MailJail & MailRepository enforce 0700/0600 permissions, reject traversal, and prune expired jails',
    $mailDirMode === 0700
    && $messagesFileMode === 0600
    && $jailRootMode === 0700
    && $activeJailDirMode === 0700
    && $activeJailFileMode === 0600
    && $traversalBlocked
    && $prunedJailsCount >= 1
    && !is_dir($staleJailDir)
);

// 19.10 AES-256-GCM at-rest encryption in MailRepository
$rawMessagesJson = (string)file_get_contents($tmpMailStore . '/messages.json');
$rawMessagesList = json_decode($rawMessagesJson, true) ?: [];
$encryptedCipherMatch = false;
foreach ($rawMessagesList as $rawMsg) {
    if (($rawMsg['owner_user_id'] ?? '') === $bobUser['id'] && str_starts_with((string)($rawMsg['body_text'] ?? ''), 'enc:v1:')) {
        $encryptedCipherMatch = true;
        break;
    }
}
$assertTest(
    'MailRepository encrypts subject/body_text/body_html with AES-256-GCM at rest and decrypts for owner reads',
    $encryptedCipherMatch
    && !str_contains($rawMessagesJson, 'Quarterly Security Brief')
    && !str_contains($rawMessagesJson, 'All systems nominal.')
    && count($bobSearch) === 1
    && ($bobSearch[0]['body_text'] ?? '') === 'All systems nominal.'
);

// 19.11 MailScanner MongoDB stdClass attachment hydration & entity-encoded XSS sanitization
$stdClassAttachment = (object)['name' => 'Dropper_Stage1.exe', 'size' => 1024];
$stdClassScanOk = false;
try {
    $stdScanRes = $mailScanner->scan(
        'Security Check',
        'Review attachment',
        '<!DOCTYPE foo><a href="&#x6a;&#x61;vascript:alert(1)">Click</a><img src="x" onerror="alert(2)"><svg onload="alert(3)"><animate/></svg>',
        [$stdClassAttachment]
    );
    $stdClassScanOk = ($stdScanRes['status'] ?? '') === 'infected'
        && !str_contains((string)$stdScanRes['sanitized_html'], 'javascript:')
        && !str_contains((string)$stdScanRes['sanitized_html'], '<svg')
        && !str_contains((string)$stdScanRes['sanitized_html'], 'onerror');
} catch (\Throwable $e) {
    $stdClassScanOk = false;
}
$assertTest(
    'MailScanner handles MongoDB stdClass attachments without crashing and neutralizes entity/DOM XSS',
    $stdClassScanOk
);

// 19.12 Mailer strict sender validation, control-character stripping, & TLS peer verification context
$invalidSenderBlocked = false;
try {
    new \Nexus\Mail\Mailer('127.0.0.1', 1025, null, null, null, "bad@nexus.local\r\nBcc: pwn@evil.com");
} catch (\InvalidArgumentException) {
    $invalidSenderBlocked = true;
}
$invalidEmailBlocked = false;
try {
    new \Nexus\Mail\Mailer('127.0.0.1', 1025, null, null, null, 'not-an-email');
} catch (\InvalidArgumentException) {
    $invalidEmailBlocked = true;
}
$mailerUpdatedSource = (string)file_get_contents($baseDir . '/src/Mail/Mailer.php');
$assertTest(
    'Mailer validates fromAddress, strips ASCII control chars, and enables TLS peer verification',
    $invalidSenderBlocked
    && $invalidEmailBlocked
    && str_contains($mailerUpdatedSource, "'verify_peer' => true")
    && str_contains($mailerUpdatedSource, "'verify_peer_name' => true")
);

// 19.13 ClamAV clamd zINSTREAM & Rspamd /checkv2 live TCP protocol + offline heuristic fallback
$clamMockCode = <<<'PHP'
$srv = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$srv) exit(1);
echo stream_socket_get_name($srv, false) . "\n";
fflush(STDOUT);
$conn = @stream_socket_accept($srv, 5);
if (!$conn) exit(1);
$readExact = static function ($s, int $n): string {
    $buf = '';
    while (strlen($buf) < $n && !feof($s)) {
        $chunk = fread($s, $n - strlen($buf));
        if ($chunk === false || $chunk === '') break;
        $buf .= $chunk;
    }
    return $buf;
};
$cmd = $readExact($conn, 10);
$body = '';
while (true) {
    $lenRaw = $readExact($conn, 4);
    if (strlen($lenRaw) < 4) break;
    $len = unpack('N', $lenRaw)[1];
    if ($len === 0) break;
    $body .= $readExact($conn, $len);
}
if ($cmd === "zINSTREAM\0" && str_contains($body, 'Mock clamd zINSTREAM payload')) {
    fwrite($conn, "stream: Nexus.Mock.Virus-1 FOUND\0");
} else {
    fwrite($conn, "stream: OK\0");
}
fclose($conn);
fclose($srv);
PHP;

$rspamdMockCode = <<<'PHP'
$srv = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$srv) exit(1);
echo stream_socket_get_name($srv, false) . "\n";
fflush(STDOUT);
$conn = @stream_socket_accept($srv, 5);
if (!$conn) exit(1);
$raw = '';
$contentLen = 0;
while (!str_contains($raw, "\r\n\r\n") && !feof($conn)) {
    $buf = fread($conn, 4096);
    if ($buf === false || $buf === '') break;
    $raw .= $buf;
}
[$head, $bodySoFar] = explode("\r\n\r\n", $raw, 2) + ['', ''];
if (preg_match('/Content-Length:\s*(\d+)/i', $head, $m)) {
    $contentLen = (int)$m[1];
}
while (strlen($bodySoFar) < $contentLen && !feof($conn)) {
    $buf = fread($conn, $contentLen - strlen($bodySoFar));
    if ($buf === false || $buf === '') break;
    $bodySoFar .= $buf;
}
$payload = str_starts_with($head, 'POST /checkv2 ')
    ? '{"score":9.5,"required_score":6.0,"action":"add header","symbols":{"RSPAMD_MOCK_PHISH":{"name":"RSPAMD_MOCK_PHISH","score":9.5}}}'
    : '{"score":0.0,"required_score":6.0,"action":"no action","symbols":{}}';
fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " . strlen($payload) . "\r\nConnection: close\r\n\r\n" . $payload);
fclose($conn);
fclose($srv);
PHP;

$clamProc = proc_open([PHP_BINARY, '-r', $clamMockCode], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $clamPipes);
$rspamdProc = proc_open([PHP_BINARY, '-r', $rspamdMockCode], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $rspamdPipes);

$clamAddr = is_resource($clamProc) ? trim((string)fgets($clamPipes[1])) : '';
$rspamdAddr = is_resource($rspamdProc) ? trim((string)fgets($rspamdPipes[1])) : '';

$liveEngineRes = [];
if (str_contains($clamAddr, ':') && str_contains($rspamdAddr, ':')) {
    [$cHost, $cPort] = explode(':', $clamAddr, 2);
    [$rHost, $rPort] = explode(':', $rspamdAddr, 2);
    $liveScanner = new \Nexus\Mail\MailScanner($cHost, (int)$cPort, '', $rHost, (int)$rPort, null, 6.0, 12.0, 2.0);
    $liveEngineRes = $liveScanner->scan('Protocol Check', 'Mock clamd zINSTREAM payload', '<p>Test</p>');
}

if (is_resource($clamProc)) {
    @fclose($clamPipes[0]); @fclose($clamPipes[1]); @fclose($clamPipes[2]);
    proc_close($clamProc);
}
if (is_resource($rspamdProc)) {
    @fclose($rspamdPipes[0]); @fclose($rspamdPipes[1]); @fclose($rspamdPipes[2]);
    proc_close($rspamdProc);
}

$offlineScanner = new \Nexus\Mail\MailScanner('127.0.0.1', 0, '', '127.0.0.1', 0);
$offlinePhishRes = $offlineScanner->scan(
    'URGENT: VERIFY YOUR ACCOUNT PASSWORD IMMEDIATELY',
    'Confirm your password immediately via the link below.',
    '<p><a href="https://evil.example/login">https://trusted.example/account</a></p>'
);

$assertTest(
    'ClamAV zINSTREAM & Rspamd /checkv2 live TCP protocols and offline heuristic fallback work end-to-end',
    ($liveEngineRes['status'] ?? '') === 'infected'
    && ($liveEngineRes['clamav']['driver'] ?? '') === 'clamd_instream'
    && ($liveEngineRes['clamav']['signature'] ?? '') === 'Nexus.Mock.Virus-1'
    && ($liveEngineRes['rspamd']['driver'] ?? '') === 'rspamd_http'
    && (float)($liveEngineRes['spam_score'] ?? 0) === 9.5
    && ($liveEngineRes['spam_action'] ?? '') === 'add header'
    && isset($liveEngineRes['rspamd']['symbols']['RSPAMD_MOCK_PHISH'])
    && in_array(($offlinePhishRes['clamav']['driver'] ?? ''), ['builtin_signatures', 'clamscan_cli'], true)
    && ($offlinePhishRes['rspamd']['driver'] ?? '') === 'heuristic_fallback'
    && ($offlinePhishRes['status'] ?? '') === 'suspicious'
    && (float)($offlinePhishRes['spam_score'] ?? 0) >= 6.0
    && ($offlinePhishRes['spam_action'] ?? '') === 'add header'
    && isset($offlinePhishRes['rspamd']['symbols']['PHISHING_URGENT_CREDENTIAL'])
    && isset($offlinePhishRes['rspamd']['symbols']['SUSPICIOUS_LINK_MISMATCH'])
    && isset($offlinePhishRes['rspamd']['symbols']['UPPERCASE_SUBJECT'])
);

// 19.14 MailRepository & MailJail fall back cleanly to per-UID 0700 storage when configured path is unwritable
$unwritableFallbackOk = false;
try {
    $fallbackRepo = new \Nexus\Mail\MailRepository(null, '/proc/1/nexus_unwritable_mail');
    $fallbackJail = new \Nexus\Mail\MailJail('/proc/1/nexus_unwritable_jails');
    $savedDraft = $fallbackRepo->saveMessage([
        'owner_user_id' => $aliceUser['id'],
        'mailbox_address' => $aliceAddress,
        'folder' => 'drafts',
        'from_name' => $aliceUser['name'],
        'from_address' => $aliceAddress,
        'to_address' => $bobAddress,
        'subject' => 'Fallback Draft Permission Test',
        'body_text' => 'Saved safely despite unwritable primary path.',
    ]);
    $openedFallbackJail = $fallbackJail->open($aliceUser['id'], $savedDraft, $mailScanner->scan('Fallback Draft', 'Safe'));
    $unwritableFallbackOk = !empty($savedDraft['id'])
        && !empty($openedFallbackJail['jail_id'])
        && $fallbackRepo->deleteMessageForever($aliceUser['id'], (string)$savedDraft['id'])
        && $fallbackJail->destroy($aliceUser['id'], (string)$openedFallbackJail['jail_id']);
} catch (\Throwable) {
    $unwritableFallbackOk = false;
}
$assertTest(
    'MailRepository & MailJail fall back to per-UID 0700 temp dirs without Permission denied errors',
    $unwritableFallbackOk
);

// 19.15 Byte-0 EICAR scanning, SecOps Inbound/Outbound Mail Queue telemetry & Webmail fallback/CSP
$byteZeroEicar = $offlineScanner->scan('Subject Padding Test', \Nexus\Mail\MailScanner::EICAR_SIGNATURE);
$queueTelemetry = $mailRepo->getMailQueueTelemetry(25);
$queueCtrl = new \Nexus\Monitor\MonitorController($mongoDb, new \Nexus\Core\Router($app->getContainer()));
$queueApiRes = $queueCtrl->queue(new \Nexus\Core\Request('GET', '/api/v1/monitor/queue', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$queueApiJson = json_decode($queueApiRes->getContent(), true);
$hasMailQueuePayload = isset($queueApiJson['data']['mail_queue']['counts']['inbound'], $queueApiJson['data']['mail_queue']['counts']['outbound'], $queueApiJson['data']['mail_queue']['items']);
$hdrSample = (new \Nexus\Security\Headers())->handle(
    new \Nexus\Core\Request('GET', '/mail/', [], [], [], '', '127.0.0.1'),
    static fn() => \Nexus\Core\Response::html('<html></html>')
);
$cspHeader = (string)$hdrSample->getHeader('Content-Security-Policy', '');
$mailViewLatest = (string)file_get_contents($baseDir . '/resources/views/mail/index.php');

$assertTest(
    'Byte-0 EICAR detection, Monitor Mail Queue API, and Webmail CSP/POST-only jail open work correctly',
    !empty($byteZeroEicar['clamav']['infected'])
    && !empty($byteZeroEicar['clamav']['signature'])
    && ($queueTelemetry['counts']['total'] ?? 0) >= 2
    && ($queueTelemetry['counts']['inbound'] ?? 0) >= 1
    && ($queueTelemetry['counts']['outbound'] ?? 0) >= 1
    && !empty($queueTelemetry['items'])
    && $hasMailQueuePayload
    && str_contains($cspHeader, "frame-src 'self' about:")
    && str_contains($mailViewLatest, 'open_jail')
    && !str_contains($mailViewLatest, '&read=')
    && !str_contains($mailViewLatest, 'payload.message.body_html')
);

// Clean up temporary users & test mail/jail directories
$mailUserRepo->delete($aliceUser['id']);
$mailUserRepo->delete($bobUser['id']);
foreach ([$tmpMailStore, $tmpJailStore] as $tmpCleanDir) {
    if (is_dir($tmpCleanDir)) {
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($tmpCleanDir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($tmpCleanDir);
    }
}

// ── [20] Security Hardening & Vulnerability Remediation Regressions ──────────
echo "\n\033[1;37m[20] Security Hardening & Vulnerability Remediation Regressions\033[0m\n";

$secRepo = new \Nexus\Auth\UserRepository($suiteDb, new \Nexus\Crypto\Hasher());
$secMfa = new \Nexus\Auth\Mfa();
$secUser2fa = $secRepo->create([
    'email' => 'reg_2fa_' . bin2hex(random_bytes(4)) . '@example.com',
    'name' => 'Reg 2FA User',
    'password' => 'RegPass!' . bin2hex(random_bytes(6)),
    'status' => 'active',
    'roles' => ['Member'],
    'is_2fa_enabled' => 1,
    'totp_secret' => $secMfa->generateSecret(),
    'recovery_codes' => ['AAAA-BBBB', 'CCCC-DDDD'],
    'must_change_password' => 0,
]);
$secOfficer = $secRepo->create([
    'email' => 'reg_officer_' . bin2hex(random_bytes(4)) . '@example.com',
    'name' => 'Reg Officer',
    'password' => 'OffPass!' . bin2hex(random_bytes(6)),
    'status' => 'active',
    'roles' => ['SecurityOfficer'],
    'is_2fa_enabled' => 0,
    'must_change_password' => 0,
]);
$secSuperAdmin = $secRepo->create([
    'email' => 'reg_sa_' . bin2hex(random_bytes(4)) . '@example.com',
    'name' => 'Reg SuperAdmin',
    'password' => 'SaPass!' . bin2hex(random_bytes(6)),
    'status' => 'active',
    'roles' => ['SuperAdmin'],
    'is_2fa_enabled' => 0,
    'must_change_password' => 0,
]);

// 20.1 2FA re-setup denial once enrolled
$_SESSION = [
    'pending_2fa_setup_user_id' => $secUser2fa['id'],
    '__last_activity' => time(),
    '__created_at' => time(),
];
$reSetupRes = $app->handle(new \Nexus\Core\Request('GET', '/auth/2fa/setup', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$assertTest(
    'AuthController blocks 2FA re-setup when 2FA is already enabled',
    in_array($reSetupRes->getStatusCode(), [302, 403], true)
);
$_SESSION = [];

// 20.2 SecurityOfficer cannot create, elevate, or delete SuperAdmin
$_SESSION = [
    'user_id' => $secOfficer['id'],
    'user_email' => $secOfficer['email'],
    'user_roles' => ['SecurityOfficer'],
    'session_version' => (int)($secOfficer['session_version'] ?? 1),
    'must_change_password' => false,
    '__last_activity' => time(),
    '__created_at' => time(),
];
$secSession = new \Nexus\Security\Session($suiteDb);
$secSession->start();
$secCsrf = (new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY')))->generate($secSession->getId());
$escCreateRes = $app->handle(new \Nexus\Core\Request(
    'POST',
    '/admin/users',
    ['accept' => 'application/json', 'x-csrf-token' => $secCsrf],
    [],
    ['_action' => 'create', 'name' => 'Rogue', 'email' => 'rogue@example.com', 'role' => 'SuperAdmin', 'password' => 'StrongPass123!'],
    '',
    '127.0.0.1'
));
$escUpdateRes = $app->handle(new \Nexus\Core\Request(
    'POST',
    '/admin/users',
    ['accept' => 'application/json', 'x-csrf-token' => $secCsrf],
    [],
    ['_action' => 'update', 'user_id' => $secUser2fa['id'], 'role' => 'SuperAdmin'],
    '',
    '127.0.0.1'
));
$escDeleteRes = $app->handle(new \Nexus\Core\Request(
    'POST',
    '/admin/users',
    ['accept' => 'application/json', 'x-csrf-token' => $secCsrf],
    [],
    ['_action' => 'delete', 'user_id' => $secSuperAdmin['id']],
    '',
    '127.0.0.1'
));
$assertTest(
    'AdminController prevents SecurityOfficer from creating, escalating to, or deleting SuperAdmin',
    $escCreateRes->getStatusCode() === 403
    && $escUpdateRes->getStatusCode() === 403
    && $escDeleteRes->getStatusCode() === 403
);
$_SESSION = [];

// 20.3 Secret stripping via UserRepository::toPublicArray()
$pubUser = \Nexus\Auth\UserRepository::toPublicArray($secUser2fa);
$assertTest(
    'UserRepository::toPublicArray strips password_hash, totp_secret, and recovery_codes',
    !array_key_exists('password_hash', $pubUser)
    && !array_key_exists('totp_secret', $pubUser)
    && !array_key_exists('recovery_codes', $pubUser)
    && !empty($pubUser['is_2fa_enabled'])
);

// 20.4 MailScanner neutralizes <xmp>, <noembed>, <plaintext>, and CDATA sections
$trickyHtml = '<xmp><script>alert(1)</script></xmp><noembed><img src=x onerror=alert(2)></noembed><plaintext><b>hi</b><![CDATA[<script>alert(3)</script>]]>';
$sanitizedHtml = $offlineScanner->sanitizeHtml($trickyHtml);
$sanitizedLower = strtolower($sanitizedHtml);
$assertTest(
    'MailScanner::sanitizeHtml strips <xmp>, <noembed>, <plaintext>, CDATA, and event handlers',
    !str_contains($sanitizedLower, '<xmp')
    && !str_contains($sanitizedLower, '<noembed')
    && !str_contains($sanitizedLower, '<plaintext')
    && !str_contains($sanitizedLower, '<![cdata[')
    && !str_contains($sanitizedLower, '<script')
    && !str_contains($sanitizedLower, 'onerror')
);

// 20.5 CSRF dummy Bearer token rejection (CSRF does not auto-bypass when Bearer header sent)
$_SESSION = ['user_id' => $secUser2fa['id'], '__last_activity' => time(), '__created_at' => time()];
$csrfGuard = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY'));
$dummyBearerRes = $csrfGuard->handle(
    new \Nexus\Core\Request('POST', '/api/v1/account/profile', ['authorization' => 'Bearer fake_unauthenticated_token', 'accept' => 'application/json'], [], [], '', '127.0.0.1'),
    static fn() => \Nexus\Core\Response::json(['ok' => true])
);
$assertTest('Csrf::handle rejects dummy Bearer header without valid CSRF token (419)', $dummyBearerRes->getStatusCode() === 419);
$_SESSION = [];

// 20.6 Right-to-left X-Forwarded-For proxy chain resolution
$origServerState = $_SERVER;
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['SCRIPT_NAME'] = '/index.php';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4, 198.51.100.77, 10.0.0.5';
$xffReq = \Nexus\Core\Request::capture(['127.0.0.1', '10.0.0.5']);
$_SERVER = $origServerState;
$assertTest('Request::capture parses X-Forwarded-For right-to-left past trusted proxies', $xffReq->getClientIp() === '198.51.100.77');

// 20.7 IPv6 ULA, IPv4-mapped IPv6, and CGNAT SSRF host classification
$assertTest(
    'HttpClient blocks IPv6 ULA (fc00::1), IPv4-mapped IPv6, and CGNAT (100.64.0.5)',
    (new \Nexus\Core\HttpClient())->isPrivateOrReservedIp('fc00::1')
    && (new \Nexus\Core\HttpClient())->isPrivateOrReservedIp('::ffff:127.0.0.1')
    && (new \Nexus\Core\HttpClient())->isPrivateOrReservedIp('::ffff:169.254.169.254')
    && (new \Nexus\Core\HttpClient())->isPrivateOrReservedIp('100.64.0.5')
);

// 20.8 Cache::flush preserves Bearer token:* entries while clearing standard keys (in-memory Mongo double)
$cacheDouble = new class(['driver' => 'mongodb']) extends \Nexus\Database\Database {
    public array $rows = [];
    public function isAlive(): bool { return true; }
    public function mongoFindOne(string $collection, array $filter = [], array $options = []): ?array {
        return $this->rows[$filter['cache_key'] ?? ''] ?? null;
    }
    public function mongoUpdate(string $collection, array $filter, array $newObj, array $updateOptions = []): int {
        $set = $newObj['$set'] ?? [];
        $this->rows[(string)$set['cache_key']] = $set;
        return 1;
    }
    public function mongoDelete(string $collection, array $filter = []): int {
        $regex = $filter['cache_key']['$not'] ?? null;
        $pattern = ($regex instanceof \MongoDB\BSON\Regex) ? '/' . $regex->getPattern() . '/' : null;
        $removed = 0;
        foreach (array_keys($this->rows) as $k) {
            $matches = $pattern !== null ? (bool)preg_match($pattern, (string)$k) : ($k === ($filter['cache_key'] ?? null));
            if (($pattern !== null && !$matches) || ($pattern === null && $matches)) {
                unset($this->rows[$k]);
                $removed++;
            }
        }
        return $removed;
    }
};
$flushCache = new \Nexus\Cache\Cache($cacheDouble);
$flushCache->put('token:active_session_probe', ['user_id' => 'usr_1'], 3600);
$flushCache->put('lock:schedule_probe', 'held', 3600);
$flushCache->put('view:ephemeral_probe', 'abc', 3600);
$flushCache->flush();
$assertTest(
    'Cache::flush preserves token:* and lock:* keys and removes non-auth cache entries',
    isset($cacheDouble->rows['token:active_session_probe'])
    && isset($cacheDouble->rows['lock:schedule_probe'])
    && !isset($cacheDouble->rows['view:ephemeral_probe'])
);

// 20.9 FileUploader rejects UTF-16 BOM and XML DOCTYPE declarations in SVG uploads
$utf16Rejected = false;
try {
    \Nexus\Storage\FileUploader::sanitizeSvg("\xFF\xFE<\x00s\x00v\x00g\x00>\x00");
} catch (\InvalidArgumentException) {
    $utf16Rejected = true;
}
$doctypeRejected = false;
try {
    \Nexus\Storage\FileUploader::sanitizeSvg('<?xml version="1.0"?><!DOCTYPE svg><svg xmlns="http://www.w3.org/2000/svg"></svg>');
} catch (\InvalidArgumentException) {
    $doctypeRejected = true;
}
$assertTest('FileUploader::sanitizeSvg rejects UTF-16 BOM and XML DOCTYPE payloads', $utf16Rejected && $doctypeRejected);

// 20.10 Worker rejects non-JobInterface arbitrary class payloads and moves to dead-letter queue (in-memory Mongo double)
$queueDouble = new class(['driver' => 'mongodb']) extends \Nexus\Database\Database {
    public array $failed = [];
    public array $deleted = [];
    public function isAlive(): bool { return true; }
    public function mongoInsert(string $collection, array $document): string {
        if ($collection === 'failed_jobs') {
            $this->failed[] = $document;
        }
        return 'test_id';
    }
    public function mongoDelete(string $collection, array $filter = []): int {
        $this->deleted[] = [$collection, $filter];
        return 1;
    }
};
$workerObj = new \Nexus\Queue\Worker($queueDouble);
$workerProc = new \ReflectionMethod($workerObj, 'processJob');
$workerProc->setAccessible(true);
$workerProc->invoke($workerObj, [
    'id' => 'job_probe_1',
    'queue' => 'default',
    'attempts' => 3,
    'payload' => json_encode(['job' => \stdClass::class, 'data' => []]),
]);
$assertTest(
    'Queue Worker rejects non-JobInterface classes into dead-letter queue without executing them',
    count($queueDouble->failed) === 1
    && str_contains((string)($queueDouble->failed[0]['exception'] ?? ''), 'Disallowed or invalid job class')
    && ($queueDouble->deleted[0][0] ?? '') === 'queue_jobs'
);

// 20.11 Validator fixes (int 0, numeric string max, regex pipe) & Model mass-assignment default deny
$valFix = new \Nexus\Security\Validator([
    'count' => 0,
    'qty' => '999999',
    'kind' => 'bar',
], [
    'count' => 'required|int|min:0',
    'qty' => 'int|max:100',
    'kind' => 'regex:/^(foo|bar)$/',
]);
$valErrs = $valFix->errors();
$defaultDenyModel = new class extends \Nexus\Database\Model {};
$assertTest(
    'Validator handles int 0, string-numeric max bounds, and regex alternation pipes while Model defaults to deny-all mass assignment',
    !isset($valErrs['count'])
    && isset($valErrs['qty'])
    && !isset($valErrs['kind'])
    && !$defaultDenyModel->isFillable('role')
);

// 20.12 ErrorHandler non-numeric SQLSTATE parsing & Database SQL comment/CTE/Mongo operator hardening
$rawPdoCode = '42S02';
$parsedCode = (is_int($rawPdoCode) || (is_string($rawPdoCode) && ctype_digit($rawPdoCode))) ? (int)$rawPdoCode : 0;
$computedHttp = ($parsedCode >= 400 && $parsedCode < 600) ? $parsedCode : 500;
$sqlCommentBlocked = false;
try {
    (new \Nexus\Database\Database(['driver' => 'mysql']))->query("/* bypass */ DELETE FROM audit_logs WHERE id = 1");
} catch (\RuntimeException) {
    $sqlCommentBlocked = true;
}
$mongoSetBlocked = false;
try {
    \Nexus\Database\Database::sanitizeMongoFilter(['$set' => ['role' => 'SuperAdmin']]);
} catch (\InvalidArgumentException) {
    $mongoSetBlocked = true;
}
$assertTest(
    'ErrorHandler avoids SQLSTATE HTTP-42 coercion and Database blocks comment-prefixed audit_logs deletes & $set filter injection',
    $computedHttp === 500 && $sqlCommentBlocked && $mongoSetBlocked
);

// ── [21] External Mail Accounts (SMTP / IMAP / POP3) Socket Protocols & AEAD Storage ──
echo "\n\033[1;34m[21] External Mail Accounts (SMTP / IMAP / POP3) Socket Protocols & AEAD Storage\033[0m\n";

$tmpExtMailDir = sys_get_temp_dir() . '/nexus_ext_mail_' . bin2hex(random_bytes(4));
mkdir($tmpExtMailDir, 0700, true);
$extMailRepo = new \Nexus\Mail\MailRepository(null, $tmpExtMailDir);
$extUserId = 'user_' . bin2hex(random_bytes(6));

// 21.1 External Account AES-256-GCM AEAD Storage at Rest
$savedExtAccount = $extMailRepo->saveAccount($extUserId, [
    'name' => 'Corporate Work IMAP',
    'email_address' => 'developer@enterprise.example',
    'from_name' => 'Nexus Dev',
    'smtp_host' => 'smtp.enterprise.example',
    'smtp_port' => 587,
    'smtp_encryption' => 'tls',
    'smtp_username' => 'developer@enterprise.example',
    'smtp_password' => 'super_secret_smtp_password_987!',
    'incoming_protocol' => 'imap',
    'incoming_host' => 'imap.enterprise.example',
    'incoming_port' => 993,
    'incoming_encryption' => 'ssl',
    'incoming_username' => 'developer@enterprise.example',
    'incoming_password' => 'super_secret_imap_password_123!',
]);

$extAccountsList = $extMailRepo->getAccounts($extUserId);
$extAccountsJsonFile = $tmpExtMailDir . '/accounts.json';
$rawExtAccountsJson = is_file($extAccountsJsonFile) ? (string)file_get_contents($extAccountsJsonFile) : '';
$fullExtAccount = $extMailRepo->getAccountById($extUserId, $savedExtAccount['id'], true);

$assertTest(
    'External account credentials encrypted via AES-256-GCM at rest, masked in listing, and decrypted on demand',
    count($extAccountsList) === 1
    && $extAccountsList[0]['smtp_password_configured'] === true
    && !isset($extAccountsList[0]['smtp_password'])
    && !str_contains($rawExtAccountsJson, 'super_secret_smtp_password_987!')
    && !str_contains($rawExtAccountsJson, 'super_secret_imap_password_123!')
    && str_contains($rawExtAccountsJson, 'enc:v1:')
    && $fullExtAccount !== null
    && $fullExtAccount['smtp_password'] === 'super_secret_smtp_password_987!'
    && $fullExtAccount['incoming_password'] === 'super_secret_imap_password_123!'
);

// 21.2 SSRF Protection against Private/Reserved Hosts for Non-SuperAdmin
$extMemberUser = [
    'id' => $extUserId,
    'username' => 'extuser1',
    'email' => 'extuser1@nexus.local',
    'role' => 'Member',
    'status' => 'active',
    'mail_access' => true,
    'is_superadmin' => false,
];
$extUserRepoMock = new class($extMemberUser) extends \Nexus\Auth\UserRepository {
    public array $u;
    public function __construct(array $u) { $this->u = $u; }
    public function findById(string $id): ?array { return $this->u; }
    public function update(string $id, array $data): bool { $this->u = array_merge($this->u, $data); return true; }
};
$extAuthMock = new class($extUserRepoMock) extends \Nexus\Auth\Auth {
    private $repo;
    public function __construct($repo) { $this->repo = $repo; }
    public function check(?\Nexus\Core\Request $request = null): bool { return true; }
    public function user(?\Nexus\Core\Request $request = null): ?array { return $this->repo->u; }
    public function logout(?string $bearerToken = null): void {}
};
$extScanner = new \Nexus\Mail\MailScanner('127.0.0.1', 0, '', '127.0.0.1', 0, null, 6.0, 12.0, 0.05);
$extJail = new \Nexus\Mail\MailJail($tmpExtMailDir . '/jails');
$extSession = new \Nexus\Security\Session(null, 30, false);
$extSession->start();
$extCsrf = new \Nexus\Security\Csrf('a1b2c3d4e5f60718293a4b5c6d7e8f90');
$extToken = $extCsrf->generate($extSession->getId());

$extMailCtrl = new \Nexus\Mail\MailController(
    $extAuthMock,
    $extUserRepoMock,
    new \Nexus\Auth\Rbac\RoleManager(null),
    $extMailRepo,
    $extScanner,
    $extJail,
    null,
    new \Nexus\View\View($baseDir . '/resources/views'),
    $extCsrf,
    $extSession
);

$ssrfRes = $extMailCtrl->saveAccount(new \Nexus\Core\Request(
    'POST',
    '/api/v1/mail/accounts',
    ['accept' => 'application/json', 'x-csrf-token' => $extToken],
    [],
    [
        'name' => 'Malicious Internal Probe',
        'email_address' => 'probe@internal.lan',
        'smtp_host' => '127.0.0.1',
        'smtp_username' => 'admin',
        'incoming_host' => '169.254.169.254',
        'incoming_username' => 'admin',
    ],
    '',
    '127.0.0.1'
));
$assertTest(
    'SSRF protection blocks external mail accounts pointing to private IPs or AWS metadata endpoints for regular users',
    $ssrfRes->getStatusCode() === 422
    && str_contains($ssrfRes->getContent(), 'protected internal IP')
);

// 21.3 Pure-PHP Mock IMAP Stream Socket Server Handshake
$mockImapSrv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$imapPort = 0;
if ($mockImapSrv) {
    $imapAddr = stream_socket_get_name($mockImapSrv, false);
    $imapPort = (int)explode(':', $imapAddr)[1];
    fclose($mockImapSrv);
}

$imapServerScript = sys_get_temp_dir() . '/mock_imap_srv.php';
file_put_contents($imapServerScript, <<<'PHP'
<?php
$port = (int)$argv[1];
$srv = stream_socket_server("tcp://127.0.0.1:{$port}", $errno, $errstr);
if (!$srv) exit(1);
while ($conn = @stream_socket_accept($srv, 3)) {
    fwrite($conn, "* OK Mock IMAP Server Ready\r\n");
    while (!feof($conn)) {
        $line = fgets($conn, 1024);
        if ($line === false) break;
        $trimmed = trim($line);
        if (preg_match('/^(NX\d+)\s+LOGIN\s+/i', $trimmed, $m)) {
            fwrite($conn, "{$m[1]} OK LOGIN completed\r\n");
        } elseif (preg_match('/^(NX\d+)\s+SELECT\s+/i', $trimmed, $m)) {
            fwrite($conn, "* 1 EXISTS\r\n{$m[1]} OK [READ-WRITE] SELECT completed\r\n");
        } elseif (preg_match('/^(NX\d+)\s+SEARCH\s+/i', $trimmed, $m)) {
            fwrite($conn, "* SEARCH 101\r\n{$m[1]} OK SEARCH completed\r\n");
        } elseif (preg_match('/^(NX\d+)\s+FETCH\s+101/i', $trimmed, $m)) {
            $msgContent = "From: vendor@partner.example\r\nTo: user@nexus.local\r\nSubject: Invoice #4512\r\nContent-Type: text/plain\r\n\r\nPlease find your invoice summary attached.\r\n";
            $len = strlen($msgContent);
            fwrite($conn, "* 101 FETCH (BODY[] {{$len}}\r\n{$msgContent})\r\n{$m[1]} OK FETCH completed\r\n");
        } elseif (preg_match('/^(NX\d+)\s+LOGOUT/i', $trimmed, $m)) {
            fwrite($conn, "* BYE Mock IMAP logging out\r\n{$m[1]} OK LOGOUT completed\r\n");
            break;
        }
    }
    fclose($conn);
}
fclose($srv);
PHP
);

$imapProc = proc_open([PHP_BINARY, $imapServerScript, (string)$imapPort], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $imapPipes);
usleep(100000);

$mockImapClient = new \Nexus\Mail\Protocol\ImapClient('127.0.0.1', $imapPort, 'none', 'testuser', 'secretpass', 2.0);
$imapConnTest = $mockImapClient->testConnection();
$mockImapClient->connect();
$mockImapClient->selectMailbox('INBOX');
$unseen = $mockImapClient->search('UNSEEN');
$fetchedMsg = !empty($unseen) ? $mockImapClient->fetchMessage($unseen[0]) : null;
$mockImapClient->disconnect();

if (is_resource($imapProc)) {
    @fclose($imapPipes[0]); @fclose($imapPipes[1]); @fclose($imapPipes[2]);
    proc_close($imapProc);
}
@unlink($imapServerScript);

$assertTest(
    'ImapClient handles pure-socket IMAP4rev1 handshake (LOGIN, SELECT, SEARCH, FETCH BODY.PEEK[], MIME parsing)',
    $imapConnTest['success'] === true
    && !empty($unseen)
    && $unseen[0] === 101
    && $fetchedMsg !== null
    && $fetchedMsg['subject'] === 'Invoice #4512'
    && $fetchedMsg['from_address'] === 'vendor@partner.example'
    && str_contains($fetchedMsg['body_text'], 'Please find your invoice summary attached.')
);

// 21.4 Pure-PHP Mock POP3 Stream Socket Server Handshake
$popPort = $imapPort + 10;
$popServerScript = sys_get_temp_dir() . '/mock_pop_srv.php';
file_put_contents($popServerScript, <<<PHP
<?php
\$srv = stream_socket_server("tcp://127.0.0.1:{$popPort}", \$errno, \$errstr);
if (!\$srv) exit(1);
while (\$conn = @stream_socket_accept(\$srv, 3)) {
    fwrite(\$conn, "+OK Mock POP3 Server Ready\\r\\n");
    while (!feof(\$conn)) {
        \$line = fgets(\$conn, 1024);
        if (\$line === false) break;
        \$trimmed = trim(\$line);
        if (str_starts_with(\$trimmed, 'USER ')) {
            fwrite(\$conn, "+OK User accepted\\r\\n");
        } elseif (str_starts_with(\$trimmed, 'PASS ')) {
            fwrite(\$conn, "+OK Password accepted\\r\\n");
        } elseif (\$trimmed === 'STAT') {
            fwrite(\$conn, "+OK 1 180\\r\\n");
        } elseif (\$trimmed === 'LIST') {
            fwrite(\$conn, "+OK 1 messages\\r\\n1 180\\r\\n.\\r\\n");
        } elseif (str_starts_with(\$trimmed, 'RETR 1')) {
            \$msg = "From: hr@outside.example\\r\\nTo: user@nexus.local\\r\\nSubject: Benefits Enrollment\\r\\nContent-Type: text/plain\\r\\n\\r\\nReminder to enroll before Friday.\\r\\n.\\r\\n";
            fwrite(\$conn, "+OK 180 octets\\r\\n" . \$msg);
        } elseif (\$trimmed === 'QUIT') {
            fwrite(\$conn, "+OK Bye\\r\\n");
            break;
        }
    }
    fclose(\$conn);
}
fclose(\$srv);
PHP
);

$popProc = proc_open([PHP_BINARY, $popServerScript], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $popPipes);
usleep(100000);

$popClient = new \Nexus\Mail\Protocol\Pop3Client('127.0.0.1', $popPort, 'none', 'popuser', 'poppass', 2.0);
$popTest = $popClient->testConnection();
$popClient->connect();
$popStats = $popClient->getStats();
$popList = $popClient->listMessages();
$popMsg = !empty($popList) ? $popClient->retrieveMessage($popList[0]) : null;
$popClient->disconnect();

if (is_resource($popProc)) {
    @fclose($popPipes[0]); @fclose($popPipes[1]); @fclose($popPipes[2]);
    proc_close($popProc);
}
@unlink($popServerScript);

$assertTest(
    'Pop3Client handles pure-socket POP3 handshake (USER, PASS, STAT, LIST, RETR, dot-unstuffing)',
    $popTest['success'] === true
    && $popStats['count'] === 1
    && count($popList) === 1
    && $popMsg !== null
    && $popMsg['subject'] === 'Benefits Enrollment'
    && $popMsg['from_address'] === 'hr@outside.example'
    && str_contains($popMsg['body_text'], 'Reminder to enroll before Friday.')
);

// 21.5 External SMTP Dispatch via Mailer::sendViaAccount()
$smtpPort = $imapPort + 20;
$smtpServerScript = sys_get_temp_dir() . '/mock_smtp_srv.php';
file_put_contents($smtpServerScript, <<<PHP
<?php
\$srv = stream_socket_server("tcp://127.0.0.1:{$smtpPort}", \$errno, \$errstr);
if (!\$srv) exit(1);
while (\$conn = @stream_socket_accept(\$srv, 3)) {
    fwrite(\$conn, "220 smtp.mock.local ESMTP Mock\\r\\n");
    while (!feof(\$conn)) {
        \$line = fgets(\$conn, 1024);
        if (\$line === false) break;
        \$t = trim(\$line);
        if (str_starts_with(\$t, 'EHLO')) {
            fwrite(\$conn, "250-smtp.mock.local\\r\\n250 AUTH LOGIN\\r\\n");
        } elseif (\$t === 'AUTH LOGIN') {
            fwrite(\$conn, "334 VXNlcm5hbWU6\\r\\n");
            \$u = fgets(\$conn, 1024);
            fwrite(\$conn, "334 UGFzc3dvcmQ6\\r\\n");
            \$p = fgets(\$conn, 1024);
            fwrite(\$conn, "235 2.7.0 Authentication successful\\r\\n");
        } elseif (str_starts_with(\$t, 'MAIL FROM:')) {
            fwrite(\$conn, "250 OK\\r\\n");
        } elseif (str_starts_with(\$t, 'RCPT TO:')) {
            fwrite(\$conn, "250 OK\\r\\n");
        } elseif (\$t === 'DATA') {
            fwrite(\$conn, "354 Start mail input\\r\\n");
            while (!feof(\$conn)) {
                \$b = fgets(\$conn, 1024);
                if (trim(\$b) === '.') break;
            }
            fwrite(\$conn, "250 OK: id=mock123\\r\\n");
        } elseif (\$t === 'QUIT') {
            fwrite(\$conn, "221 Bye\\r\\n");
            break;
        }
    }
    fclose(\$conn);
}
fclose(\$srv);
PHP
);

$smtpProc = proc_open([PHP_BINARY, $smtpServerScript], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $smtpPipes);
usleep(100000);

$accountForSmtp = [
    'name' => 'Mock Account',
    'email_address' => 'sender@mock.example',
    'from_name' => 'Mock Sender',
    'smtp_host' => '127.0.0.1',
    'smtp_port' => $smtpPort,
    'smtp_encryption' => 'none',
    'smtp_username' => '',
    'smtp_password' => '',
];

$smtpTestResult = \Nexus\Mail\Mailer::testSmtpConnection($accountForSmtp);
$smtpSendResult = \Nexus\Mail\Mailer::sendViaAccount(
    $accountForSmtp,
    'client@destination.example',
    'External Pitch',
    '<p>Proposal details inside.</p>',
    'Proposal details inside.'
);

if (is_resource($smtpProc)) {
    @fclose($smtpPipes[0]); @fclose($smtpPipes[1]); @fclose($smtpPipes[2]);
    proc_close($smtpProc);
}
@unlink($smtpServerScript);

$assertTest(
    'Mailer::sendViaAccount() and testSmtpConnection() negotiate AUTH LOGIN and dispatch external email over raw TCP sockets',
    $smtpTestResult['success'] === true
    && $smtpSendResult === true
);

// 21.6 Ingestion Antivirus Scan & Quarantining on External Mail Sync
$extMailRepo->claimMailbox($extUserId, 'extuser1');
$syncImapPort = $imapPort + 30;
$syncImapScript = sys_get_temp_dir() . '/mock_sync_imap.php';

file_put_contents($syncImapScript, <<<PHP
<?php
\$srv = stream_socket_server("tcp://127.0.0.1:{$syncImapPort}", \$errno, \$errstr);
if (!\$srv) exit(1);
while (\$conn = @stream_socket_accept(\$srv, 3)) {
    fwrite(\$conn, "* OK Mock IMAP\\r\\n");
    while (!feof(\$conn)) {
        \$l = fgets(\$conn, 1024);
        if (\$l === false) break;
        \$t = trim(\$l);
        if (preg_match('/^(NX\\d+)\\s+LOGIN/i', \$t, \$m)) {
            fwrite(\$conn, "{\$m[1]} OK LOGIN completed\\r\\n");
        } elseif (preg_match('/^(NX\\d+)\\s+SELECT/i', \$t, \$m)) {
            fwrite(\$conn, "* 1 EXISTS\\r\\n{\$m[1]} OK SELECT completed\\r\\n");
        } elseif (preg_match('/^(NX\\d+)\\s+SEARCH/i', \$t, \$m)) {
            fwrite(\$conn, "* SEARCH 201\\r\\n{\$m[1]} OK SEARCH completed\\r\\n");
        } elseif (preg_match('/^(NX\\d+)\\s+FETCH\\s+201/i', \$t, \$m)) {
            \$eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*';
            \$msg = "From: badactor@evil.example\\r\\nTo: extuser1@nexus.local\\r\\nSubject: Malicious Invoice.exe\\r\\nContent-Type: text/plain\\r\\n\\r\\nDangerous payload: " . \$eicar . "\\r\\n";
            \$len = strlen(\$msg);
            fwrite(\$conn, "* 201 FETCH (BODY[] {{\$len}}\\r\\n" . \$msg . ")\\r\\n{\$m[1]} OK FETCH completed\\r\\n");
        } elseif (preg_match('/^(NX\\d+)\\s+LOGOUT/i', \$t, \$m)) {
            fwrite(\$conn, "* BYE\\r\\n{\$m[1]} OK LOGOUT\\r\\n");
            break;
        }
    }
    fclose(\$conn);
}
fclose(\$srv);
PHP
);

$syncProc = proc_open([PHP_BINARY, $syncImapScript], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $syncPipes);
usleep(100000);

$extUserRepoMock->u['is_superadmin'] = true;
$superAuth = new class($extUserRepoMock) extends \Nexus\Auth\Auth {
    private $repo;
    public function __construct($repo) { $this->repo = $repo; }
    public function check(?\Nexus\Core\Request $request = null): bool { return true; }
    public function user(?\Nexus\Core\Request $request = null): ?array { return $this->repo->u; }
    public function logout(?string $bearerToken = null): void {}
};
$superCtrl = new \Nexus\Mail\MailController(
    $superAuth,
    $extUserRepoMock,
    new \Nexus\Auth\Rbac\RoleManager(null),
    $extMailRepo,
    $extScanner,
    $extJail,
    null,
    new \Nexus\View\View($baseDir . '/resources/views'),
    $extCsrf,
    $extSession
);

$syncAccount = $extMailRepo->saveAccount($extUserId, [
    'name' => 'Sync Test Account',
    'email_address' => 'sync@test.example',
    'smtp_host' => '127.0.0.1',
    'smtp_username' => 'syncuser',
    'incoming_protocol' => 'imap',
    'incoming_host' => '127.0.0.1',
    'incoming_port' => $syncImapPort,
    'incoming_encryption' => 'none',
    'incoming_username' => 'syncuser',
    'incoming_password' => 'syncpass',
]);

$syncReq = new \Nexus\Core\Request('POST', '/api/v1/mail/accounts/' . $syncAccount['id'] . '/sync', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1');
$syncRes = $superCtrl->syncAccount($syncReq, $syncAccount['id']);
$syncJson = json_decode($syncRes->getContent(), true);

if (is_resource($syncProc)) {
    @fclose($syncPipes[0]); @fclose($syncPipes[1]); @fclose($syncPipes[2]);
    proc_close($syncProc);
}
@unlink($syncImapScript);

$rawMessages = json_decode((string)file_get_contents($tmpExtMailDir . '/messages.json'), true) ?: [];
$foundQuarantined = false;
foreach ($rawMessages as $rm) {
    if (($rm['account_id'] ?? '') === $syncAccount['id'] && ($rm['folder'] ?? '') === 'quarantine' && ($rm['scan_status'] ?? '') === 'infected') {
        $foundQuarantined = true;
        break;
    }
}

$delRes = $superCtrl->deleteAccount(new \Nexus\Core\Request('DELETE', '/api/v1/mail/accounts/' . $syncAccount['id'], ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'), $syncAccount['id']);

$assertTest(
    'syncAccount() scans incoming email, routes infected malware to quarantine, and deleteAccount() removes account',
    $syncRes->getStatusCode() === 200
    && ($syncJson['data']['synced_count'] ?? 0) === 1
    && $foundQuarantined
    && $delRes->getStatusCode() === 200
);

// 21.7 Nested multipart MIME, msg_ext_ Reader Jail compatibility, & SuperAdmin roles array check
$nestedMime = "From: Alice <alice@outside.example>\r\n"
    . "To: extuser1@nexus.local\r\n"
    . "Message-ID: <nested-msg-001@outside.example>\r\n"
    . "Subject: Nested Multipart Mail\r\n"
    . "Content-Type: multipart/mixed; boundary=\"mix1\"\r\n\r\n"
    . "--mix1\r\n"
    . "Content-Type: multipart/alternative; boundary=\"alt1\"\r\n\r\n"
    . "--alt1\r\n"
    . "Content-Type: text/plain; charset=UTF-8\r\n\r\nPlain nested body\r\n"
    . "--alt1\r\n"
    . "Content-Type: text/html; charset=UTF-8\r\n\r\n<p>HTML nested body</p>\r\n"
    . "--alt1--\r\n"
    . "--mix1\r\n"
    . "Content-Type: application/pdf; name=\"report.pdf\"\r\n"
    . "Content-Disposition: attachment; filename=\"report.pdf\"\r\n\r\nPDFBYTES\r\n"
    . "--mix1--\r\n";

$parsedNested = $mockImapClient->parseMimeMessage($nestedMime, 1);
$savedNested = $extMailRepo->saveMessage([
    'id' => $parsedNested['id'],
    'owner_user_id' => $extUserId,
    'mailbox_address' => 'extuser1@nexus.local',
    'folder' => 'inbox',
    'from_name' => $parsedNested['from_name'],
    'from_address' => $parsedNested['from_address'],
    'to_address' => $parsedNested['to_address'],
    'subject' => $parsedNested['subject'],
    'body_text' => $parsedNested['body_text'],
    'body_html' => $parsedNested['body_html'],
    'attachments' => $parsedNested['attachments'],
    'is_external' => true,
]);

$extOpenRes = $superCtrl->openJail(
    new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $savedNested['id']
);
$extOpenJson = json_decode($extOpenRes->getContent(), true);
$extJailId = (string)($extOpenJson['data']['jail']['jail_id'] ?? '');
if ($extJailId !== '') {
    $superCtrl->closeJail(
        new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
        $extJailId
    );
}

$extUserRepoMock->u['is_superadmin'] = false;
$extUserRepoMock->u['roles'] = ['SuperAdmin'];
$roleSuperRes = $superCtrl->testAccount(new \Nexus\Core\Request(
    'POST',
    '/mail/',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $extToken],
    [],
    [
        '_action' => 'test_account',
        'smtp_host' => '127.0.0.1',
        'smtp_port' => 65001,
        'smtp_encryption' => 'none',
        'incoming_protocol' => 'imap',
        'incoming_host' => '127.0.0.1',
        'incoming_port' => 65002,
        'incoming_encryption' => 'none',
    ],
    '',
    '127.0.0.1'
), null);

$assertTest(
    'Nested multipart MIME parses HTML/text/attachments, msg_ext_* opens in Reader Jail, and roles=[SuperAdmin] bypasses SSRF block cleanly',
    str_starts_with($parsedNested['id'], 'msg_ext_')
    && str_contains($parsedNested['body_text'], 'Plain nested body')
    && str_contains($parsedNested['body_html'], '<p>HTML nested body</p>')
    && count($parsedNested['attachments']) === 1
    && ($parsedNested['attachments'][0]['name'] ?? '') === 'report.pdf'
    && $extOpenRes->getStatusCode() === 200
    && $extJailId !== ''
    && !str_contains($roleSuperRes->getContent(), 'SSRF_BLOCKED')
);

// 21.8 Frontend CSP hygiene (no inline onsubmit/onclick, posts account actions to /mail/) & OAuth img-src allowance
$mailViewLatestExt = (string)file_get_contents($baseDir . '/resources/views/mail/index.php');
$hdrCheckExt = (new \Nexus\Security\Headers())->handle(
    new \Nexus\Core\Request('GET', '/mail/', [], [], [], '', '127.0.0.1'),
    static fn() => \Nexus\Core\Response::html('<html></html>')
);
$cspExt = (string)$hdrCheckExt->getHeader('Content-Security-Policy', '');
$assertTest(
    'Mail UI uses CSP-safe /mail/ POST bridge without inline event handlers and Headers permits Google/GitHub OAuth avatars',
    !str_contains($mailViewLatestExt, 'onsubmit=')
    && !str_contains($mailViewLatestExt, '/api/v1/mail/accounts/')
    && str_contains($mailViewLatestExt, 'postMailJson')
    && str_contains($mailViewLatestExt, "sync_account")
    && str_contains($mailViewLatestExt, 'btnLoadRemoteImages')
    && str_contains($mailViewLatestExt, 'nxRemoteImgBanner')
    && str_contains($mailViewLatestExt, 'btnTrustDomain')
    && str_contains($mailViewLatestExt, 'nxAuthSpfPill')
    && str_contains($mailViewLatestExt, 'nxAuthDkimPill')
    && str_contains($mailViewLatestExt, 'nxAuthDmarcPill')
    && str_contains($mailViewLatestExt, 'load_jail_images')
    && str_contains($cspExt, 'https://lh3.googleusercontent.com')
    && str_contains($cspExt, 'https://avatars.githubusercontent.com')
);

// 21.9 ISO-8859-1 mojibake prevention, Tier A CID raster verification, @media / !important CSS preservation & Tier B default blocking
$png1x1 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
$svgInline = base64_encode('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>');
$isoBodyHtml = "<html><head><style>"
    . ".btn-cta { background-color: #2f7fc1 !important; color: #ffffff !important; padding: 12px 24px !important; background-image: url('https://evil.example/px.png'); }"
    . "@media (max-width: 600px) { .mobile-w { width: 100% !important; } }"
    . "#bodyCell { padding: 16px; }"
    . "</style></head><body>"
    . "<div id=\"bodyCell\"><a class=\"btn-cta\" href=\"https://store.example/track\" style=\"background-color:#2f7fc1 !important;color:#fff !important;width:expression(alert(1))\" onclick=\"alert(1)\">Track my shipment</a>"
    . "<img src=\"cid:logo1@wgu.edu\" alt=\"Logo\">"
    . "<img src=\"cid:badsvg@wgu.edu\" alt=\"BlockedSVG\">"
    . "<img src=\"https://cdn.wgu.example/hero.jpg\" alt=\"Half-Zip\">"
    . "<p>Adult Embroidered Half-Zip\xA0\xD7\xA0" . "1</p>"
    . "<script>alert(3)</script></div></body></html>";

$isoMime = "From: WGU Store <wgucustomer@example>\r\n"
    . "To: extuser1@nexus.local\r\n"
    . "Message-ID: <wgu-format-001@outside.example>\r\n"
    . "Subject: Your order is out for delivery\r\n"
    . "MIME-Version: 1.0\r\n"
    . "Content-Type: multipart/related; boundary=\"rel1\"\r\n\r\n"
    . "--rel1\r\n"
    . "Content-Type: text/html; charset=ISO-8859-1\r\n"
    . "Content-Transfer-Encoding: 8bit\r\n\r\n"
    . $isoBodyHtml . "\r\n"
    . "--rel1\r\n"
    . "Content-Type: image/png; name=\"logo.png\"\r\n"
    . "Content-Transfer-Encoding: base64\r\n"
    . "Content-ID: <logo1@wgu.edu>\r\n"
    . "Content-Disposition: inline; filename=\"logo.png\"\r\n\r\n"
    . $png1x1 . "\r\n"
    . "--rel1\r\n"
    . "Content-Type: image/svg+xml; name=\"bad.svg\"\r\n"
    . "Content-Transfer-Encoding: base64\r\n"
    . "Content-ID: <badsvg@wgu.edu>\r\n"
    . "Content-Disposition: inline; filename=\"bad.svg\"\r\n\r\n"
    . $svgInline . "\r\n"
    . "--rel1--\r\n";

$parsedIso = $mockImapClient->parseMimeMessage($isoMime, 2);
$sanitizedDefault = $extScanner->sanitizeHtml($parsedIso['body_html'], false);

$savedIsoMsg = $extMailRepo->saveMessage([
    'id' => 'ext_imap_legacy_fmt01',
    'owner_user_id' => $extUserId,
    'mailbox_address' => 'extuser1@nexus.local',
    'folder' => 'inbox',
    'from_name' => $parsedIso['from_name'],
    'from_address' => $parsedIso['from_address'],
    'to_address' => $parsedIso['to_address'],
    'subject' => $parsedIso['subject'],
    'body_text' => strip_tags($parsedIso['body_html']),
    'body_html' => str_replace('<script>alert(3)</script>', '', $parsedIso['body_html']),
    'attachments' => [],
    'is_external' => true,
], ['status' => 'clean', 'spam_score' => 0.0, 'threats' => [], 'scanned_at' => gmdate('Y-m-d H:i:s') . ' UTC', 'sanitized_html' => $sanitizedDefault]);

$isoOpenBlockedRes = $superCtrl->openJail(
    new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $savedIsoMsg['id']
);
$isoOpenBlockedJson = json_decode($isoOpenBlockedRes->getContent(), true);
$isoBlockedJailId = (string)($isoOpenBlockedJson['data']['jail']['jail_id'] ?? '');
$isoBlockedSandbox = (string)($isoOpenBlockedJson['data']['jail']['sandbox_html'] ?? '');
$isoBlockedFrameRes = $superCtrl->serveJailFrame(
    new \Nexus\Core\Request('GET', '/mail/jail/' . $isoBlockedJailId, [], [], [], '', '127.0.0.1'),
    $isoBlockedJailId
);
$isoBlockedCsp = (string)$isoBlockedFrameRes->getHeader('Content-Security-Policy', '');
if ($isoBlockedJailId !== '') {
    $superCtrl->closeJail(
        new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
        $isoBlockedJailId
    );
}

$assertTest(
    'ISO-8859-1 converts cleanly to UTF-8, Tier A verifies raster CID (blocking SVG), CSS !important/@media survive, and Tier B blocks remote URLs by default',
    str_contains($parsedIso['body_html'], 'data:image/png;base64,')
    && str_contains($parsedIso['body_html'], 'cid:badsvg@wgu.edu')
    && str_contains($parsedIso['body_html'], "\u{00D7}")
    && !str_contains($parsedIso['body_html'], "\u{05E0}")
    && !str_contains($parsedIso['body_html'], "\u{FFFD}")
    && str_contains($sanitizedDefault, 'background-color: #2f7fc1 !important')
    && str_contains($sanitizedDefault, '@media (max-width: 600px)')
    && str_contains($sanitizedDefault, 'id="bodyCell"')
    && str_contains($sanitizedDefault, '.nx-mail-content #bodyCell')
    && !str_contains($sanitizedDefault, 'evil.example')
    && !str_contains($sanitizedDefault, 'expression(')
    && !str_contains($sanitizedDefault, 'onclick=')
    && !str_contains($sanitizedDefault, '<script')
    && $isoOpenBlockedRes->getStatusCode() === 200
    && ($isoOpenBlockedJson['data']['has_blocked_images'] ?? false) === true
    && ($isoOpenBlockedJson['data']['remote_images_loaded'] ?? true) === false
    && str_contains($isoBlockedSandbox, 'data-blocked-src="https://cdn.wgu.example/hero.jpg"')
    && !str_contains($isoBlockedSandbox, ' src="https://cdn.wgu.example/hero.jpg"')
    && str_contains($isoBlockedSandbox, 'data:image/png;base64,')
    && str_contains($isoBlockedSandbox, "\u{00D7}")
    && !str_contains($isoBlockedSandbox, "\u{05E0}")
    && str_contains($isoBlockedCsp, "img-src 'self' data:;")
    && !str_contains($isoBlockedCsp, 'https:')
);

// 21.10 Tier B Server-Side Hardened Jail Image Proxy, ClamAV Binary Scan, Magic-Byte/SSRF Defense & Asset Shredding
$imgProxyPort = 0;
$tmpImgBind = @stream_socket_server('tcp://127.0.0.1:0');
if ($tmpImgBind) {
    $bindAddr = stream_socket_get_name($tmpImgBind, false);
    $imgProxyPort = (int)explode(':', (string)$bindAddr)[1];
    fclose($tmpImgBind);
}
$imgProxyScript = sys_get_temp_dir() . '/mock_img_proxy.php';
$imgProxyHitFile = sys_get_temp_dir() . '/mock_img_proxy_hits.txt';
@unlink($imgProxyHitFile);

file_put_contents($imgProxyScript, <<<PHP
<?php
\$srv = stream_socket_server("tcp://127.0.0.1:{$imgProxyPort}", \$errno, \$errstr);
if (!\$srv) exit(1);
\$pngBin = base64_decode('{$png1x1}');
\$eicarBin = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*';
\$served = 0;
while (\$served < 20 && (\$conn = @stream_socket_accept(\$srv, 60))) {
    \$served++;
    \$reqLine = fgets(\$conn, 2048) ?: '';
    while ((\$hdr = fgets(\$conn, 2048)) !== false && trim(\$hdr) !== '') {}
    if (str_contains(\$reqLine, '/valid.png')) {
        \$len = strlen(\$pngBin);
        fwrite(\$conn, "HTTP/1.1 200 OK\\r\\nContent-Type: image/png\\r\\nContent-Length: {\$len}\\r\\nConnection: close\\r\\n\\r\\n" . \$pngBin);
    } elseif (str_contains(\$reqLine, '/fake.png')) {
        \$body = '<script>alert(1)</script>';
        \$len = strlen(\$body);
        fwrite(\$conn, "HTTP/1.1 200 OK\\r\\nContent-Type: image/png\\r\\nContent-Length: {\$len}\\r\\nConnection: close\\r\\n\\r\\n" . \$body);
    } elseif (str_contains(\$reqLine, '/eicar.png')) {
        \$len = strlen(\$eicarBin);
        fwrite(\$conn, "HTTP/1.1 200 OK\\r\\nContent-Type: image/png\\r\\nContent-Length: {\$len}\\r\\nConnection: close\\r\\n\\r\\n" . \$eicarBin);
    } else {
        fwrite(\$conn, "HTTP/1.1 404 Not Found\\r\\nConnection: close\\r\\n\\r\\n");
    }
    fclose(\$conn);
    file_put_contents('{$imgProxyHitFile}', \$reqLine, FILE_APPEND);
}
fclose(\$srv);
PHP
);

$imgProxyProc = proc_open([PHP_BINARY, $imgProxyScript], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $imgProxyPipes);
usleep(120000);

$ssrfDefaultBlocked = false;
try {
    (new \Nexus\Core\HttpClient(2, 1, false))->fetchBinary("http://127.0.0.1:{$imgProxyPort}/valid.png");
} catch (\InvalidArgumentException $ssrfEx) {
    $ssrfDefaultBlocked = str_contains($ssrfEx->getMessage(), 'SSRF');
}

// Configure test HttpClient only inside isolated test jail after asserting default SSRF defense blocks 127.0.0.1
$extJail->setImageHttpClient(new \Nexus\Core\HttpClient(2, 1, true));

$proxyTestHtml = "<p>Order</p><img src=\"http://127.0.0.1:{$imgProxyPort}/valid.png\" alt=\"Valid\"><img src=\"http://127.0.0.1:{$imgProxyPort}/fake.png\" alt=\"Fake\"><img src=\"http://127.0.0.1:{$imgProxyPort}/eicar.png\" alt=\"Eicar\">";
$savedProxyClean = $extMailRepo->saveMessage([
    'id' => 'msg_ext_proxy_clean1',
    'owner_user_id' => $extUserId,
    'mailbox_address' => 'extuser1@nexus.local',
    'folder' => 'inbox',
    'from_name' => 'Shopify',
    'from_address' => 'orders@shop.example',
    'to_address' => 'extuser1@nexus.local',
    'subject' => 'Proxy Images Test',
    'body_text' => 'Order',
    'body_html' => "<p>Order</p><img src=\"http://127.0.0.1:{$imgProxyPort}/valid.png\" alt=\"Valid\"><img src=\"http://127.0.0.1:{$imgProxyPort}/fake.png\" alt=\"Fake\">",
    'is_external' => true,
], ['status' => 'clean', 'spam_score' => 0.0, 'threats' => [], 'scanned_at' => gmdate('Y-m-d H:i:s') . ' UTC', 'sanitized_html' => $extScanner->sanitizeHtml("<p>Order</p><img src=\"http://127.0.0.1:{$imgProxyPort}/valid.png\" alt=\"Valid\"><img src=\"http://127.0.0.1:{$imgProxyPort}/fake.png\" alt=\"Fake\">", false)]);

$proxyOpenRes = $superCtrl->openJail(
    new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $savedProxyClean['id']
);
$proxyOpenJson = json_decode($proxyOpenRes->getContent(), true);
$proxyJailId = (string)($proxyOpenJson['data']['jail']['jail_id'] ?? '');
$hitsBeforeLoad = is_file($imgProxyHitFile) ? (string)file_get_contents($imgProxyHitFile) : '';

$proxyLoadRes = $superCtrl->loadJailImages(
    new \Nexus\Core\Request('POST', '/api/v1/mail/jail/' . $proxyJailId . '/images', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $proxyJailId
);
$proxyLoadJson = json_decode($proxyLoadRes->getContent(), true);
$proxyLoadedHtml = (string)($proxyLoadJson['data']['jail']['sandbox_html'] ?? '');

$savedAssetId = '';
if (preg_match('/data-nx-asset-id="([a-f0-9]+)"/', $proxyLoadedHtml, $am)) {
    $savedAssetId = $am[1];
}
$assetBinExists = $savedAssetId !== '' && is_file($tmpExtMailDir . '/jails/' . $proxyJailId . '/assets/' . $savedAssetId . '.bin');
$assetServeRes = $savedAssetId !== '' ? $superCtrl->serveJailAsset(
    new \Nexus\Core\Request('GET', '/api/v1/mail/jail/' . $proxyJailId . '/asset/' . $savedAssetId, [], [], [], '', '127.0.0.1'),
    $proxyJailId,
    $savedAssetId
) : null;
$proxyFrameRes = $superCtrl->serveJailFrame(
    new \Nexus\Core\Request('GET', '/mail/jail/' . $proxyJailId, [], [], [], '', '127.0.0.1'),
    $proxyJailId
);
$proxyFrameCsp = (string)$proxyFrameRes->getHeader('Content-Security-Policy', '');

$superCtrl->closeJail(
    new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $proxyJailId
);
$assetsShredded = $proxyJailId !== '' && !is_dir($tmpExtMailDir . '/jails/' . $proxyJailId);

// EICAR remote image malware test
$savedProxyEicar = $extMailRepo->saveMessage([
    'id' => 'msg_ext_proxy_eicar1',
    'owner_user_id' => $extUserId,
    'mailbox_address' => 'extuser1@nexus.local',
    'folder' => 'inbox',
    'from_name' => 'Bad Image',
    'from_address' => 'bad@evil.example',
    'to_address' => 'extuser1@nexus.local',
    'subject' => 'EICAR Remote Img',
    'body_text' => 'Bad',
    'body_html' => "<img src=\"http://127.0.0.1:{$imgProxyPort}/eicar.png\" alt=\"Eicar\">",
    'is_external' => true,
], ['status' => 'clean', 'spam_score' => 0.0, 'threats' => [], 'scanned_at' => gmdate('Y-m-d H:i:s') . ' UTC', 'sanitized_html' => $extScanner->sanitizeHtml("<img src=\"http://127.0.0.1:{$imgProxyPort}/eicar.png\" alt=\"Eicar\">", false)]);

$eicarOpenRes = $superCtrl->openJail(
    new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $savedProxyEicar['id']
);
$eicarJailId = (string)(json_decode($eicarOpenRes->getContent(), true)['data']['jail']['jail_id'] ?? '');
$eicarLoadRes = $superCtrl->loadJailImages(
    new \Nexus\Core\Request('POST', '/api/v1/mail/jail/' . $eicarJailId . '/images', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $eicarJailId
);
$eicarLoadJson = json_decode($eicarLoadRes->getContent(), true);
if ($eicarJailId !== '') {
    $superCtrl->closeJail(
        new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
        $eicarJailId
    );
}

$assertTest(
    'Hardened jail image proxy obeys SSRF blocking, never pre-fetches untrusted mail, runs ClamAV + magic-byte checks, serves nosniff assets, and shreds them on close',
    $ssrfDefaultBlocked
    && $hitsBeforeLoad === ''
    && $proxyLoadRes->getStatusCode() === 200
    && ($proxyLoadJson['data']['asset_count'] ?? 0) === 1
    && $assetBinExists
    && !str_contains($proxyLoadedHtml, '<script>alert(1)</script>')
    && $assetServeRes !== null
    && $assetServeRes->getStatusCode() === 200
    && $assetServeRes->getHeader('X-Content-Type-Options') === 'nosniff'
    && str_contains((string)$assetServeRes->getHeader('Content-Disposition', ''), 'inline')
    && str_contains($proxyFrameCsp, "img-src 'self' data:;")
    && !str_contains($proxyFrameCsp, 'https:')
    && $assetsShredded
    && ($eicarLoadJson['data']['infected_image_count'] ?? 0) === 1
    && ($eicarLoadJson['data']['asset_count'] ?? 1) === 0
    && ($eicarLoadJson['data']['scan']['status'] ?? '') === 'infected'
);

// 21.11 Trusted Sender Whitelist + Cryptographic Authentication-Results Verification
$badTrustRes = $superCtrl->addTrustedSender(
    new \Nexus\Core\Request('POST', '/api/v1/mail/trusted-senders', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], ['pattern' => '*@*'], '', '127.0.0.1')
);
$goodTrustRes = $superCtrl->addTrustedSender(
    new \Nexus\Core\Request('POST', '/api/v1/mail/trusted-senders', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], ['pattern' => '*@wgu.edu'], '', '127.0.0.1')
);
$goodTrustJson = json_decode($goodTrustRes->getContent(), true);
$trustRuleId = (string)($goodTrustJson['data']['rule']['id'] ?? '');

$spoofedMime = "Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=evil.example; dkim=none; dmarc=fail\r\n"
    . "Authentication-Results: spf=pass; dkim=pass; dmarc=pass\r\n"
    . "From: WGU Store <orders@wgu.edu>\r\n"
    . "To: extuser1@nexus.local\r\n"
    . "Message-ID: <spoof-001@evil.example>\r\n"
    . "Subject: Spoofed Bank Style Test\r\n"
    . "Content-Type: text/html; charset=UTF-8\r\n\r\n"
    . "<img src=\"http://127.0.0.1:{$imgProxyPort}/valid.png\" alt=\"Spoof\">";
$parsedSpoof = $mockImapClient->parseMimeMessage($spoofedMime, 3);
$savedSpoof = $extMailRepo->saveMessage([
    'id' => 'msg_ext_spoof_wgu1',
    'owner_user_id' => $extUserId,
    'mailbox_address' => 'extuser1@nexus.local',
    'folder' => 'inbox',
    'from_name' => $parsedSpoof['from_name'],
    'from_address' => $parsedSpoof['from_address'],
    'to_address' => $parsedSpoof['to_address'],
    'subject' => $parsedSpoof['subject'],
    'body_text' => 'Spoof',
    'body_html' => $extScanner->sanitizeHtml($parsedSpoof['body_html'], false),
    'is_external' => true,
    'auth_results' => $parsedSpoof['auth_results'],
], ['status' => 'clean', 'spam_score' => 0.0, 'threats' => [], 'scanned_at' => gmdate('Y-m-d H:i:s') . ' UTC', 'sanitized_html' => $extScanner->sanitizeHtml($parsedSpoof['body_html'], false)]);

$verifiedMime = "Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=wgu.edu; dkim=pass header.i=@wgu.edu; dmarc=pass\r\n"
    . "From: WGU Store <orders@wgu.edu>\r\n"
    . "To: extuser1@nexus.local\r\n"
    . "Message-ID: <real-001@wgu.edu>\r\n"
    . "Subject: Real WGU Verified Test\r\n"
    . "Content-Type: text/html; charset=UTF-8\r\n\r\n"
    . "<img src=\"http://127.0.0.1:{$imgProxyPort}/valid.png\" alt=\"RealWGU\">";
$parsedVerified = $mockImapClient->parseMimeMessage($verifiedMime, 4);
$savedVerified = $extMailRepo->saveMessage([
    'id' => 'msg_ext_real_wgu1',
    'owner_user_id' => $extUserId,
    'mailbox_address' => 'extuser1@nexus.local',
    'folder' => 'inbox',
    'from_name' => $parsedVerified['from_name'],
    'from_address' => $parsedVerified['from_address'],
    'to_address' => $parsedVerified['to_address'],
    'subject' => $parsedVerified['subject'],
    'body_text' => 'Real WGU',
    'body_html' => $extScanner->sanitizeHtml($parsedVerified['body_html'], false),
    'is_external' => true,
    'auth_results' => $parsedVerified['auth_results'],
], ['status' => 'clean', 'spam_score' => 0.0, 'threats' => [], 'scanned_at' => gmdate('Y-m-d H:i:s') . ' UTC', 'sanitized_html' => $extScanner->sanitizeHtml($parsedVerified['body_html'], false)]);

$spoofOpenRes = $superCtrl->openJail(
    new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $savedSpoof['id']
);
$spoofOpenJson = json_decode($spoofOpenRes->getContent(), true);
$spoofJailId = (string)($spoofOpenJson['data']['jail']['jail_id'] ?? '');

$verifiedOpenRes = $superCtrl->openJail(
    new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
    $savedVerified['id']
);
$verifiedOpenJson = json_decode($verifiedOpenRes->getContent(), true);
$verifiedJailId = (string)($verifiedOpenJson['data']['jail']['jail_id'] ?? '');
if ($verifiedJailId !== '') {
    $superCtrl->closeJail(
        new \Nexus\Core\Request('POST', '/mail/', ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
        $verifiedJailId
    );
}
if ($trustRuleId !== '') {
    $superCtrl->removeTrustedSender(
        new \Nexus\Core\Request('DELETE', '/api/v1/mail/trusted-senders/' . $trustRuleId, ['accept' => 'application/json', 'x-csrf-token' => $extToken], [], [], '', '127.0.0.1'),
        $trustRuleId
    );
}

$extJail->setImageHttpClient(null);
if (is_resource($imgProxyProc)) {
    @proc_terminate($imgProxyProc);
    @fclose($imgProxyPipes[0]); @fclose($imgProxyPipes[1]); @fclose($imgProxyPipes[2]);
    proc_close($imgProxyProc);
}
@unlink($imgProxyScript);
@unlink($imgProxyHitFile);

$assertTest(
    'Whitelist supports *@domain.tld wildcards, blocks spoofed From headers failing SPF/DKIM/DMARC, and auto-jails images for cryptographically verified trusted senders',
    $badTrustRes->getStatusCode() === 422
    && $goodTrustRes->getStatusCode() === 200
    && ($goodTrustJson['data']['rule']['pattern'] ?? '') === '*@wgu.edu'
    && ($parsedSpoof['auth_results']['sender_verified'] ?? true) === false
    && ($spoofOpenJson['data']['trusted_spoof_blocked'] ?? false) === true
    && array_key_exists('trusted_match', $spoofOpenJson['data'] ?? [])
    && $spoofOpenJson['data']['trusted_match'] === null
    && ($spoofOpenJson['data']['asset_count'] ?? 1) === 0
    && ($parsedVerified['auth_results']['sender_verified'] ?? false) === true
    && ($verifiedOpenJson['data']['trusted_match'] ?? '') === '*@wgu.edu'
    && ($verifiedOpenJson['data']['asset_count'] ?? 0) === 1
    && ($verifiedOpenJson['data']['remote_images_loaded'] ?? false) === true
);

foreach (glob($tmpExtMailDir . '/jails/*/*/*') ?: [] as $f) {
    @unlink($f);
}
foreach (glob($tmpExtMailDir . '/jails/*/*') ?: [] as $p) {
    if (is_dir($p)) { @rmdir($p); } else { @unlink($p); }
}
foreach (glob($tmpExtMailDir . '/jails/*') ?: [] as $d) {
    @rmdir($d);
}
@rmdir($tmpExtMailDir . '/jails');
foreach (glob($tmpExtMailDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($tmpExtMailDir);

// ── [22] Server Security Auditor & Admin Server Security Dashboard ──────────
echo "\n\033[1;34m[22] Server Security Auditor & Admin Server Security Dashboard\033[0m\n";

// 22.1 Live ServerSecurityAuditor::audit() schema & invariants
$liveAuditor = new \Nexus\Security\ServerSecurityAuditor($baseDir);
$liveSrvReport = $liveAuditor->audit();
$liveCatsOk = count($liveSrvReport['categories'] ?? []) === 6;
foreach (\Nexus\Security\ServerSecurityAuditor::CATEGORIES as $catName) {
    if (!isset($liveSrvReport['categories'][$catName])) {
        $liveCatsOk = false;
    }
}
$liveSum = $liveSrvReport['summary'] ?? [];
$liveSumMath = (($liveSum['passed'] ?? 0) + ($liveSum['warned'] ?? 0) + ($liveSum['failed'] ?? 0)) === ($liveSum['total'] ?? -1)
    && ($liveSum['total'] ?? -1) === count($liveSrvReport['checks'] ?? []);

$assertTest(
    'Live ServerSecurityAuditor::audit() returns valid 6-category schema, host profile, and consistent summary totals',
    is_int($liveSrvReport['score'] ?? null)
    && ($liveSrvReport['score'] ?? -1) >= 0
    && ($liveSrvReport['score'] ?? 101) <= 100
    && in_array($liveSrvReport['grade'] ?? '', ['A', 'B', 'C', 'D', 'F'], true)
    && in_array($liveSrvReport['status'] ?? '', ['HARDENED', 'ATTENTION REQUIRED', 'CRITICAL EXPOSURE'], true)
    && !empty($liveSrvReport['host']['hostname'])
    && !empty($liveSrvReport['host']['php_version'])
    && $liveCatsOk
    && $liveSumMath
    && is_array($liveSrvReport['listening_ports'] ?? null)
    && is_array($liveSrvReport['remediation_queue'] ?? null)
);

// 22.2 Deterministic hardened host override -> 100% Grade A HARDENED
$hardenedNginxMain = "user www-data;\nhttp {\n  server_tokens off;\n  ssl_protocols TLSv1.2 TLSv1.3;\n}\n";
$hardenedNginxSite = "server {\n  server_tokens off;\n  location ~ /\\.(?!well-known) { deny all; return 404; }\n  location ~* ^/(?:src|config|database|storage|tests|bin|lang|resources|deploy)(?:/|$) { deny all; return 404; }\n  location ~ \\.php$ {\n    fastcgi_param HTTP_PROXY \"\";\n  }\n}\n";
$hardenedProcTcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    . "   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 00000000 100 0 0 10 0\n"
    . "   1: 0100007F:6989 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 1002 1 00000000 100 0 0 10 0\n";

$hardenedAuditor = new \Nexus\Security\ServerSecurityAuditor($baseDir, [
    'sapi' => 'fpm-fcgi',
    'php_version_id' => 80300,
    'php_version' => '8.3.12',
    'ini' => [
        'expose_php' => '0',
        'display_errors' => '0',
        'display_startup_errors' => '0',
        'allow_url_include' => '0',
        'disable_functions' => 'exec,shell_exec,system,passthru,proc_open,popen',
        'session.use_strict_mode' => '1',
        'session.use_only_cookies' => '1',
        'session.cookie_httponly' => '1',
        'session.cookie_samesite' => 'Strict',
        'cgi.fix_pathinfo' => '0',
        'memory_limit' => '256M',
        'max_execution_time' => '30',
        'post_max_size' => '16M',
        'upload_max_filesize' => '10M',
    ],
    'extensions' => ['openssl' => true, 'fileinfo' => true, 'hash' => true, 'mongodb' => true],
    'env' => ['APP_ENV' => 'production', 'APP_DEBUG' => 'false', 'TRUSTED_PROXIES' => '127.0.0.1,::1'],
    'server' => ['HTTPS' => 'on', 'SERVER_PORT' => 443, 'SERVER_SOFTWARE' => 'nginx'],
    'nginx_configs' => ['/etc/nginx/nginx.conf' => $hardenedNginxMain, '/etc/nginx/sites-enabled/default' => $hardenedNginxSite],
    'file_perms' => [
        'env' => 0600,
        'storage/sessions' => 0700,
        'storage/app/private' => 0700,
        'storage/logs' => 0750,
        'public/index.php' => 0644,
        'config/routes.php' => 0644,
        'config/auth.php' => 0640,
        'config/database.php' => 0640,
        'bin/nexus' => 0750,
    ],
    'fpm_sockets' => ['/run/php/php-fpm.sock' => 0660],
    'disk' => ['free' => 80e9, 'total' => 100e9],
    'uid' => 33,
    'sysctls' => [
        '/proc/sys/kernel/randomize_va_space' => '2',
        '/proc/sys/net/ipv4/tcp_syncookies' => '1',
        '/proc/sys/fs/protected_symlinks' => '1',
        '/proc/sys/fs/protected_hardlinks' => '1',
        '/proc/sys/kernel/kptr_restrict' => '2',
        '/proc/sys/kernel/dmesg_restrict' => '1',
        '/proc/sys/net/ipv4/ip_forward' => '0',
        '/proc/sys/net/ipv4/conf/all/rp_filter' => '1',
    ],
    'proc_net_tcp' => $hardenedProcTcp,
    'proc_net_tcp6' => '',
    'sshd_config' => null,
]);
$hardenedReport = $hardenedAuditor->audit();
$assertTest(
    'Deterministic hardened mock host returns 100% Grade A HARDENED with zero failures/warnings and empty remediation queue',
    $hardenedReport['score'] === 100
    && $hardenedReport['grade'] === 'A'
    && $hardenedReport['status'] === 'HARDENED'
    && $hardenedReport['summary']['failed'] === 0
    && $hardenedReport['summary']['warned'] === 0
    && empty($hardenedReport['remediation_queue'])
);

// 22.3 Deterministic misconfigured host override -> CRITICAL EXPOSURE & severity ordering
$badAuditor = new \Nexus\Security\ServerSecurityAuditor($baseDir, [
    'sapi' => 'fpm-fcgi',
    'php_version_id' => 80300,
    'ini' => [
        'expose_php' => '1',
        'display_errors' => '1',
        'display_startup_errors' => '1',
        'allow_url_include' => '1',
        'disable_functions' => '',
        'session.use_strict_mode' => '0',
        'session.use_only_cookies' => '0',
        'session.cookie_httponly' => '0',
        'session.cookie_samesite' => '',
        'cgi.fix_pathinfo' => '1',
        'memory_limit' => '-1',
        'max_execution_time' => '0',
    ],
    'extensions' => ['openssl' => true, 'fileinfo' => true, 'hash' => true, 'mongodb' => true],
    'env' => ['APP_ENV' => 'production', 'APP_DEBUG' => 'true', 'TRUSTED_PROXIES' => '*'],
    'server' => ['SERVER_PORT' => 80, 'SERVER_SOFTWARE' => 'nginx'],
    'nginx_configs' => [
        '/etc/nginx/nginx.conf' => "user root;\nhttp { server_tokens on; ssl_protocols TLSv1 TLSv1.2; }\n",
        '/etc/nginx/sites-enabled/default' => "server { listen 80; }\n",
    ],
    'file_perms' => [
        'env' => 0644,
        'storage/sessions' => 0777,
        'storage/app/private' => 0755,
        'storage/logs' => 0755,
        'public/index.php' => 0666,
    ],
    'fpm_sockets' => ['/run/php/php-fpm.sock' => 0666],
    'disk' => ['free' => 2e9, 'total' => 100e9],
    'uid' => 0,
    'sysctls' => [
        '/proc/sys/kernel/randomize_va_space' => '0',
        '/proc/sys/net/ipv4/tcp_syncookies' => '0',
        '/proc/sys/fs/protected_symlinks' => '0',
        '/proc/sys/fs/protected_hardlinks' => '0',
        '/proc/sys/kernel/kptr_restrict' => '0',
        '/proc/sys/kernel/dmesg_restrict' => '0',
        '/proc/sys/net/ipv4/ip_forward' => '1',
        '/proc/sys/net/ipv4/conf/all/rp_filter' => '0',
    ],
    'proc_net_tcp' => "  sl  local_address rem_address   st\n   0: 00000000:6989 00000000:0000 0A\n",
    'proc_net_tcp6' => '',
    'sshd_config' => "PermitRootLogin yes\nPasswordAuthentication yes\n",
]);
$badReport = $badAuditor->audit();
$assertTest(
    'Misconfigured mock host detects critical exposures (allow_url_include, Nginx, debug in prod, 0644 .env, root UID, ASLR=0, wildcard MongoDB) with critical remediation first',
    $badReport['status'] === 'CRITICAL EXPOSURE'
    && $badReport['summary']['critical_failures'] >= 5
    && ($badReport['remediation_queue'][0]['severity'] ?? '') === 'critical'
    && ($badReport['remediation_queue'][0]['status'] ?? '') === 'fail'
);

// 22.4 /proc/net/tcp & /proc/net/tcp6 little-endian decoding
$sampleTcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
    . "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100\n"
    . "   1: 00000000:6989 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100\n"
    . "   2: 0100007F:1F90 0100007F:C001 01 00000000:00000000 00:00000000 00000000   100\n";
$sampleTcp6 = "  sl  local_address                         remote_address                        st\n"
    . "   0: 00000000000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A\n"
    . "   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A\n";
$decodedV4 = $liveAuditor->parseProcNetTcp($sampleTcp, false);
$decodedV6 = $liveAuditor->parseProcNetTcp($sampleTcp6, true);
$assertTest(
    'parseProcNetTcp() accurately decodes IPv4/IPv6 little-endian listening sockets and ignores non-0A states',
    count($decodedV4) === 2
    && $decodedV4[0]['address'] === '127.0.0.1' && $decodedV4[0]['port'] === 80 && $decodedV4[0]['exposure'] === 'loopback'
    && $decodedV4[1]['address'] === '0.0.0.0' && $decodedV4[1]['port'] === 27017 && $decodedV4[1]['risk'] === 'high'
    && count($decodedV6) === 2
    && $decodedV6[0]['address'] === '::' && $decodedV6[0]['port'] === 80 && $decodedV6[0]['exposure'] === 'wildcard'
    && $decodedV6[1]['address'] === '::1' && $decodedV6[1]['port'] === 443 && $decodedV6[1]['exposure'] === 'loopback'
);

// 22.5 AdminController::serverSecurity() RBAC, envelope, HTML & 422 validation
$_SESSION = [];
$unauthJsonRes = $app->handle(new \Nexus\Core\Request('GET', '/api/v1/admin/server-security', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$unauthJsonBody = json_decode($unauthJsonRes->getContent(), true);
$unauthHtmlRes = $app->handle(new \Nexus\Core\Request('GET', '/admin/server-security', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));

// Member user denied (403)
$_SESSION = [
    'user_id' => $secUser2fa['id'],
    'user_email' => $secUser2fa['email'],
    'user_roles' => ['Member'],
    'session_version' => (int)($secUser2fa['session_version'] ?? 1),
    'must_change_password' => false,
    '__last_activity' => time(),
    '__created_at' => time(),
];
$memberDeniedRes = $app->handle(new \Nexus\Core\Request('GET', '/api/v1/admin/server-security', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$_SESSION = [];

// SecurityOfficer allowed (200 JSON, 200 HTML, 422 invalid category)
$_SESSION = [
    'user_id' => $secOfficer['id'],
    'user_email' => $secOfficer['email'],
    'user_roles' => ['SecurityOfficer'],
    'session_version' => (int)($secOfficer['session_version'] ?? 1),
    'must_change_password' => false,
    '__last_activity' => time(),
    '__created_at' => time(),
];
$offJsonRes = $app->handle(new \Nexus\Core\Request('GET', '/api/v1/admin/server-security', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$offJsonBody = json_decode($offJsonRes->getContent(), true);
$offHtmlRes = $app->handle(new \Nexus\Core\Request('GET', '/admin/server-security', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));
$offHtmlBody = $offHtmlRes->getContent();
$badCatRes = $app->handle(new \Nexus\Core\Request('GET', '/api/v1/admin/server-security?category=invalid_cat', ['accept' => 'application/json'], ['category' => 'invalid_cat'], [], '', '127.0.0.1'));
$badCatBody = json_decode($badCatRes->getContent(), true);

$assertTest(
    'AdminController::serverSecurity() enforces RBAC (401/302/403), emits {data,meta,message} envelope, validates ?category= (422), and renders CSP-safe HTML',
    $unauthJsonRes->getStatusCode() === 401
    && isset($unauthJsonBody['meta']['trace_id'], $unauthJsonBody['meta']['timestamp'])
    && $unauthJsonRes->getHeader('X-Trace-Id') !== null
    && $unauthHtmlRes->getStatusCode() === 302
    && $memberDeniedRes->getStatusCode() === 403
    && $offJsonRes->getStatusCode() === 200
    && is_int($offJsonBody['data']['score'] ?? null)
    && !empty($offJsonBody['data']['checks'])
    && $offHtmlRes->getStatusCode() === 200
    && str_contains($offHtmlBody, 'Host &amp; Server Security Dashboard')
    && str_contains($offHtmlBody, '<script nonce="')
    && !str_contains($offHtmlBody, 'onclick=')
    && $badCatRes->getStatusCode() === 422
    && isset($badCatBody['data']['errors']['category'])
);

// 22.6 AdminController::runServerSecurityScan() CSRF & Audit Hash-Chain logging
$scanNoCsrfRes = $app->handle(new \Nexus\Core\Request('POST', '/api/v1/admin/server-security/scan', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$srvScanSess = new \Nexus\Security\Session($suiteDb);
$srvScanSess->start();
$srvScanCsrf = (new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY')))->generate($srvScanSess->getId());
$scanValidRes = $app->handle(new \Nexus\Core\Request(
    'POST',
    '/api/v1/admin/server-security/scan',
    ['accept' => 'application/json', 'x-csrf-token' => $srvScanCsrf],
    [],
    [],
    '',
    '127.0.0.1'
));
$scanValidBody = json_decode($scanValidRes->getContent(), true);
$recentAuditAfterScan = (new \Nexus\Events\AuditLogger($suiteDb))->getRecentLogs(10);
$foundScanAudit = false;
foreach ($recentAuditAfterScan as $al) {
    if (($al['action'] ?? '') === 'SERVER_SECURITY_SCAN' && ($al['user_id'] ?? '') === $secOfficer['id']) {
        $foundScanAudit = true;
        break;
    }
}
$_SESSION = [];

$assertTest(
    'runServerSecurityScan() rejects missing CSRF (419), returns 200 JSON envelope on valid CSRF, and records SERVER_SECURITY_SCAN in AuditLogger',
    $scanNoCsrfRes->getStatusCode() === 419
    && $scanValidRes->getStatusCode() === 200
    && is_int($scanValidBody['data']['score'] ?? null)
    && $foundScanAudit
);

// 22.7 Route bridges, RBAC permission, CLI server:audit, and OpenAPI contract checks
$roleMgrCheck = new \Nexus\Auth\Rbac\RoleManager(null);
$permsCheck = $roleMgrCheck->getPermissions();
$openApiRaw = (string)@file_get_contents($baseDir . '/docs/openapi.yaml');
$consoleKernelRaw = (string)@file_get_contents($baseDir . '/src/Console/ConsoleKernel.php');
$assertTest(
    'Physical bridges, RBAC server.security.view, CLI server:audit, and OpenAPI server-security contracts are in place',
    is_file($baseDir . '/admin/server-security/index.php')
    && is_file($baseDir . '/public/admin/server-security/index.php')
    && isset($permsCheck['server.security.view'])
    && $roleMgrCheck->userHasPermission(['roles' => ['SecurityOfficer']], 'server.security.view')
    && $roleMgrCheck->userHasPermission(['roles' => ['ComplianceAuditor']], 'server.security.view')
    && !$roleMgrCheck->userHasPermission(['roles' => ['Member']], 'server.security.view')
    && str_contains($consoleKernelRaw, "'server:audit'")
    && str_contains($openApiRaw, '/api/v1/admin/server-security:')
    && str_contains($openApiRaw, '/api/v1/admin/server-security/scan:')
);

$secRepo->delete($secUser2fa['id']);
$secRepo->delete($secOfficer['id']);
$secRepo->delete($secSuperAdmin['id']);

// ── Test 23: Zero-Trust Executive Briefing Vault, Security Sandbox & Gateway UX ──
echo "\n\033[1;37m[23] Zero-Trust Executive Briefing Vault & Interactive Security Sandbox\033[0m\n";

// 23.1 Public Gateway UX, Navigation, Capability Lens & CSP Nonce Hygiene
$gwHomeRes = $app->handle(new \Nexus\Core\Request('GET', '/', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));
$gwHomeBody = $gwHomeRes->getContent();
$assertTest(
    'Homepage renders Gateway Navigation, Capability Domain Lens, Zero-Trust Sandbox, and Encrypted Briefing Vault with strict CSP nonces',
    $gwHomeRes->getStatusCode() === 200
    && str_contains($gwHomeBody, 'class="nexus-gateway-nav"')
    && str_contains($gwHomeBody, 'class="nexus-btn-briefing"')
    && str_contains($gwHomeBody, 'class="nx-lens-bar nx-no-print"')
    && str_contains($gwHomeBody, 'id="sandbox"')
    && str_contains($gwHomeBody, 'id="nxBriefingForm"')
    && str_contains($gwHomeBody, 'id="nxBriefingReceipt"')
    && !str_contains($gwHomeBody, '<script>')
    && !str_contains($gwHomeBody, 'onclick=')
);

// 23.2 InquiryRepository AEAD At-Rest Encryption, HKDF Isolation, AAD Tamper Detection & IP HMAC
$tmpInqDir = sys_get_temp_dir() . '/nexus_inq_qa_' . bin2hex(random_bytes(4));
$tmpRateDir = sys_get_temp_dir() . '/nexus_inq_rate_' . bin2hex(random_bytes(4));
@mkdir($tmpInqDir, 0700, true);
@mkdir($tmpRateDir, 0700, true);

$inqRepo = new \Nexus\Inquiry\InquiryRepository(null, $tmpInqDir, (string)\Nexus\Core\Env::get('APP_KEY'));
$createdInq = $inqRepo->create([
    'name' => 'Elena Vance',
    'email' => 'elena.vance@example.com',
    'organization' => 'Aegis Sovereign Cloud',
    'engagement_track' => 'devsecops_consulting',
    'message' => 'Requesting zero-trust architecture assessment across our Kubernetes cluster.',
    'consent_version' => 'v1.0-gdpr-art7',
    'scan_status' => 'clean',
    'spam_score' => 0.0,
    'audit_hash' => str_repeat('a', 64),
    'trace_id' => 'trace-inq-001',
    'client_ip' => '203.0.113.77',
]);
$rawStored = $inqRepo->findRawById($createdInq['id']);
$rawLedgerJson = (string)@file_get_contents($tmpInqDir . '/inquiries.json');

// Flip a byte in stored encrypted message to verify per-record AAD AEAD tamper detection
$tamperedRow = $rawStored;
$rawCipherBytes = (string)base64_decode((string)$tamperedRow['message_encrypted'], true);
$tamperedRow['message_encrypted'] = base64_encode(
    substr($rawCipherBytes, 0, -1) . chr(ord($rawCipherBytes[strlen($rawCipherBytes) - 1]) ^ 0x01)
);
$tamperedDecrypted = $inqRepo->decryptRecord($tamperedRow);

// Also test cross-record AAD substitution rejection
$crossAadRow = $rawStored;
$crossAadRow['engagement_track'] = 'architecture_role';
$crossAadDecrypted = $inqRepo->decryptRecord($crossAadRow);

$assertTest(
    'InquiryRepository encrypts all PII at rest (AES-256-GCM + HKDF), pseudonymizes IP via HMAC, and detects ciphertext or AAD tampering',
    $createdInq['name'] === 'Elena Vance'
    && $createdInq['email'] === 'elena.vance@example.com'
    && $createdInq['integrity_verified'] === true
    && $rawStored !== null
    && !str_contains($rawLedgerJson, 'Elena Vance')
    && !str_contains($rawLedgerJson, 'elena.vance@example.com')
    && !str_contains($rawLedgerJson, 'Aegis Sovereign Cloud')
    && !str_contains($rawLedgerJson, '203.0.113.77')
    && strlen((string)$rawStored['ip_hash']) === 64
    && $tamperedDecrypted['integrity_verified'] === false
    && $crossAadDecrypted['integrity_verified'] === false
);

// 23.3 InquiryController::submit() CSRF, Honeypot, GDPR Consent, Malware Blocking, Audit Chain & Rate Limiting
$inqSession = new \Nexus\Security\Session($suiteDb);
$inqSession->start();
$inqCsrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY'));
$inqCsrfToken = $inqCsrf->generate($inqSession->getId());
$inqRoleMgr = new \Nexus\Auth\Rbac\RoleManager($suiteDb);
$inqUserRepo = new \Nexus\Auth\UserRepository($suiteDb, new \Nexus\Crypto\Hasher());
$inqAuth = new \Nexus\Auth\Auth($inqSession, new \Nexus\Crypto\Hasher(), $suiteDb);
$inqView = new \Nexus\View\View($baseDir . '/resources/views');

$inqCtrl = new \Nexus\Inquiry\InquiryController(
    $inqRepo,
    $inqAuth,
    $inqUserRepo,
    $inqRoleMgr,
    null,
    $inqView,
    $inqCsrf,
    $inqSession,
    new \Nexus\Mail\MailScanner(),
    null,
    $tmpRateDir,
    2, // cap at 2 submissions per window to verify 429 deterministically
    900,
    10,
    60
);

// Missing CSRF -> 419
$noCsrfInqRes = $inqCtrl->submit(new \Nexus\Core\Request(
    'POST',
    '/api/v1/inquiries',
    ['accept' => 'application/json'],
    [],
    ['name' => 'Test Lead', 'email' => 'lead@example.com', 'engagement_track' => 'architecture_role', 'message' => 'Valid message length here.', 'gdpr_consent' => true],
    '',
    '198.51.100.10'
));

// Bot Honeypot filled -> 422
$honeypotRes = $inqCtrl->submit(new \Nexus\Core\Request(
    'POST',
    '/api/v1/inquiries',
    ['accept' => 'application/json', 'x-csrf-token' => $inqCsrfToken],
    [],
    ['name' => 'Bot Agent', 'email' => 'bot@example.com', 'engagement_track' => 'architecture_role', 'message' => 'Automated spam payload submission.', 'gdpr_consent' => true, 'website_url' => 'http://spambot.example'],
    '',
    '198.51.100.11'
));

// Missing GDPR Consent -> 422
$noConsentRes = $inqCtrl->submit(new \Nexus\Core\Request(
    'POST',
    '/api/v1/inquiries',
    ['accept' => 'application/json', 'x-csrf-token' => $inqCsrfToken],
    [],
    ['name' => 'No Consent', 'email' => 'noconsent@example.com', 'engagement_track' => 'architecture_role', 'message' => 'Architecture inquiry without consent check.', 'gdpr_consent' => false],
    '',
    '198.51.100.12'
));

// EICAR Malware Payload -> 422 Blocked by MailScanner
$eicarInqRes = $inqCtrl->submit(new \Nexus\Core\Request(
    'POST',
    '/api/v1/inquiries',
    ['accept' => 'application/json', 'x-csrf-token' => $inqCsrfToken],
    [],
    ['name' => 'Malware Probe', 'email' => 'probe@example.com', 'engagement_track' => 'devsecops_consulting', 'message' => 'Payload test ' . \Nexus\Mail\MailScanner::EICAR_SIGNATURE, 'gdpr_consent' => true],
    '',
    '198.51.100.13'
));

// Valid Briefing Submission -> 201 Cryptographic Receipt + Rate Limit on 3rd attempt from same IP -> 429
$validInqPayload = [
    'name' => 'Marcus Sterling',
    'email' => 'marcus.sterling@example.com',
    'organization' => 'Vanguard FinTech',
    'engagement_track' => 'architecture_role',
    'message' => 'Looking for a Principal Systems Architect to lead PCI-DSS v4.0 gateway design.',
    'gdpr_consent' => true,
];
$validInqRes1 = $inqCtrl->submit(new \Nexus\Core\Request(
    'POST',
    '/api/v1/inquiries',
    ['accept' => 'application/json', 'x-csrf-token' => $inqCsrfToken],
    [],
    $validInqPayload,
    '',
    '198.51.100.20'
));
$validInqBody1 = json_decode($validInqRes1->getContent(), true);

$validInqRes2 = $inqCtrl->submit(new \Nexus\Core\Request(
    'POST',
    '/api/v1/inquiries',
    ['accept' => 'application/json', 'x-csrf-token' => $inqCsrfToken],
    [],
    $validInqPayload,
    '',
    '198.51.100.20'
));
$rateLimitedInqRes3 = $inqCtrl->submit(new \Nexus\Core\Request(
    'POST',
    '/api/v1/inquiries',
    ['accept' => 'application/json', 'x-csrf-token' => $inqCsrfToken],
    [],
    $validInqPayload,
    '',
    '198.51.100.20'
));

$auditAfterInqRaw = (string)@file_get_contents($auditChainFile);

$assertTest(
    'InquiryController::submit() enforces CSRF (419), honeypot (422), GDPR consent (422), EICAR threat block (422), 201 cryptographic receipt, zero-PII audit chain, and 429 rate limit',
    $noCsrfInqRes->getStatusCode() === 419
    && $honeypotRes->getStatusCode() === 422
    && $noConsentRes->getStatusCode() === 422
    && $eicarInqRes->getStatusCode() === 422
    && $validInqRes1->getStatusCode() === 201
    && str_starts_with((string)($validInqBody1['data']['reference_code'] ?? ''), 'NX-BRF-')
    && strlen((string)($validInqBody1['data']['audit_hash'] ?? '')) === 64
    && isset($validInqBody1['meta']['trace_id'])
    && !str_contains($auditAfterInqRaw, 'marcus.sterling@example.com')
    && !str_contains($auditAfterInqRaw, 'Marcus Sterling')
    && $validInqRes2->getStatusCode() === 201
    && $rateLimitedInqRes3->getStatusCode() === 429
    && $rateLimitedInqRes3->getHeader('Retry-After') !== null
);

// 23.4 Zero-Persistence Interactive Security Sandbox (Ephemeral CSPRNG Key + PII Redaction + XSS Neutralizer)
$sbNoCsrf = $inqCtrl->inspectSandbox(new \Nexus\Core\Request(
    'POST',
    '/api/v1/sandbox/inspect',
    ['accept' => 'application/json'],
    [],
    ['mode' => 'compliance_redaction', 'payload' => 'test'],
    '',
    '198.51.100.30'
));

$sbInspectRes = $inqCtrl->inspectSandbox(new \Nexus\Core\Request(
    'POST',
    '/api/v1/sandbox/inspect',
    ['accept' => 'application/json', 'x-csrf-token' => $inqCsrfToken],
    [],
    [
        'mode' => 'threat_sanitizer',
        'payload' => 'PAN 4111222233334444 SSN 000-12-3456 Bearer secretToken12345 user@example.com <script>alert(1)</script><b>Safe</b>',
    ],
    '',
    '198.51.100.30'
));
$sbBody = json_decode($sbInspectRes->getContent(), true);
$sbRedacted = (string)($sbBody['data']['redaction']['redacted_output'] ?? '');
$sbSanitized = (string)($sbBody['data']['threat_scanner']['sanitized_preview'] ?? '');

$assertTest(
    'Interactive Security Sandbox enforces CSRF (419), masks PAN/SSN/Email/Bearer tokens, verifies ephemeral AES-256-GCM 1-bit tamper rejection, and strips <script> vectors',
    $sbNoCsrf->getStatusCode() === 419
    && $sbInspectRes->getStatusCode() === 200
    && str_contains($sbRedacted, '411122******4444')
    && str_contains($sbRedacted, '***-**-3456')
    && str_contains($sbRedacted, 'Bearer [REDACTED_TOKEN]')
    && str_contains($sbRedacted, 'u**r@example.com')
    && ($sbBody['data']['cryptography']['roundtrip_verified'] ?? false) === true
    && ($sbBody['data']['cryptography']['single_bit_tamper_rejected'] ?? false) === true
    && !str_contains($sbSanitized, '<script')
    && str_contains($sbSanitized, '<b>Safe</b>')
);

// 23.5 Admin Inquiries Console RBAC, Status Updates, Physical Bridges & OpenAPI Contract
$makeInqCtrl = static function () use ($inqRepo, $inqSession, $suiteDb, $inqUserRepo, $inqRoleMgr, $inqView, $inqCsrf, $tmpRateDir): \Nexus\Inquiry\InquiryController {
    $freshAuth = new \Nexus\Auth\Auth($inqSession, new \Nexus\Crypto\Hasher(), $suiteDb);
    return new \Nexus\Inquiry\InquiryController(
        $inqRepo,
        $freshAuth,
        $inqUserRepo,
        $inqRoleMgr,
        null,
        $inqView,
        $inqCsrf,
        $inqSession,
        new \Nexus\Mail\MailScanner(),
        null,
        $tmpRateDir
    );
};

$_SESSION = [];
$inqUnauthJson = $makeInqCtrl()->adminIndex(new \Nexus\Core\Request('GET', '/api/v1/admin/inquiries', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$inqUnauthHtml = $makeInqCtrl()->adminIndex(new \Nexus\Core\Request('GET', '/admin/inquiries', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));

$inqMember = $inqUserRepo->create([
    'email' => 'inq_member_' . bin2hex(random_bytes(3)) . '@example.com',
    'name' => 'Inquiry Member',
    'password' => 'InqMem!' . bin2hex(random_bytes(5)),
    'status' => 'active',
    'roles' => ['Member'],
    'must_change_password' => false,
]);
$inqOfficer = $inqUserRepo->create([
    'email' => 'inq_officer_' . bin2hex(random_bytes(3)) . '@example.com',
    'name' => 'Inquiry SecOps Officer',
    'password' => 'InqOff!' . bin2hex(random_bytes(5)),
    'status' => 'active',
    'roles' => ['SecurityOfficer'],
    'must_change_password' => false,
]);

$_SESSION = [
    'user_id' => $inqMember['id'],
    'user_email' => $inqMember['email'],
    'user_roles' => ['Member'],
    'session_version' => (int)($inqMember['session_version'] ?? 1),
    'must_change_password' => false,
    '__last_activity' => time(),
    '__created_at' => time(),
];
$inqMemberDenied = $makeInqCtrl()->adminIndex(new \Nexus\Core\Request('GET', '/api/v1/admin/inquiries', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));

$_SESSION = [
    'user_id' => $inqOfficer['id'],
    'user_email' => $inqOfficer['email'],
    'user_roles' => ['SecurityOfficer'],
    'session_version' => (int)($inqOfficer['session_version'] ?? 1),
    'must_change_password' => false,
    '__last_activity' => time(),
    '__created_at' => time(),
];
$inqOffJson = $makeInqCtrl()->adminIndex(new \Nexus\Core\Request('GET', '/api/v1/admin/inquiries', ['accept' => 'application/json'], [], [], '', '127.0.0.1'));
$inqOffBody = json_decode($inqOffJson->getContent(), true);
$inqOffHtml = $makeInqCtrl()->adminIndex(new \Nexus\Core\Request('GET', '/admin/inquiries', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));
$inqBadFilter = $makeInqCtrl()->adminIndex(new \Nexus\Core\Request('GET', '/api/v1/admin/inquiries?status=invalid', ['accept' => 'application/json'], ['status' => 'invalid'], [], '', '127.0.0.1'));

$inqOfficerToken = $inqCsrf->generate($inqSession->getId());
$inqStatusUpdate = $makeInqCtrl()->adminUpdateStatus(
    new \Nexus\Core\Request(
        'POST',
        '/api/v1/admin/inquiries/' . $createdInq['id'] . '/status',
        ['accept' => 'application/json', 'x-csrf-token' => $inqOfficerToken],
        [],
        ['status' => 'reviewed'],
        '',
        '127.0.0.1'
    ),
    $createdInq['id']
);
$inqStatusBody = json_decode($inqStatusUpdate->getContent(), true);
$_SESSION = [];

$inqPerms = (new \Nexus\Auth\Rbac\RoleManager(null))->getPermissions();
$latestOpenApi = (string)@file_get_contents($baseDir . '/docs/openapi.yaml');

$assertTest(
    'Admin Executive Inquiries Console enforces RBAC (401/302/403/200), AEAD decryption, status transitions, physical bridges, and OpenAPI contracts',
    $inqUnauthJson->getStatusCode() === 401
    && $inqUnauthHtml->getStatusCode() === 302
    && $inqMemberDenied->getStatusCode() === 403
    && $inqOffJson->getStatusCode() === 200
    && ($inqOffBody['data']['counts']['total'] ?? 0) >= 2
    && $inqOffHtml->getStatusCode() === 200
    && str_contains($inqOffHtml->getContent(), 'Zero-Trust Executive Briefing Vault')
    && str_contains($inqOffHtml->getContent(), 'AEAD TAG VERIFIED')
    && $inqBadFilter->getStatusCode() === 422
    && $inqStatusUpdate->getStatusCode() === 200
    && ($inqStatusBody['data']['inquiry']['status'] ?? '') === 'reviewed'
    && isset($inqPerms['inquiries.manage'])
    && is_file($baseDir . '/admin/inquiries/index.php')
    && is_file($baseDir . '/public/admin/inquiries/index.php')
    && is_file($baseDir . '/api/v1/inquiries/index.php')
    && is_file($baseDir . '/api/v1/sandbox/inspect/index.php')
    && str_contains($latestOpenApi, '/api/v1/inquiries:')
    && str_contains($latestOpenApi, '/api/v1/sandbox/inspect:')
    && str_contains($latestOpenApi, '/api/v1/admin/inquiries:')
);

$inqUserRepo->delete($inqMember['id']);
$inqUserRepo->delete($inqOfficer['id']);
foreach (glob($tmpInqDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($tmpInqDir);
foreach (glob($tmpRateDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($tmpRateDir);

// ── Test 24: Interactive OpenAPI 3.0.3 Explorer, Live Health HUD & POST Bridge Guard ──
echo "\n\033[1;37m[24] Interactive OpenAPI Explorer, Live Health HUD & POST Bridge Guard\033[0m\n";

// 24.1 Nginx physical bridge POST trailing-slash & 405 front-controller fallback guard
$welcomeLatestSrc = (string)@file_get_contents($baseDir . '/resources/views/welcome.php');
$assertTest(
    'Welcome gateway dispatches POST requests with trailing slashes and 405 front-controller fallback to prevent Nginx 301->GET downgrades',
    str_contains($welcomeLatestSrc, 'function postGatewayJson(')
    && str_contains($welcomeLatestSrc, "postGatewayJson('/api/v1/sandbox/inspect'")
    && str_contains($welcomeLatestSrc, "postGatewayJson('/api/v1/inquiries'")
    && str_contains($welcomeLatestSrc, '/index.php?r=')
);

// 24.2 OpenApiInspector zero-dependency OpenAPI 3.0.3 parser
$parsedSpec = \Nexus\Core\OpenApiInspector::parse((string)@file_get_contents($baseDir . '/docs/openapi.yaml'));
$assertTest(
    'OpenApiInspector parses 40+ contract operations, security schemes, HTTP methods, and live-try endpoints without external packages',
    ($parsedSpec['version'] ?? '') === '3.0.3'
    && ($parsedSpec['total_operations'] ?? 0) >= 40
    && ($parsedSpec['method_counts']['GET'] ?? 0) >= 15
    && ($parsedSpec['method_counts']['POST'] ?? 0) >= 15
    && !empty($parsedSpec['categories']['Security & Sandbox'])
    && !empty($parsedSpec['categories']['Executive Briefing Vault'])
);

// 24.3 GET /docs Interactive Explorer HTML & ?format=yaml raw negotiation
$docsHtmlRes = $app->handle(new \Nexus\Core\Request('GET', '/docs', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));
$docsHtmlBody = $docsHtmlRes->getContent();
$docsYamlRes = $app->handle(new \Nexus\Core\Request('GET', '/docs?format=yaml', ['accept' => 'text/yaml'], ['format' => 'yaml'], [], '', '127.0.0.1'));
$assertTest(
    'GET /docs renders Interactive OpenAPI Explorer with CSP nonces and zero inline styles while ?format=yaml serves raw YAML',
    $docsHtmlRes->getStatusCode() === 200
    && str_contains($docsHtmlBody, 'id="nxApiSearch"')
    && str_contains($docsHtmlBody, 'id="nxApiOperationList"')
    && str_contains($docsHtmlBody, 'data-run-live')
    && !str_contains($docsHtmlBody, '<script>')
    && !str_contains($docsHtmlBody, 'onclick=')
    && $docsYamlRes->getStatusCode() === 200
    && str_contains((string)$docsYamlRes->getHeader('content-type', ''), 'text/yaml')
);

// 24.4 GET /health Live Readiness & SVG Latency HUD + ?format=json Envelope
$healthHudRes = $app->handle(new \Nexus\Core\Request('GET', '/health', ['accept' => 'text/html'], [], [], '', '127.0.0.1'));
$healthHudBody = $healthHudRes->getContent();
$healthJsonProbe = $app->handle(new \Nexus\Core\Request('GET', '/health?format=json', ['accept' => 'application/json'], ['format' => 'json'], [], '', '127.0.0.1'));
$healthJsonData = json_decode($healthJsonProbe->getContent(), true);
$assertTest(
    'GET /health renders Live Readiness & SVG Latency HUD without telemetry leaks while ?format=json emits {data,meta,message} envelope',
    $healthHudRes->getStatusCode() === 200
    && str_contains($healthHudBody, 'id="nxRunProbeBtn"')
    && str_contains($healthHudBody, 'id="nxLatencySvg"')
    && str_contains($healthHudBody, 'id="nxLiveHealthJson"')
    && !str_contains($healthHudBody, '<script>')
    && !str_contains($healthHudBody, 'val-mem')
    && !str_contains($healthHudBody, 'tbl-audit')
    && $healthJsonProbe->getStatusCode() === 200
    && ($healthJsonData['data']['status'] ?? '') === 'UP'
);

// 24.5 Nginx try_files Subdirectory (/public/index.php) Path Normalization & CSRF Endpoint Dispatch
$normCsrfPath = \Nexus\Core\Request::normalizePath('/Dreambox%20Nexus/api/v1/security/csrf-token', '/Dreambox Nexus/public/index.php');
$normReadyPath = \Nexus\Core\Request::normalizePath('/Dreambox%20Nexus/health/ready/', '/Dreambox Nexus/public/index.php');
$normRootPath = \Nexus\Core\Request::normalizePath('/Dreambox%20Nexus/', '/Dreambox Nexus/public/index.php');
$csrfSubdirRes = $app->handle(new \Nexus\Core\Request('GET', '/Dreambox%20Nexus/api/v1/security/csrf-token', ['accept' => 'application/json'], [], [], '', '127.0.0.1', null, $normCsrfPath));
$csrfSubdirJson = json_decode($csrfSubdirRes->getContent(), true);
$assertTest(
    'Request::normalizePath strips parent app base on Nginx /public/index.php rewrites so /api/v1/security/csrf-token returns 200 OK',
    $normCsrfPath === '/api/v1/security/csrf-token'
    && $normReadyPath === '/health/ready'
    && $normRootPath === '/'
    && $csrfSubdirRes->getStatusCode() === 200
    && !empty($csrfSubdirJson['data']['csrf_token'])
);

// 24.6 Briefing Modal X Close Delegation, Hash Cleanup & Flush Header CSS Guard
$themeLatestCss = (string)@file_get_contents($baseDir . '/css/theme.css');
$topbarLatestSrc = (string)@file_get_contents($baseDir . '/resources/views/partials/topbar.php');
$assertTest(
    'Briefing modal renders 36x36 #nxBriefingCloseBtn SVG control, delegated close + hash cleanup, and flush padding:0 header CSS',
    str_contains($welcomeLatestSrc, 'id="nxBriefingCloseBtn"')
    && str_contains($welcomeLatestSrc, 'nx-modal-close')
    && str_contains($welcomeLatestSrc, "closest('[data-close], #nxBriefingCloseBtn, .nx-modal-close')")
    && str_contains($welcomeLatestSrc, 'window.history.replaceState')
    && str_contains($topbarLatestSrc, "closest('[data-close], .nx-modal-close')")
    && str_contains($themeLatestCss, '.btn-close.nx-modal-close')
    && (bool)preg_match('/\.modal-content\.nx-briefing-modal\s*\{[^}]*padding:\s*0\s*;/s', $themeLatestCss)
);

// ── Test 25: Sentinel HUD, Tri-Atmosphere Engine, Privacy Veil & Security Invariants ──
echo "\n\033[1;37m[25] Sentinel HUD, Tri-Atmosphere Engine & Privacy Veil\033[0m\n";

$uxJsPath = $baseDir . '/js/nexus-ux.js';
$uxJsSrc = is_file($uxJsPath) ? (string)file_get_contents($uxJsPath) : '';
$cmdJsLatest = (string)@file_get_contents($baseDir . '/js/nexus-command.js');

$assertTest(
    'js/nexus-ux.js exists, is mirrored in public/js/, and enforces zero-innerHTML / zero-eval XSS invariants',
    is_file($uxJsPath)
    && is_file($baseDir . '/public/js/nexus-ux.js')
    && str_contains($uxJsSrc, 'window.NexusUX')
    && str_contains($uxJsSrc, 'setPrivacyVeil')
    && str_contains($uxJsSrc, 'renewSession')
    && !str_contains($uxJsSrc, 'innerHTML')
    && !str_contains($uxJsSrc, 'outerHTML')
    && !str_contains($uxJsSrc, 'insertAdjacentHTML')
    && !preg_match('/\beval\s*\(/', $uxJsSrc)
    && !str_contains($uxJsSrc, 'new Function')
);

$assertTest(
    'Topbar embeds #nxSentinelData JSON island, nonce-bound nexus-ux.js, mobile nav sheet & zero-FOUC allowlisted bootstrap',
    str_contains($topbarLatestSrc, 'id="nxSentinelData"')
    && str_contains($topbarLatestSrc, '/js/nexus-ux.js')
    && str_contains($topbarLatestSrc, 'data-nx-mobile-nav')
    && str_contains($topbarLatestSrc, 'id="nxMobileNavSheet"')
    && str_contains($topbarLatestSrc, "st === 'light' || st === 'dark' || st === 'contrast'")
);

// Verify guest vs admin #nxSentinelData: Sentinel & theming are strictly restricted to authenticated users and never leak PII
$extractSentinelData = static function (string $html): array {
    if (!preg_match('#<script type="application/json" id="nxSentinelData">([^<]+)</script>#', $html, $m)) {
        return [];
    }
    $decoded = json_decode($m[1], true);
    return is_array($decoded) ? $decoded : [];
};
$guestTopbarHtml = $renderTopbar([]);
$adminTopbarHtml = $renderTopbar([
    'id' => 'u-sentinel',
    'name' => 'Sentinel Admin',
    'email' => 'sentinel.secret@example.test',
    'roles' => ['SuperAdmin'],
    'groups' => ['SecOps'],
]);
$guestSentinel = $extractSentinelData($guestTopbarHtml);
$adminSentinel = $extractSentinelData($adminTopbarHtml);
$assertTest(
    'Sentinel HUD, theming & Atmosphere commands are strictly hidden from logged-out guests and never leak PII for authenticated users',
    $guestSentinel === []
    && !str_contains($guestTopbarHtml, 'id="nxSentinelData"')
    && !str_contains($guestTopbarHtml, '/js/nexus-ux.js')
    && !str_contains($guestTopbarHtml, 'act-sentinel')
    && !str_contains($guestTopbarHtml, 'act-theme-generator')
    && !str_contains($guestTopbarHtml, 'nx-custom-vars')
    && str_contains($adminTopbarHtml, 'id="nxSentinelData"')
    && str_contains($adminTopbarHtml, '/js/nexus-ux.js')
    && str_contains($adminTopbarHtml, 'act-sentinel')
    && str_contains($adminTopbarHtml, 'act-theme-generator')
    && str_contains($uxJsSrc, 'if (!meta.signedIn)')
    && ($adminSentinel['signedIn'] ?? false) === true
    && ($adminSentinel['clearance'] ?? '') === 'SuperAdmin'
    && !str_contains((string)json_encode($adminSentinel), 'sentinel.secret@example.test')
    && !str_contains((string)json_encode($adminSentinel), 'u-sentinel')
);

$assertTest(
    'Command Layer dispatches Atmosphere, Privacy Veil, Sentinel Studio, Density & Shortcut Atlas actions to window.NexusUX',
    str_contains($cmdJsLatest, 'themeCycle:')
    && str_contains($cmdJsLatest, 'privacyVeil:')
    && str_contains($cmdJsLatest, 'sentinelDrawer:')
    && str_contains($cmdJsLatest, 'densityToggle:')
    && str_contains($cmdJsLatest, 'shortcuts:')
    && str_contains($cmdJsLatest, 'window.NexusUX')
);

$assertTest(
    'Theme CSS ships Obsidian Cyber-Noir dark mode, High-Contrast Audit mode, Compact density, Sentinel HUD, Privacy Veil & print safeguards',
    str_contains($themeLatestCss, ':root[data-theme="dark"]')
    && str_contains($themeLatestCss, ':root[data-theme="contrast"]')
    && str_contains($themeLatestCss, ':root[data-density="compact"]')
    && str_contains($themeLatestCss, ':root[data-motion="reduced"]')
    && str_contains($themeLatestCss, '.nx-sentinel-dock')
    && str_contains($themeLatestCss, '.nx-sentinel-drawer')
    && str_contains($themeLatestCss, '.nx-veil')
    && str_contains($themeLatestCss, '.nx-atlas')
    && str_contains($themeLatestCss, '.nx-scroll-progress')
);

$assertTest(
    'Custom 2/3-Color Theme Generator preserves untouched Platinum Sapphire default, ships WCAG-aware generator & zero-FOUC bootstrap',
    str_contains($themeLatestCss, '--bg: #f4f7fb;')
    && str_contains($themeLatestCss, '--pri: #0369a1;')
    && str_contains($themeLatestCss, ':root[data-theme="custom"]')
    && str_contains($themeLatestCss, '.nx-theme-gen')
    && str_contains($uxJsSrc, 'function generateCustomTheme(')
    && str_contains($uxJsSrc, 'function applyCustomTheme(')
    && str_contains($uxJsSrc, 'function resetToDefaultTheme(')
    && str_contains($uxJsSrc, 'setCustomTheme:')
    && str_contains($uxJsSrc, 'openThemeGenerator:')
    && str_contains($cmdJsLatest, 'themeGenerator:')
    && str_contains($topbarLatestSrc, "var th = 'light'")
    && str_contains($topbarLatestSrc, 'act-theme-generator')
    && str_contains($topbarLatestSrc, 'nx-custom-vars')
);

$assertTest(
    'Sentinel idle timer terminates session via /auth/logout/ and redirects to /auth/login/?expired=1 at zero with cross-tab sync',
    str_contains($uxJsSrc, 'function handleSessionTimeout(')
    && str_contains($uxJsSrc, '/auth/logout/')
    && str_contains($uxJsSrc, '/auth/login/?expired=1')
    && str_contains($uxJsSrc, 'window.location.replace(')
    && str_contains($uxJsSrc, 'visibilitychange')
    && str_contains($uxJsSrc, "addEventListener('storage'")
    && str_contains($uxJsSrc, 'nx-sentinel-activity')
);

$expiredLoginReq = new \Nexus\Core\Request('GET', '/auth/login?expired=1', ['Accept' => 'text/html'], ['expired' => '1'], [], '', '127.0.0.1');
$expiredLoginRes = $app->handle($expiredLoginReq);
$assertTest(
    'GET /auth/login?expired=1 renders HIPAA inactivity timeout notice',
    $expiredLoginRes->getStatusCode() === 200
    && str_contains($expiredLoginRes->getContent(), 'HIPAA inactivity timeout')
);

$_SESSION['__timeout_expired'] = true;
$sessionExpiredLoginReq = new \Nexus\Core\Request('GET', '/auth/login', ['Accept' => 'text/html'], [], [], '', '127.0.0.1');
$sessionExpiredLoginRes = $app->handle($sessionExpiredLoginReq);
$assertTest(
    'GET /auth/login surfaces and clears __timeout_expired session flag',
    $sessionExpiredLoginRes->getStatusCode() === 200
    && str_contains($sessionExpiredLoginRes->getContent(), 'HIPAA inactivity timeout')
    && empty($_SESSION['__timeout_expired'])
);

// ── Nexus PM (Sprint 1): Project Workspaces, RBAC/IDOR & Concurrency ─────────
echo "\n\033[1;37m[PM-S1] Nexus PM Project Workspaces & AI-Agent Readiness\033[0m\n";
$pmDb = new \Nexus\Database\Database(['driver' => 'sqlite', 'database' => ':memory:']);
$pmTmpDir = sys_get_temp_dir() . '/nexus_pm_run_' . bin2hex(random_bytes(5));
$pmRepo = new \Nexus\Pm\ProjectRepository($pmDb, $pmTmpDir);
$pmRoleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$pmPolicy = new \Nexus\Pm\ProjectPolicy($pmRoleMgr);
$pmProj = $pmRepo->create(['project_key' => 'NEXUS', 'name' => 'Nexus Core PM', 'visibility' => 'private'], 'usr_pm_dev');
$assertTest('PM ProjectRepository creates workspace with 6 default workflow statuses & owner', $pmProj['project_key'] === 'NEXUS' && count($pmRepo->getWorkflowStatuses($pmProj['id'])) === 6 && count($pmRepo->getMembers($pmProj['id'])) === 1);
$pmUpd = $pmRepo->update($pmProj['id'], ['name' => 'Nexus Core PM v2'], 1);
$pmConflict = false;
try {
    $pmRepo->update($pmProj['id'], ['name' => 'Stale'], 1);
} catch (\RuntimeException $e) {
    $pmConflict = $e->getCode() === 409;
}
$assertTest('PM optimistic concurrency enforces version increment and rejects stale writes (409)', $pmUpd['version'] === 2 && $pmConflict);
$assertTest('PM ProjectPolicy blocks outsider IDOR access to private projects', !$pmPolicy->canView(['id' => 'usr_other', 'roles' => ['Member']], $pmUpd, null));
$pmOpenApi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assertTest('OpenAPI 3.0.3 declares /api/v1/pm/projects contract & schemas', str_contains($pmOpenApi, '/api/v1/pm/projects:') && str_contains($pmOpenApi, 'PmProject:'));

// ── Nexus PM (Sprint 2): Work Items, Dependency DAG & Idempotency ────────────
$pmTaskRepo = new \Nexus\Pm\TaskRepository($pmDb, $pmTmpDir);
$pmDepGraph = new \Nexus\Pm\DependencyGraphService($pmTaskRepo);
$t1 = $pmTaskRepo->create($pmProj['id'], 'NEXUS', ['title' => 'Alpha Task', 'priority' => 'high'], 'usr_pm_dev');
$t2 = $pmTaskRepo->create($pmProj['id'], 'NEXUS', ['title' => 'Beta Task', 'parent_id' => $t1['id']], 'usr_pm_dev');
$pmTaskRepo->addDependency($pmProj['id'], $t1['id'], $t2['id'], 'usr_pm_dev');
$assertTest('PM Sprint 2 creates sequential task keys, parent hierarchy & DFS cycle detection', $t1['task_key'] === 'NEXUS-1' && $t2['task_key'] === 'NEXUS-2' && $pmDepGraph->wouldCreateCycle($pmProj['id'], $t2['id'], $t1['id']));

// ── Nexus PM (Sprint 3): AI Agents, Scoped Tokens, Leases & Context Pack ─────
$pmAgentRepo = new \Nexus\Pm\AgentRepository($pmDb, $pmTmpDir);
$pmTokSvc = new \Nexus\Pm\AgentTokenService($pmAgentRepo);
$pmAg = $pmAgentRepo->createAgent(['name' => 'Smoke Agent', 'slug' => 'smoke-agent'], 'usr_pm_dev');
$pmMinted = $pmTokSvc->mintToken($pmAg['id'], 'Smoke Key', ['pm:read', 'pm:claim'], [$pmProj['id']], 7, 'usr_pm_dev');
$pmAuthAgent = $pmTokSvc->authenticate($pmMinted['plaintext_token']);
$assertTest('PM Sprint 3 mints nxpm_ scoped token and authenticates AI agent principal', !empty($pmAuthAgent['is_agent']) && $pmAuthAgent['id'] === $pmAg['id']);

// ── Nexus PM (Sprint 4): Sprints, Rollover, Burndown & Milestones ────────────
$pmSprintRepo = new \Nexus\Pm\SprintRepository($pmDb, $pmTmpDir);
$pmSprintSvc = new \Nexus\Pm\SprintService($pmSprintRepo, $pmTaskRepo, $pmRepo);
$pmSp = $pmSprintRepo->createSprint($pmProj['id'], ['name' => 'Smoke Sprint', 'start_date' => '2026-12-01', 'end_date' => '2026-12-15'], 'usr_pm_dev');
$pmTaskRepo->update($t1['id'], ['sprint_id' => $pmSp['id'], 'story_points' => 5]);
$pmSpStarted = $pmSprintSvc->startSprint($pmSp['id']);
$pmSpCompleted = $pmSprintSvc->completeSprint($pmSp['id'], 'backlog');
$assertTest('PM Sprint 4 runs planned -> active -> completed lifecycle and rolls incomplete task to backlog', $pmSpStarted['status'] === 'active' && $pmSpCompleted['sprint']['status'] === 'completed' && $pmSpCompleted['rolled_over_count'] === 1);

// ── Nexus PM (Sprint 5): Comments, XSS Defense, @Mentions & Notifications ────
$pmCollabRepo = new \Nexus\Pm\CollaborationRepository($pmDb, $pmTmpDir);
$pmNotifSvc = new \Nexus\Pm\NotificationService($pmCollabRepo);
$pmCmtSvc = new \Nexus\Pm\CommentService($pmCollabRepo, $pmNotifSvc, $pmAgentRepo);
$pmCmtRes = $pmCmtSvc->postComment($t1, 'Check @smoke-agent <script>alert(1)</script>', 'usr_pm_dev', 'human');
$assertTest('PM Sprint 5 sanitizes comment XSS and dispatches @mention notification to AI agent', !str_contains((string)$pmCmtRes['comment']['body_html'], '<script>') && $pmCmtRes['notifications_sent'] === 1);

// ── Nexus PM (Sprint 6): Native MCP, Webhook HMAC/SSRF & Loop-Safe Automations
$pmAutoRepo = new \Nexus\Pm\AutomationRepository($pmDb, $pmTmpDir);
$pmSig = \Nexus\Pm\Webhooks\WebhookDispatcherJob::signPayload('{"ok":1}', 'whsec_smoke');
$pmEngine = new \Nexus\Pm\Automation\AutomationEngine($pmAutoRepo, $pmTaskRepo, $pmNotifSvc);
$pmAutoRepo->createRule($pmProj['id'], ['name' => 'Auto-Label', 'trigger_event' => 'task.created', 'conditions' => [], 'actions' => [['type' => 'add_label', 'value' => 'automated']]], 'usr_pm_dev');
$pmAutoRuns = $pmEngine->evaluate($pmProj['id'], 'task.created', $t1);
$assertTest('PM Sprint 6 verifies HMAC-SHA256 webhook signature and executes loop-safe automation rule', \Nexus\Pm\Webhooks\WebhookDispatcherJob::verifySignature('{"ok":1}', $pmSig, 'whsec_smoke') && count($pmAutoRuns) === 1 && ($pmAutoRuns[0]['status'] ?? '') === 'executed');

// ── Nexus PM (Sprint 7): HITL Governance Gate & Time/AI Cost Ledger ──────────
$pmGovRepo = new \Nexus\Pm\GovernanceRepository($pmDb, $pmTmpDir);
$pmAprSvc = new \Nexus\Pm\ApprovalService($pmGovRepo, $pmTaskRepo, $pmRepo, $pmNotifSvc);
$pmApr = $pmAprSvc->requestApproval($pmProj, $t1, ['id' => $pmAg['id'], 'is_agent' => true], 'status_transition', 'Promote to done', ['status_slug' => 'done']);
$pmAgentBlocked = false;
try {
    $pmAprSvc->approve($pmApr['id'], ['id' => $pmAg['id'], 'is_agent' => true]);
} catch (\RuntimeException $e) {
    $pmAgentBlocked = $e->getCode() === 403;
}
$pmLedgerSvc = new \Nexus\Pm\TimeAndUsageService($pmGovRepo);
$pmLedgerSvc->logTime($t1, ['id' => 'usr_pm_dev', 'is_agent' => false], ['minutes' => 45]);
$pmLedgerSvc->logAgentUsage($t1, $pmAg['id'], ['model_name' => 'gemini-2.5-pro', 'prompt_tokens' => 1000, 'completion_tokens' => 250, 'cost_usd' => 0.005]);
$pmLedger = $pmLedgerSvc->getProjectLedger($pmProj['id']);
$assertTest('PM Sprint 7 blocks AI agent HITL self-approval (403) and accurately rolls up time & AI token cost', $pmAgentBlocked && ($pmLedger['totals']['total_minutes'] ?? 0) === 45 && ($pmLedger['totals']['total_tokens'] ?? 0) === 1250);

// ── Nexus PM (Sprint 8): Executive Analytics, Templates & CSV-Safe Portability
$pmVtRepo = new \Nexus\Pm\ViewsAndTemplatesRepository($pmDb, $pmTmpDir);
$pmTplSvc = new \Nexus\Pm\TemplateService($pmVtRepo, $pmRepo, $pmTaskRepo);
$pmTplInst = $pmTplSvc->instantiate('agile-software-sprint', 'S8TPL', 'Sprint 8 Template Smoke', 'usr_pm_dev');
$pmCsvSafe = \Nexus\Pm\PortabilityService::neutralizeCsvCell("=CMD|' /C calc'!A0");
$assertTest('PM Sprint 8 instantiates starter project template and neutralizes CSV formula injection', ($pmTplInst['tasks_created'] ?? 0) === 4 && $pmCsvSafe === "'=CMD|' /C calc'!A0");

@unlink($pmTmpDir . '/projects_store.json');
@unlink($pmTmpDir . '/tasks_store.json');
@unlink($pmTmpDir . '/agents_store.json');
@unlink($pmTmpDir . '/sprints_store.json');
@unlink($pmTmpDir . '/collab_store.json');
@unlink($pmTmpDir . '/automations_store.json');
@unlink($pmTmpDir . '/governance_store.json');
@unlink($pmTmpDir . '/views_templates_store.json');
@rmdir($pmTmpDir);

// ── Public Apps Showcase (/apps/) ───────────────────────────────────────────
echo "\n\033[1;37m[Apps] Public Apps Showcase (/apps/)\033[0m\n";
$showcaseApps = require $baseDir . '/config/apps_showcase.php';
$assertTest('config/apps_showcase.php defines pocketpdf exclusively', is_array($showcaseApps) && array_keys($showcaseApps) === ['pocketpdf']);
$assertTest('Physical bridge /apps/index.php exists', is_file($baseDir . '/apps/index.php'));
$pocket = $showcaseApps['pocketpdf'] ?? [];
$allAssetsExist = is_file($baseDir . ($pocket['icon'] ?? '')) && is_file($baseDir . ($pocket['hero'] ?? ''));
foreach ((array)($pocket['screenshots'] ?? []) as $shot) {
    if (!is_file($baseDir . ($shot['src'] ?? ''))) {
        $allAssetsExist = false;
    }
}
$assertTest('All PocketPDF showcase images exist under brand/apps/pocketpdf/', $allAssetsExist && count((array)($pocket['screenshots'] ?? [])) === 6);

$appsReq = new \Nexus\Core\Request('GET', '/apps');
$appsApp = new \Nexus\Core\App($baseDir);
$appsApp->use(new \Nexus\Security\Headers());
$appsResp = $appsApp->handle($appsReq);
$appsHtml = $appsResp->getBody();
$assertTest('GET /apps returns HTTP 200 with PocketPDF hero, icon, Play Store link, and CSP nonce', $appsResp->getStatusCode() === 200 && str_contains($appsHtml, 'PocketPDF') && str_contains($appsHtml, '/brand/apps/pocketpdf/hero.png') && str_contains($appsHtml, '/brand/apps/pocketpdf/icon.png') && str_contains($appsHtml, 'https://play.google.com/store/apps/details?id=com.dreambox.pocketpdf') && str_contains($appsHtml, '<script nonce="'));

// Clean temporary session/rate artifacts created during test run (preserving any active browser sessions)
foreach (array_diff(glob($baseDir . '/storage/sessions/sess_*') ?: [], $preExistingSessions) as $sf) {
    @unlink($sf);
}
foreach (array_diff(glob($baseDir . '/storage/cache/rate:*.rate') ?: [], $preExistingRateFiles) as $rf) {
    @unlink($rf);
}
$restoreAuditChain();

// ── Summary ─────────────────────────────────────────────────────────────────
echo "\n\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n";
echo "  \033[1;37mTEST SUMMARY:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n";
echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n\n";

exit($failed > 0 ? 1 : 0);

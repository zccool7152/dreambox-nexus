<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once __DIR__ . '/../src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader(dirname(__DIR__));
$autoloader->addNamespace('Nexus', dirname(__DIR__) . '/src');
$autoloader->register();

\Nexus\Core\Env::load(dirname(__DIR__) . '/.env');
$app = new \Nexus\Core\App(dirname(__DIR__));

// Initialize session & CSRF helper before CLI output flushes HTTP headers
$db = $app->getContainer()->make(\Nexus\Database\Database::class);
$session = new \Nexus\Security\Session($db);
$session->start();
$csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY'));

echo "════════════════════════════════════════════════════════════════\n";
echo "  LIVE AUTHENTICATION LIFECYCLE SIMULATION                      \n";
echo "════════════════════════════════════════════════════════════════\n";

$passCount = 0;
$failCount = 0;

$it = function (string $desc, bool $cond) use (&$passCount, &$failCount) {
    if ($cond) {
        $passCount++;
        echo "  ✔ {$desc}\n";
    } else {
        $failCount++;
        echo "  ✖ FAIL: {$desc}\n";
    }
};

// 0. Provision isolated disposable user so we never rely on hardcoded credentials or mutate live accounts
$userRepo = new \Nexus\Auth\UserRepository($db, new \Nexus\Crypto\Hasher());
$testEmail = 'lifecycle_' . bin2hex(random_bytes(5)) . '@example.com';
$tempPassword = 'TmpLifecycle!' . bin2hex(random_bytes(4));
$rotatedPassword = 'CyberNoir2026#' . bin2hex(random_bytes(4));
$lifecycleUser = $userRepo->create([
    'email' => $testEmail,
    'name' => 'Lifecycle QA User',
    'username' => 'lifecycle_qa_' . bin2hex(random_bytes(3)),
    'password' => $tempPassword,
    'status' => 'active',
    'roles' => ['Member'],
    'is_2fa_enabled' => false,
    'must_change_password' => true,
]);
$lifecycleUserId = (string)$lifecycleUser['id'];
register_shutdown_function(static function () use ($userRepo, $lifecycleUserId): void {
    try {
        $userRepo->delete($lifecycleUserId);
    } catch (\Throwable) {}
});

// 1. GET /auth/login
$req1 = new \Nexus\Core\Request('GET', '/auth/login', ['accept' => 'text/html'], [], [], '', '127.0.0.1', null, '/auth/login');
$res1 = $app->handle($req1);
$it("GET /auth/login returns HTTP 200", $res1->getStatusCode() === 200);
$body1 = $res1->getBody();
$it("Login view contains script with CSP nonce", str_contains($body1, '<script nonce="') && !str_contains($body1, '<script>'));
$it("Login form contains method=POST", str_contains($body1, 'method="POST"'));
$it("Login form contains name=email and name=password", str_contains($body1, 'name="email"') && str_contains($body1, 'name="password"'));
$it("Zero credential leaks in HTML markup", !str_contains($body1, $tempPassword) && !str_contains($body1, '[REDACTED_HISTORICAL_PASSWORD]'));

// 2. POST /auth/login (Simulate browser form POST)
$session->start();
$csrfToken2 = $csrf->generate($session->getId());
$req2 = new \Nexus\Core\Request(
    'POST',
    '/auth/login',
    ['accept' => 'text/html', 'content-type' => 'application/x-www-form-urlencoded'],
    [],
    ['email' => $testEmail, 'password' => $tempPassword, 'csrf_token' => $csrfToken2],
    'email=' . urlencode($testEmail) . '&password=' . urlencode($tempPassword) . '&csrf_token=' . urlencode($csrfToken2),
    '127.0.0.1',
    null,
    '/auth/login'
);
$res2 = $app->handle($req2);
$it("POST /auth/login via form redirects (HTTP 302)", $res2->getStatusCode() === 302);
$it("Redirect target is /auth/2fa/setup/", str_contains($res2->getHeader('location') ?? '', '/auth/2fa/setup/'));

// 3. POST /auth/login (Simulate browser fetch AJAX)
$csrfToken3 = $csrf->generate($session->getId());
$req3 = new \Nexus\Core\Request(
    'POST',
    '/auth/login',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $csrfToken3],
    [],
    ['email' => $testEmail, 'password' => $tempPassword],
    json_encode(['email' => $testEmail, 'password' => $tempPassword]),
    '127.0.0.1',
    null,
    '/auth/login'
);
$res3 = $app->handle($req3);
$it("POST /auth/login via AJAX returns HTTP 200 JSON", $res3->getStatusCode() === 200);
$json3 = json_decode($res3->getBody(), true);
$it("AJAX response indicates 2FA setup is required", !empty($json3['data']['requires_2fa_setup']));

// 4. GET /auth/2fa/setup
$req4 = new \Nexus\Core\Request('GET', '/auth/2fa/setup', ['accept' => 'text/html'], [], [], '', '127.0.0.1', null, '/auth/2fa/setup');
$res4 = $app->handle($req4);
$it("GET /auth/2fa/setup returns HTTP 200", $res4->getStatusCode() === 200);
$body4 = $res4->getBody();
$it("Setup 2FA view contains script with CSP nonce", str_contains($body4, '<script nonce="') && !str_contains($body4, '<script>'));
$it("Setup 2FA contains pure SVG QR code", str_contains($body4, '<svg') && str_contains($body4, 'xmlns="http://www.w3.org/2000/svg"'));

// 5. Complete 2FA Setup
$session->start();
$secret = (string)($session->get('pending_totp_secret') ?? '');
$it("Session maintains pending TOTP secret", $secret !== '');

$mfa = new \Nexus\Auth\Mfa();
$validCode = $secret !== '' ? $mfa->getOtp($secret) : '';

$csrfToken5 = $csrf->generate($session->getId());
$req5 = new \Nexus\Core\Request(
    'POST',
    '/auth/2fa/setup',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $csrfToken5],
    [],
    ['code' => $validCode],
    json_encode(['code' => $validCode]),
    '127.0.0.1',
    null,
    '/auth/2fa/setup'
);
$res5 = $app->handle($req5);
$it("POST /auth/2fa/setup verifies valid code", $res5->getStatusCode() === 200);
$json5 = json_decode($res5->getBody(), true);
$it("2FA setup returns 8 emergency recovery codes", count($json5['data']['recovery_codes'] ?? []) === 8);
$it("2FA setup mandates password rotation", !empty($json5['data']['must_change_password']));
$it("2FA setup redirects to /auth/password/change/", str_contains($json5['data']['redirect'] ?? '', '/auth/password/change/'));

// 6. GET /auth/password/change
$req6 = new \Nexus\Core\Request('GET', '/auth/password/change', ['accept' => 'text/html'], [], [], '', '127.0.0.1', null, '/auth/password/change');
$res6 = $app->handle($req6);
$it("GET /auth/password/change returns HTTP 200", $res6->getStatusCode() === 200);
$body6 = $res6->getBody();
$it("Password rotation view contains script with CSP nonce", str_contains($body6, '<script nonce="') && !str_contains($body6, '<script>'));

// 7. POST /auth/password/change (Mismatched passwords rejected)
$csrfToken7a = $csrf->generate($session->getId());
$req7a = new \Nexus\Core\Request(
    'POST',
    '/auth/password/change',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $csrfToken7a],
    [],
    ['current_password' => $tempPassword, 'new_password' => 'Pass12345!', 'confirm_password' => 'PassMismatch!'],
    json_encode(['current_password' => $tempPassword, 'new_password' => 'Pass12345!', 'confirm_password' => 'PassMismatch!']),
    '127.0.0.1',
    null,
    '/auth/password/change'
);
$res7a = $app->handle($req7a);
$it("Password change rejects mismatched passwords", $res7a->getStatusCode() === 422);

// 8. POST /auth/password/change (Identical to temporary rejected)
$csrfToken7b = $csrf->generate($session->getId());
$req7b = new \Nexus\Core\Request(
    'POST',
    '/auth/password/change',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $csrfToken7b],
    [],
    ['current_password' => $tempPassword, 'new_password' => $tempPassword, 'confirm_password' => $tempPassword],
    json_encode(['current_password' => $tempPassword, 'new_password' => $tempPassword, 'confirm_password' => $tempPassword]),
    '127.0.0.1',
    null,
    '/auth/password/change'
);
$res7b = $app->handle($req7b);
$it("Password change rejects identical password", $res7b->getStatusCode() === 422);

// 9. POST /auth/password/change (Valid rotation)
$csrfToken8 = $csrf->generate($session->getId());
$req8 = new \Nexus\Core\Request(
    'POST',
    '/auth/password/change',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $csrfToken8],
    [],
    ['current_password' => $tempPassword, 'new_password' => $rotatedPassword, 'confirm_password' => $rotatedPassword],
    json_encode(['current_password' => $tempPassword, 'new_password' => $rotatedPassword, 'confirm_password' => $rotatedPassword]),
    '127.0.0.1',
    null,
    '/auth/password/change'
);
$res8 = $app->handle($req8);
$it("Valid password change returns HTTP 200", $res8->getStatusCode() === 200);

// Clean up disposable lifecycle user and temporary session/rate artifacts
$userRepo->delete($lifecycleUserId);
$session->destroy();
foreach (glob(dirname(__DIR__) . '/storage/sessions/sess_*') ?: [] as $sf) {
    @unlink($sf);
}
foreach (glob(dirname(__DIR__) . '/storage/cache/rate:*.rate') ?: [] as $rf) {
    @unlink($rf);
}
echo "  ℹ Cleaned up disposable lifecycle test user without modifying live accounts\n";

echo "════════════════════════════════════════════════════════════════\n";
echo "  RESULT: {$passCount} Passed | {$failCount} Failed\n";
echo "════════════════════════════════════════════════════════════════\n";

if ($failCount > 0) {
    exit(1);
}

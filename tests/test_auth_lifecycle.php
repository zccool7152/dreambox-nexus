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

// NEXUS-53: GET /auth/login timeout notice (?expired=1 and __timeout_expired)
$expiredQueryReq = new \Nexus\Core\Request('GET', '/auth/login?expired=1', ['accept' => 'text/html'], ['expired' => '1'], [], '', '127.0.0.1', null, '/auth/login');
$expiredQueryRes = $app->handle($expiredQueryReq);
$it(
    'NEXUS-53: GET /auth/login?expired=1 renders HIPAA inactivity timeout notice',
    $expiredQueryRes->getStatusCode() === 200 && str_contains($expiredQueryRes->getBody(), 'HIPAA inactivity timeout')
);

$_SESSION['__timeout_expired'] = true;
$expiredSessReq = new \Nexus\Core\Request('GET', '/auth/login', ['accept' => 'text/html'], [], [], '', '127.0.0.1', null, '/auth/login');
$expiredSessRes = $app->handle($expiredSessReq);
$it(
    'NEXUS-53: GET /auth/login surfaces and clears __timeout_expired session flag',
    $expiredSessRes->getStatusCode() === 200
    && str_contains($expiredSessRes->getBody(), 'HIPAA inactivity timeout')
    && empty($_SESSION['__timeout_expired'])
);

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

// 10. Regression tests for F-09 (AccountLockout post-expiry re-lockout & Env thresholds)
$envLockout = new \Nexus\Auth\AccountLockout($db);
$it("AccountLockout enforces PCI-DSS bounds from Env", $envLockout->getMaxAttempts() >= 1 && $envLockout->getMaxAttempts() <= 10 && $envLockout->getLockoutMinutes() >= 15);

if ($db->isAlive()) {
    $lockIdentity = 'lockout_reg_' . bin2hex(random_bytes(5)) . '@example.com';
    $lockoutReg = new \Nexus\Auth\AccountLockout($db, 2, 1);
    $lockoutReg->resetAttempts($lockIdentity);
    $lockoutReg->recordFailedAttempt($lockIdentity, '203.0.113.10');
    $it("F-09: Account not locked after 1/2 failed attempts", !$lockoutReg->isLocked($lockIdentity));
    $lockoutReg->recordFailedAttempt($lockIdentity, '203.0.113.10');
    $it("F-09: Account locked after reaching threshold (2/2)", $lockoutReg->isLocked($lockIdentity));

    // Simulate expired lockout window
    $expiredIso = gmdate('Y-m-d H:i:s', time() - 300);
    if (!$db->isSql()) {
        $db->mongoUpdate('login_attempts', ['identity' => $lockIdentity], ['$set' => ['locked_until' => $expiredIso]]);
    } else {
        $db->execute("UPDATE login_attempts SET locked_until = ? WHERE identity = ?", [$expiredIso, $lockIdentity]);
    }
    $it("F-09: Expired lockout window unlocks account", !$lockoutReg->isLocked($lockIdentity));

    // Subsequent failed attempts after expiry must re-arm a fresh lockout
    $lockoutReg->recordFailedAttempt($lockIdentity, '203.0.113.10');
    $it("F-09: First failure after expiry resets strike window (1/2)", !$lockoutReg->isLocked($lockIdentity));
    $lockoutReg->recordFailedAttempt($lockIdentity, '203.0.113.10');
    $it("F-09: Second failure after expiry re-locks account (2/2)", $lockoutReg->isLocked($lockIdentity));
    $lockoutReg->resetAttempts($lockIdentity);
}

// 11. Regression tests for F-10 (Request::capture XFF sparse keys & IPv4/IPv6 CIDR TRUSTED_PROXIES)
$origServer = $_SERVER;
try {
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_SERVER['REQUEST_URI'] = '/health';
    $_SERVER['SCRIPT_NAME'] = '/public/index.php';
    $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
    $_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4, , 203.0.113.5';
    unset($_SERVER['HTTP_X_REAL_IP']);
    $xffSparseReq = \Nexus\Core\Request::capture(['127.0.0.1']);
    $it("F-10: XFF with empty middle segment does not crash and resolves real IP", $xffSparseReq->getClientIp() === '203.0.113.5');

    $_SERVER['HTTP_X_FORWARDED_FOR'] = ', , 198.51.100.42';
    $xffLeadingReq = \Nexus\Core\Request::capture(['127.0.0.1']);
    $it("F-10: XFF with leading empty segments resolves real IP", $xffLeadingReq->getClientIp() === '198.51.100.42');

    $_SERVER['REMOTE_ADDR'] = '10.24.5.9';
    $_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.88, 10.99.0.1';
    $cidrV4Req = \Nexus\Core\Request::capture(['10.0.0.0/8']);
    $it("F-10: IPv4 CIDR TRUSTED_PROXIES resolves client IP past trusted hops", $cidrV4Req->getClientIp() === '198.51.100.88');

    $_SERVER['REMOTE_ADDR'] = 'fd12::1';
    $_SERVER['HTTP_X_FORWARDED_FOR'] = '2001:db8::9, fd34::2';
    $cidrV6Req = \Nexus\Core\Request::capture(['fd00::/8']);
    $it("F-10: IPv6 CIDR TRUSTED_PROXIES resolves client IP past trusted hops", $cidrV6Req->getClientIp() === '2001:db8::9');

    $_SERVER['REMOTE_ADDR'] = '192.0.2.50';
    $_SERVER['HTTP_X_FORWARDED_FOR'] = '127.0.0.1';
    $untrustedReq = \Nexus\Core\Request::capture(['10.0.0.0/8']);
    $it("F-10: Untrusted REMOTE_ADDR cannot spoof X-Forwarded-For", $untrustedReq->getClientIp() === '192.0.2.50');
} finally {
    $_SERVER = $origServer;
}

// 12. Phase 3 Regression Tests: F-26 (Bearer revocation & session_version binding), F-27 (GDPR erasure & active-only login), F-28 (PCI-DSS 8.3.6/8.3.7), F-29 (Fail-closed crypto), F-30 (Agent token path isolation)
// F-28: Password policy rejects < 12 chars, alpha-only, and history reuse
$it("F-28: Password policy rejects short (<12) and alpha-only passwords",
    \Nexus\Auth\UserRepository::validatePasswordPolicy('Short123!') !== null
    && \Nexus\Auth\UserRepository::validatePasswordPolicy('OnlyLettersPassword!') !== null
    && \Nexus\Auth\UserRepository::validatePasswordPolicy('ValidPciPass2026!') === null
);
$csrfToken12a = $csrf->generate($session->getId());
$reqShortPwd = new \Nexus\Core\Request(
    'POST',
    '/auth/password/change',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $csrfToken12a],
    [],
    ['current_password' => $rotatedPassword, 'new_password' => 'Short123!', 'confirm_password' => 'Short123!'],
    json_encode(['current_password' => $rotatedPassword, 'new_password' => 'Short123!', 'confirm_password' => 'Short123!']),
    '127.0.0.1',
    null,
    '/auth/password/change'
);
$resShortPwd = $app->handle($reqShortPwd);
$it("F-28: /auth/password/change rejects <12 char password with HTTP 422", $resShortPwd->getStatusCode() === 422);

// F-28: Password reuse history rejects reusing previous temporary password
$csrfToken12b = $csrf->generate($session->getId());
$reqReusePwd = new \Nexus\Core\Request(
    'POST',
    '/auth/password/change',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $csrfToken12b],
    [],
    ['current_password' => $rotatedPassword, 'new_password' => $tempPassword, 'confirm_password' => $tempPassword],
    json_encode(['current_password' => $rotatedPassword, 'new_password' => $tempPassword, 'confirm_password' => $tempPassword]),
    '127.0.0.1',
    null,
    '/auth/password/change'
);
$resReusePwd = $app->handle($reqReusePwd);
$it("F-28: /auth/password/change rejects reusing previous password in 4-password history (HTTP 422)", $resReusePwd->getStatusCode() === 422);

// F-29: DataAnonymizer fails closed on short salt
$anonThrew = false;
try {
    new \Nexus\Compliance\DataAnonymizer('too_short');
} catch (\RuntimeException) {
    $anonThrew = true;
}
$it("F-29: DataAnonymizer fails closed with RuntimeException on short key material", $anonThrew);

// F-30: AgentTokenService::isAllowedPath confines nxpm_ tokens strictly to PM routes
$it("F-30: AgentTokenService::isAllowedPath allows /api/v1/pm/* & /projects/* and blocks /api/v1/gdpr/* & /api/v1/admin/*",
    \Nexus\Pm\AgentTokenService::isAllowedPath('/api/v1/pm/tasks')
    && \Nexus\Pm\AgentTokenService::isAllowedPath('/projects/123')
    && !\Nexus\Pm\AgentTokenService::isAllowedPath('/api/v1/gdpr/export')
    && !\Nexus\Pm\AgentTokenService::isAllowedPath('/api/v1/admin/users')
);

if ($db->isAlive()) {
    // F-26: Bearer token bound to session_version and revoked on logout
    $bearerAuth = new \Nexus\Auth\Auth(new \Nexus\Security\Session($db), new \Nexus\Crypto\Hasher(), $db);
    $rawBearer = $bearerAuth->issueBearerToken($lifecycleUserId, 300);
    $probeReq = new \Nexus\Core\Request('GET', '/api/v1/account', ['authorization' => 'Bearer ' . $rawBearer], [], [], '', '127.0.0.1', null, '/api/v1/account');
    $it("F-26: Issued Bearer token authenticates active user with matching session_version", $bearerAuth->user($probeReq) !== null);

    // Bump session_version -> token must immediately become invalid
    $userRepo->incrementSessionVersion($lifecycleUserId);
    $bearerAuth2 = new \Nexus\Auth\Auth(new \Nexus\Security\Session($db), new \Nexus\Crypto\Hasher(), $db);
    $it("F-26: Incrementing session_version immediately invalidates existing Bearer token", $bearerAuth2->user($probeReq) === null);
    $bearerAuth2->revokeBearerToken($rawBearer);

    // Issue fresh token and verify logout revokes it
    $rawBearer2 = $bearerAuth2->issueBearerToken($lifecycleUserId, 300);
    $logoutReq = new \Nexus\Core\Request('POST', '/api/v1/auth/logout', ['accept' => 'application/json', 'authorization' => 'Bearer ' . $rawBearer2], [], [], '', '127.0.0.1', null, '/api/v1/auth/logout');
    $logoutRes = $app->handle($logoutReq);
    $bearerAuth3 = new \Nexus\Auth\Auth(new \Nexus\Security\Session($db), new \Nexus\Crypto\Hasher(), $db);
    $probeReq2 = new \Nexus\Core\Request('GET', '/api/v1/account', ['authorization' => 'Bearer ' . $rawBearer2], [], [], '', '127.0.0.1', null, '/api/v1/account');
    $it("F-26: POST /api/v1/auth/logout revokes presented Bearer token", $logoutRes->getStatusCode() === 200 && $bearerAuth3->user($probeReq2) === null);
}

// 13. Phase 4 Hardening Regression Tests: F-43 (RateLimiter rate_ prefix & fail-closed), F-47 (Auth DB-offline fail-closed), F-56 (OAuth PKCE/nonce)
$tmpRlDir = sys_get_temp_dir() . '/nexus_rl_p4_' . bin2hex(random_bytes(4));
@mkdir($tmpRlDir, 0700, true);
$rlP4 = new \Nexus\Security\RateLimiter(null, 2, 60, $tmpRlDir);
$rlReq = new \Nexus\Core\Request('GET', '/health', [], [], [], '', '198.51.100.77', null, '/health');
$rlRes1 = $rlP4->handle($rlReq, static fn($r) => \Nexus\Core\Response::json(['ok' => true]));
$createdRateFiles = glob($tmpRlDir . '/rate_*.rate') ?: [];
$it("F-43: RateLimiter writes Windows-safe rate_ prefix files (no colon)", $rlRes1->getStatusCode() === 200 && count($createdRateFiles) === 1);
foreach ($createdRateFiles as $f) {
    @unlink($f);
}
@rmdir($tmpRlDir);

// F-47: Auth::user() fails closed when configured DB is offline
$offlineDb = new class(['driver' => 'mongodb']) extends \Nexus\Database\Database {
    public function isAlive(): bool { return false; }
};
$offlineSess = new \Nexus\Security\Session(null);
$offlineSess->start();
$_SESSION['user_id'] = 'usr_stale_offline';
$offlineAuth = new \Nexus\Auth\Auth($offlineSess, new \Nexus\Crypto\Hasher(), $offlineDb);
$it("F-47: Auth::user() fails closed (returns null) when configured datastore is offline",
    $offlineAuth->user(new \Nexus\Core\Request('GET', '/admin')) === null
);

// F-56: GoogleProvider & GitHubProvider emit PKCE S256 (and OIDC nonce for Google)
$googlePkce = new \Nexus\Auth\OAuth\GoogleProvider([
    'client_id' => 'test-client-id',
    'redirect_uri' => 'https://example.test/auth/google/callback/',
    'mock_enabled' => false,
]);
$gUrl = $googlePkce->getAuthorizationUrl('state123', 'challengeXYZ', 'nonce999');
$it("F-56: GoogleProvider includes PKCE code_challenge=S256 and OIDC nonce in authorization URL",
    str_contains($gUrl, 'code_challenge=challengeXYZ')
    && str_contains($gUrl, 'code_challenge_method=S256')
    && str_contains($gUrl, 'nonce=nonce999')
);
$githubPkce = new \Nexus\Auth\OAuth\GitHubProvider([
    'client_id' => 'test-gh-id',
    'redirect_uri' => 'https://example.test/auth/github/callback/',
    'mock_enabled' => false,
]);
$ghUrl = $githubPkce->getAuthorizationUrl('state456', 'challengeGH');
$it("F-56: GitHubProvider includes PKCE code_challenge=S256 in authorization URL",
    str_contains($ghUrl, 'code_challenge=challengeGH')
    && str_contains($ghUrl, 'code_challenge_method=S256')
);

// NEXUS-53: Sentinel HIPAA Idle Timeout Auto-Logout & Login Redirect
$session->start();
$idleAuth = new \Nexus\Auth\Auth($session, new \Nexus\Crypto\Hasher(), $db);
$idleAuth->loginWithSession($lifecycleUserId, $testEmail, 'Lifecycle QA User');
$idleLogoutCsrf = $csrf->generate($session->getId());
$idleLogoutReq = new \Nexus\Core\Request(
    'POST',
    '/auth/logout',
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $idleLogoutCsrf],
    [],
    ['reason' => 'idle_timeout'],
    json_encode(['reason' => 'idle_timeout']),
    '127.0.0.1',
    null,
    '/auth/logout'
);
$idleLogoutRes = $app->handle($idleLogoutReq);
$it(
    'NEXUS-53: POST /auth/logout with reason=idle_timeout terminates session and returns HTTP 200 JSON',
    $idleLogoutRes->getStatusCode() === 200 && str_contains($idleLogoutRes->getBody(), 'Successfully logged out.')
);

$uxJsFile = dirname(__DIR__) . '/js/nexus-ux.js';
$uxJsCode = is_file($uxJsFile) ? (string)file_get_contents($uxJsFile) : '';
$it(
    'NEXUS-53: js/nexus-ux.js is mirrored in public/js/, implements auto-logout redirect & cross-tab sync, and preserves zero-XSS invariants',
    is_file($uxJsFile)
    && is_file(dirname(__DIR__) . '/public/js/nexus-ux.js')
    && str_contains($uxJsCode, 'function handleSessionTimeout(')
    && str_contains($uxJsCode, '/auth/logout/')
    && str_contains($uxJsCode, '/auth/login/?expired=1')
    && str_contains($uxJsCode, 'window.location.replace(')
    && str_contains($uxJsCode, 'visibilitychange')
    && str_contains($uxJsCode, "addEventListener('storage'")
    && str_contains($uxJsCode, 'nx-sentinel-activity')
    && !str_contains($uxJsCode, 'innerHTML')
    && !str_contains($uxJsCode, 'outerHTML')
    && !str_contains($uxJsCode, 'insertAdjacentHTML')
    && !preg_match('/\beval\s*\(/', $uxJsCode)
    && !str_contains($uxJsCode, 'new Function')
);

// Clean up disposable lifecycle user and temporary session/rate artifacts
$userRepo->delete($lifecycleUserId);
$session->destroy();
foreach (glob(dirname(__DIR__) . '/storage/sessions/sess_*') ?: [] as $sf) {
    @unlink($sf);
}
foreach (array_merge(glob(dirname(__DIR__) . '/storage/cache/rate_*.rate') ?: [], glob(dirname(__DIR__) . '/storage/cache/rate:*.rate') ?: []) as $rf) {
    @unlink($rf);
}
echo "  ℹ Cleaned up disposable lifecycle test user without modifying live accounts\n";

echo "════════════════════════════════════════════════════════════════\n";
echo "  RESULT: {$passCount} Passed | {$failCount} Failed\n";
echo "════════════════════════════════════════════════════════════════\n";

if ($failCount > 0) {
    exit(1);
}

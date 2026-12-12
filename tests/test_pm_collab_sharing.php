<?php
declare(strict_types=1);

/**
 * Nexus PM — Pillar 4 Automated Verification Suite
 * Covers:
 *  1. Expiring Read-Only Stakeholder Share Links (SHA-256 hashing, 1-90d expiry, revocation, PII stripping)
 *  2. In-App Notifications & @mentions extraction (email exclusion, unread counts, single & bulk markRead)
 *  3. SSRF-Hardened Outbound Webhook / Slack / Discord Dispatcher + PII Redaction
 *  4. Weekly Portfolio Health Digest Builder (RAG, overdue critical-path, budget alerts, Markdown)
 *  5. ShareAndNotifyController publicSharedView (200/404, X-Robots-Tag: noindex, nofollow, strict CSP)
 *  6. Static CSP & XSS invariants on shared_roadmap.php and pm-notifications.js
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$loader = new \Nexus\Core\Autoloader($baseDir);
$loader->addNamespace('Nexus', $baseDir . '/src');
$loader->register();

$passed = 0;
$failed = 0;
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  ✔ {$label}\n";
    } else {
        $failed++;
        echo "  ✘ {$label}" . ($detail !== '' ? " ({$detail})" : '') . "\n";
    }
};

echo "\n[Nexus PM — Pillar 4: Collaboration, Notifications, Share Links & Weekly Digest]\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_p4_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0700, true);

try {
    $projectRepo = new \Nexus\Pm\ProjectRepository(null, $tmpDir);
    $taskRepo = new \Nexus\Pm\TaskRepository(null, $tmpDir);
    $govRepo = new \Nexus\Pm\GovernanceRepository(null, $tmpDir);
    $sprintRepo = new \Nexus\Pm\SprintRepository(null, $tmpDir);
    $collabRepo = new \Nexus\Pm\CollaborationRepository(null, $tmpDir);

    $capturedWebhooks = [];
    $mockTransport = static function (string $url, array $headers, string $json, array $payload) use (&$capturedWebhooks): array {
        $capturedWebhooks[] = ['url' => $url, 'headers' => $headers, 'json' => $json, 'payload' => $payload];
        return ['status' => 200, 'body' => 'ok'];
    };

    $service = new \Nexus\Pm\ShareAndNotifyService(null, $tmpDir, $collabRepo, null, $mockTransport);

    $proj = $projectRepo->create([
        'project_key' => 'SHAR',
        'name' => 'Stakeholder Portal Workspace',
        'visibility' => 'private',
        'settings' => ['budget_usd' => 1000, 'internal_secret' => 'sk_live_should_never_leak'],
    ], 'usr_pm');
    $pid = (string)$proj['id'];

    $t1 = $taskRepo->create($pid, 'SHAR', [
        'title' => 'Executive API Delivery for alice@example.com',
        'status_slug' => 'in_progress',
        'start_date' => '2026-12-01',
        'due_date' => '2026-12-05',
        'progress_pct' => 60,
        'estimated_hours' => 20,
    ], 'usr_pm');
    $ms = $sprintRepo->createMilestone($pid, [
        'title' => 'Q4 Stakeholder Demo',
        'description' => 'Contact bob@internal.corp for internal notes',
        'start_date' => '2026-12-01',
        'due_date' => '2026-12-20',
    ], 'usr_pm');

    // ── 1. Expiring Read-Only Stakeholder Share Links ────────────────────────
    $created = $service->createShareLink($pid, 'usr_pm', 'roadmap', 14, 'Board Review');
    $rawToken = (string)$created['token'];
    $shareId = (string)$created['share']['id'];

    $storeRaw = (string)file_get_contents($tmpDir . '/share_links_store.json');
    $expectedHash = hash('sha256', $rawToken);
    $assert(
        'Share link returns raw token once and stores only SHA-256 hash on disk',
        strlen($rawToken) === 64
            && !str_contains($storeRaw, $rawToken)
            && str_contains($storeRaw, $expectedHash)
            && !isset($created['share']['token_hash'])
    );

    $invalidRangeBlocked = false;
    try {
        $service->createShareLink($pid, 'usr_pm', 'roadmap', 120);
    } catch (\InvalidArgumentException $e) {
        $invalidRangeBlocked = true;
    }
    $invalidScopeBlocked = false;
    try {
        $service->createShareLink($pid, 'usr_pm', 'admin_dump', 7);
    } catch (\InvalidArgumentException $e) {
        $invalidScopeBlocked = true;
    }
    $assert(
        'Share link enforces expires_in_days (1-90) and valid scopes (roadmap|status_report)',
        $invalidRangeBlocked && $invalidScopeBlocked
    );

    $validated = $service->validateShareToken($rawToken, true);
    $assert(
        'Valid share token authenticates and increments access_count',
        $validated !== null && $validated['id'] === $shareId && (int)$validated['access_count'] === 1
    );

    $sanitized = $service->buildSanitizedSharedPayload($proj, [$t1], [$ms], 'roadmap', [(string)$t1['id']]);
    $sanitizedJson = (string)json_encode($sanitized);
    $assert(
        'Sanitized shared payload strips PII emails and internal secrets',
        !str_contains($sanitizedJson, 'alice@example.com')
            && !str_contains($sanitizedJson, 'bob@internal.corp')
            && !str_contains($sanitizedJson, 'sk_live_should_never_leak')
            && str_contains($sanitizedJson, '[REDACTED_EMAIL]')
    );

    // Expired share link check
    $expCreated = $service->createShareLink($pid, 'usr_pm', 'status_report', 1, 'Expired Test');
    $storeArr = json_decode((string)file_get_contents($tmpDir . '/share_links_store.json'), true);
    foreach ($storeArr['share_links'] as &$row) {
        if ($row['id'] === $expCreated['share']['id']) {
            $row['expires_at'] = '2020-01-01 00:00:00';
        }
    }
    unset($row);
    file_put_contents($tmpDir . '/share_links_store.json', json_encode($storeArr, JSON_PRETTY_PRINT));
    $assert(
        'Expired share token is rejected',
        $service->validateShareToken((string)$expCreated['token']) === null
    );

    // Revocation check
    $revoked = $service->revokeShareLink($pid, $shareId);
    $assert(
        'Revoking a share link immediately invalidates the token',
        $revoked === true && $service->validateShareToken($rawToken) === null
    );

    // ── 2. In-App Notifications & @mentions ──────────────────────────────────
    $mentions = $service->extractMentions('Hey @Alice, please sync with @bob-dev and @alice (email test@example.com should be ignored).');
    $assert(
        'extractMentions parses unique @handles and ignores email addresses',
        $mentions === ['alice', 'bob-dev']
    );

    $n1 = $service->notifyUser('usr_alice', $pid, (string)$t1['id'], 'mention', 'Mentioned in SHAR-1', 'Please review API contract');
    $n2 = $service->notifyUser('usr_alice', $pid, null, 'digest', 'Weekly Digest Ready', 'Portfolio summary is ready');
    $listAll = $service->listForUser('usr_alice', false);
    $assert(
        'notifyUser & listForUser persist and report accurate unread_count',
        count($listAll['notifications']) === 2 && (int)$listAll['unread_count'] === 2
    );

    $markedOne = $service->markRead('usr_alice', (string)$n1['id']);
    $listUnread = $service->listForUser('usr_alice', true);
    $markedRest = $service->markRead('usr_alice', null);
    $listAfter = $service->listForUser('usr_alice', true);
    $assert(
        'markRead supports both single notification and mark-all-read',
        $markedOne === 1
            && count($listUnread['notifications']) === 1
            && $markedRest === 1
            && (int)$listAfter['unread_count'] === 0
    );

    // ── 3. SSRF-Safe Outbound Webhook / Slack / Discord Dispatcher ───────────
    $ssrfTargets = [
        'http://hooks.slack.com/services/T00/B00/XXX',
        'https://127.0.0.1/webhook',
        'https://169.254.169.254/latest/meta-data/',
        'https://10.0.0.5/internal',
        'https://192.168.1.10/hook',
        'https://[::1]/hook',
        'https://localhost/hook',
        'https://metadata.google.internal/computeMetadata/v1/',
    ];
    $allSsrfBlocked = true;
    foreach ($ssrfTargets as $badUrl) {
        try {
            $service->validateWebhookUrl($badUrl, false);
            $allSsrfBlocked = false;
        } catch (\InvalidArgumentException $e) {
            // expected
        }
    }
    $assert('SSRF guard blocks HTTP, loopback, private, link-local, IPv6 ::1 & metadata URLs', $allSsrfBlocked);

    $dispatchRes = $service->dispatchWebhook(
        'https://93.184.216.34/hooks/slack-test',
        'slack',
        'pm.mention',
        'Alert for user@secret.com',
        'Call 555-123-4567 or SSN 123-45-6789 with Bearer tok_abcdefghijklmnop',
        ['project' => 'SHAR', 'email' => 'hidden@secret.com', 'api_key' => 'sk_live_12345678901234'],
        false
    );
    $sentJson = (string)($capturedWebhooks[0]['json'] ?? '');
    $assert(
        'Outbound Slack dispatcher succeeds on public HTTPS and redacts all PII/secrets',
        $dispatchRes['ok'] === true
            && !str_contains($sentJson, 'user@secret.com')
            && !str_contains($sentJson, '555-123-4567')
            && !str_contains($sentJson, '123-45-6789')
            && !str_contains($sentJson, 'hidden@secret.com')
            && !str_contains($sentJson, 'sk_live_12345678901234')
            && str_contains($sentJson, '[REDACTED_EMAIL]')
            && str_contains($sentJson, '[REDACTED_SSN]')
    );

    // ── 4. Weekly Portfolio Health Digest Builder ────────────────────────────
    $sampleOverview = [
        'generated_at' => '2026-12-12 00:00:00',
        'totals' => [
            'projects' => 2,
            'green' => 1,
            'amber' => 0,
            'red' => 1,
            'tasks_total' => 20,
            'tasks_done' => 12,
            'overdue_total' => 3,
            'budget_usd' => 10000.0,
            'actual_cost_usd' => 9200.0,
        ],
        'projects' => [
            [
                'project_id' => 'prj_1',
                'project_key' => 'CORE',
                'name' => 'Core Platform',
                'health' => 'red',
                'progress_pct' => 50,
                'overdue_count' => 3,
                'blocked_count' => 1,
                'budget_usd' => 5000.0,
                'actual_cost_usd' => 5600.0,
            ],
            [
                'project_id' => 'prj_2',
                'project_key' => 'DOCS',
                'name' => 'Docs Refresh',
                'health' => 'green',
                'progress_pct' => 80,
                'overdue_count' => 0,
                'blocked_count' => 0,
                'budget_usd' => 5000.0,
                'actual_cost_usd' => 3600.0,
            ],
        ],
    ];
    $digest = $service->buildWeeklyDigest($sampleOverview);
    $assert(
        'buildWeeklyDigest returns RAG summary, overdue highlights, budget alerts & Markdown',
        (int)$digest['summary']['red'] === 1
            && count($digest['at_risk_projects']) === 1
            && count($digest['overdue_items']) === 1
            && count($digest['budget_alerts']) === 1
            && $digest['budget_alerts'][0]['severity'] === 'over_budget'
            && str_contains((string)$digest['markdown'], 'Weekly Portfolio Health Digest')
            && str_contains((string)$digest['markdown'], 'OVER BUDGET')
    );

    // ── 5. Controller publicSharedView Verification ──────────────────────────
    $activeShare = $service->createShareLink($pid, 'usr_pm', 'roadmap', 7, 'Exec View');
    $session = new \Nexus\Security\Session(null);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, null);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
    $view = new \Nexus\View\View($baseDir . '/resources/views');
    $csrf = new \Nexus\Security\Csrf(bin2hex(random_bytes(16)));
    $audit = new \Nexus\Events\AuditLogger(null);

    $controller = new \Nexus\Pm\ShareAndNotifyController(
        $projectRepo,
        $taskRepo,
        $govRepo,
        $sprintRepo,
        $service,
        $auth,
        $roleMgr,
        null,
        $view,
        $csrf,
        $session,
        $audit
    );

    $reqValid = new \Nexus\Core\Request('GET', '/projects/shared/' . $activeShare['token'], [], [], []);
    $respValid = $controller->publicSharedView($reqValid, (string)$activeShare['token']);
    $assert(
        'publicSharedView returns 200 with X-Robots-Tag: noindex, nofollow & strict CSP for valid token',
        $respValid->getStatusCode() === 200
            && $respValid->getHeader('X-Robots-Tag') === 'noindex, nofollow'
            && str_contains((string)$respValid->getHeader('Content-Security-Policy', ''), "style-src 'self'")
            && str_contains($respValid->getContent(), 'Stakeholder Portal Workspace')
            && !str_contains($respValid->getContent(), 'alice@example.com')
    );

    $reqBad = new \Nexus\Core\Request('GET', '/projects/shared/deadbeef', [], [], []);
    $respBad = $controller->publicSharedView($reqBad, 'deadbeef');
    $assert(
        'publicSharedView returns 404 with X-Robots-Tag for invalid/revoked token',
        $respBad->getStatusCode() === 404
            && $respBad->getHeader('X-Robots-Tag') === 'noindex, nofollow'
            && !str_contains($respBad->getContent(), 'Stakeholder Portal Workspace')
    );

    // ── 6. Static CSP & XSS Invariants ───────────────────────────────────────
    $viewSrc = (string)file_get_contents($baseDir . '/resources/views/pm/shared_roadmap.php');
    $assert(
        'shared_roadmap.php has zero inline style= attributes and zero inline script tags',
        !preg_match('/\sstyle\s*=/i', $viewSrc) && !preg_match('/<script\b/i', $viewSrc)
    );

    $jsSrc = (string)file_get_contents($baseDir . '/js/pm-notifications.js');
    $assert(
        'pm-notifications.js has zero innerHTML, outerHTML, insertAdjacentHTML, eval, or new Function',
        !preg_match('/\.\s*(?:innerHTML|outerHTML)\b|insertAdjacentHTML|\beval\s*\(|new\s+Function\b/i', $jsSrc)
    );
} finally {
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpDir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $f) {
        if ($f->isDir()) {
            @rmdir($f->getPathname());
        } else {
            @unlink($f->getPathname());
        }
    }
    @rmdir($tmpDir);
}

echo "\nSummary: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);

<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus: Second Brain Admin Monitor Automated QA Suite
 *
 * Verifies RBAC, CSRF, validation, uniform JSON envelope, metadata-only AuditLogger,
 * secret redaction, and static CSP/XSS invariants without external network calls.
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

use Nexus\Admin\SecondBrainClient;
use Nexus\Admin\SecondBrainController;
use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Auth\UserRepository;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\View;

$passed = 0;
$failed = 0;

$assert = function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  [PASS] {$label}\n";
    } else {
        $failed++;
        echo "  [FAIL] {$label}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
};

echo "=== Dreambox Nexus: Second Brain Admin Monitor QA ===\n";

// 1. Snapshot audit ledger so QA runs cleanly with or without pdo_sqlite
$ledgerPath = $baseDir . '/storage/logs/audit_chain.json';
$hadLedger = is_file($ledgerPath);
$origLedger = $hadLedger ? (string)file_get_contents($ledgerPath) : '';
register_shutdown_function(static function () use ($ledgerPath, $hadLedger, $origLedger): void {
    if ($hadLedger) {
        @file_put_contents($ledgerPath, $origLedger);
    } elseif (is_file($ledgerPath)) {
        @unlink($ledgerPath);
    }
});

$db = new class(['driver' => 'mongodb', 'host' => '127.0.0.1', 'port' => 27017, 'database' => 'qa_unused']) extends Database {
    public function isAlive(): bool { return false; }
};
$roleMgr = new RoleManager(null);
$csrf = new Csrf('test_secret_key_for_second_brain_qa_123456');
$view = new View($baseDir . '/resources/views');

// 2. Stubbed Auth, UserRepository & SecondBrainClient
$activeUser = null;
$authStub = new class($activeUser) extends Auth {
    private ?array $userRef;
    public function __construct(?array &$userRef)
    {
        $this->userRef = &$userRef;
    }
    public function setUser(?array $user): void
    {
        $this->userRef = $user;
    }
    public function user(Request $request): ?array
    {
        return $this->userRef;
    }
    public function logout(?string $bearerToken = null): void
    {
        $this->userRef = null;
    }
};

$userRecords = [
    'u_member' => ['id' => 'u_member', 'name' => 'Member', 'email' => 'm@local', 'roles' => ['Member'], 'groups' => [], 'status' => 'active', 'must_change_password' => false],
    'u_dev' => ['id' => 'u_dev', 'name' => 'Dev', 'email' => 'd@local', 'roles' => ['Developer'], 'groups' => [], 'status' => 'active', 'must_change_password' => false],
    'u_sec' => ['id' => 'u_sec', 'name' => 'SecOps', 'email' => 's@local', 'roles' => ['SecurityOfficer'], 'groups' => [], 'status' => 'active', 'must_change_password' => false],
];
$userRepoStub = new class($userRecords) extends UserRepository {
    private array $records;
    public function __construct(array $records)
    {
        $this->records = $records;
    }
    public function findById(string $id): ?array
    {
        return $this->records[$id] ?? null;
    }
};

$clientStub = new class('https://brain.example.test', 'super-secret-bearer-token-value') extends SecondBrainClient {
    public function health(): array
    {
        return ['ok' => true, 'status' => 200, 'latency_ms' => 12.4, 'data' => ['status' => 'ok'], 'error' => null];
    }
    public function stats(): array
    {
        return [
            'ok' => true,
            'status' => 200,
            'latency_ms' => 18.2,
            'data' => [
                'status' => 'ok',
                'embed_provider' => 'local_tiny',
                'has_sqlite_vec' => true,
                'vec_dim' => 256,
                'search_mode' => 'hybrid',
                'db_size_bytes' => 102400,
                'wal_size_bytes' => 4096,
                'shm_size_bytes' => 32768,
                'sqlite_version' => '3.46.1',
                'journal_mode' => 'wal',
                'counts' => ['docs' => 2, 'kv_state' => 1, 'vec_docs' => 2, 'oauth_clients' => 1, 'oauth_access_tokens' => 1, 'oauth_refresh_tokens' => 1, 'oauth_pending' => 0],
                'server_time_utc' => '2026-12-24T00:00:00Z',
            ],
            'error' => null,
        ];
    }
    public function listDocs(int $limit = 100, int $offset = 0, string $q = '', string $tag = ''): array
    {
        return ['ok' => true, 'status' => 200, 'latency_ms' => 9.1, 'data' => ['total' => 1, 'limit' => $limit, 'offset' => $offset, 'items' => [['id' => 1, 'title' => 'Sample', 'snippet' => 'Hello', 'body_length' => 5, 'tags' => ['qa'], 'has_embedding' => true, 'updated_at' => '2026-12-24T00:00:00Z']]], 'error' => null];
    }
    public function getDoc(int $id): array
    {
        if ($id === 999) {
            return ['ok' => false, 'status' => 404, 'latency_ms' => 5.0, 'data' => null, 'error' => 'not_found'];
        }
        return ['ok' => true, 'status' => 200, 'latency_ms' => 7.0, 'data' => ['id' => $id, 'title' => 'Sample', 'body' => 'Full secret body', 'body_length' => 16, 'tags' => ['qa'], 'has_embedding' => true, 'updated_at' => '2026-12-24T00:00:00Z'], 'error' => null];
    }
    public function saveDoc(string $title, string $body, array $tags = [], bool $overwrite = false): array
    {
        return ['ok' => true, 'status' => 201, 'latency_ms' => 15.0, 'data' => ['status' => 'created', 'id' => 42, 'title' => $title, 'tags' => $tags], 'error' => null];
    }
    public function deleteDoc(int $id): array
    {
        return ['ok' => true, 'status' => 200, 'latency_ms' => 8.0, 'data' => ['status' => 'deleted', 'id' => $id, 'title' => 'Sample'], 'error' => null];
    }
    public function listState(int $limit = 200, int $offset = 0, string $prefix = '', string $tag = ''): array
    {
        return ['ok' => true, 'status' => 200, 'latency_ms' => 6.5, 'data' => ['total' => 1, 'items' => [['key' => 'qa:key', 'value' => 'qa_value', 'value_length' => 8, 'tags' => ['qa'], 'updated_at' => '2026-12-24T00:00:00Z']]], 'error' => null];
    }
    public function saveState(string $key, string $value, array $tags = []): array
    {
        return ['ok' => true, 'status' => 200, 'latency_ms' => 6.0, 'data' => ['status' => 'ok', 'key' => $key, 'tags' => $tags], 'error' => null];
    }
    public function deleteState(string $key): array
    {
        return ['ok' => true, 'status' => 200, 'latency_ms' => 5.5, 'data' => ['status' => 'deleted', 'key' => $key], 'error' => null];
    }
    public function search(string $query, int $limit = 8): array
    {
        return ['ok' => true, 'status' => 200, 'latency_ms' => 11.0, 'data' => ['query' => $query, 'mode' => 'hybrid', 'count' => 1, 'latency_ms' => 2.1, 'results' => [['id' => 1, 'title' => 'Sample', 'snippet' => 'Matched', 'tags' => ['qa']]]], 'error' => null];
    }
};

$sessionStub = new class extends Session {
    public function __construct() {}
    public function start(): void {}
    public function getId(): string { return 'qa_session_id_12345'; }
};
$controller = new SecondBrainController($authStub, $userRepoStub, $roleMgr, $db, $view, $csrf, $sessionStub, $clientStub);
$validToken = $csrf->generate('qa_session_id_12345');

$makeReq = function (string $method, string $uri, array $get = [], array $post = [], array $headers = []): Request {
    $headers['User-Agent'] = $headers['User-Agent'] ?? 'NexusQA/1.0';
    return new Request($method, $uri, $headers, $get, $post, '', '127.0.0.1');
};

// 3. RBAC checks
$res = $controller->overview($makeReq('GET', '/api/v1/admin/second-brain/overview'));
$assert('Unauthenticated overview returns 401', $res->getStatusCode() === 401);

$authStub->setUser(['id' => 'u_member', 'guard' => 'session']);
$res = $controller->overview($makeReq('GET', '/api/v1/admin/second-brain/overview'));
$assert('Member role forbidden on overview (403)', $res->getStatusCode() === 403);

$authStub->setUser(['id' => 'u_dev', 'guard' => 'session']);
$res = $controller->overview($makeReq('GET', '/api/v1/admin/second-brain/overview'));
$body = json_decode($res->getContent(), true);
$assert('Developer role allowed read overview (200) with envelope', $res->getStatusCode() === 200 && isset($body['data'], $body['meta']['trace_id'], $body['meta']['timestamp'], $body['message']) && $res->getHeader('X-Trace-Id') !== null);

$res = $controller->saveDoc($makeReq('POST', '/api/v1/admin/second-brain/docs', [], ['title' => 'T', 'body' => 'B'], ['X-CSRF-Token' => $validToken]));
$assert('Developer role forbidden on saveDoc (403)', $res->getStatusCode() === 403);

// 4. SecurityOfficer read + CSRF + validation + CRUD + metadata-only audit
$authStub->setUser(['id' => 'u_sec', 'guard' => 'session']);

$res = $controller->saveDoc($makeReq('POST', '/api/v1/admin/second-brain/docs', [], ['title' => 'T', 'body' => 'B']));
$assert('Missing CSRF token rejected with 419', $res->getStatusCode() === 419);

$res = $controller->saveDoc($makeReq('POST', '/api/v1/admin/second-brain/docs', [], ['title' => '', 'body' => ''], ['X-CSRF-Token' => $validToken]));
$assert('Empty doc title/body returns 422', $res->getStatusCode() === 422);

$res = $controller->showDoc($makeReq('GET', '/api/v1/admin/second-brain/docs/abc'), 'abc');
$assert('Non-numeric doc ID returns 422', $res->getStatusCode() === 422);

$res = $controller->showDoc($makeReq('GET', '/api/v1/admin/second-brain/docs/999'), '999');
$assert('Missing doc returns 404', $res->getStatusCode() === 404);

$rawSecretBody = 'SENSITIVE_BODY_MARKER_MUST_NOT_APPEAR_IN_AUDIT_LOG';
$res = $controller->saveDoc($makeReq('POST', '/api/v1/admin/second-brain/docs', [], ['title' => 'QA Doc', 'body' => $rawSecretBody, 'tags' => ['qa', 'test']], ['X-CSRF-Token' => $validToken]));
$assert('SecurityOfficer saveDoc returns 201', $res->getStatusCode() === 201);

$res = $controller->deleteDoc($makeReq('DELETE', '/api/v1/admin/second-brain/docs/42', [], [], ['X-CSRF-Token' => $validToken]), '42');
$assert('SecurityOfficer deleteDoc returns 200', $res->getStatusCode() === 200);

$rawSecretVal = 'SENSITIVE_STATE_VALUE_MARKER_MUST_NOT_APPEAR_IN_AUDIT';
$res = $controller->saveState($makeReq('POST', '/api/v1/admin/second-brain/state', [], ['key' => 'qa:test', 'value' => $rawSecretVal, 'tags' => 'qa,state'], ['X-CSRF-Token' => $validToken]));
$assert('SecurityOfficer saveState returns 200', $res->getStatusCode() === 200);

$res = $controller->deleteState($makeReq('DELETE', '/api/v1/admin/second-brain/state', ['key' => 'qa:test'], [], ['X-CSRF-Token' => $validToken]));
$assert('SecurityOfficer deleteState returns 200', $res->getStatusCode() === 200);

$res = $controller->search($makeReq('POST', '/api/v1/admin/second-brain/search', [], ['query' => 'hybrid test', 'limit' => 5], ['X-CSRF-Token' => $validToken]));
$sBody = json_decode($res->getContent(), true);
$assert('Search playground returns 200 with hybrid mode', $res->getStatusCode() === 200 && ($sBody['data']['mode'] ?? '') === 'hybrid');

// Verify audit logs exist and NEVER contain raw bodies or values
$auditLoggerCheck = new AuditLogger($db, $ledgerPath);
$ledgerEntries = array_values(array_filter(
    $auditLoggerCheck->getRecentLogs(50),
    static fn($e): bool => is_array($e) && str_starts_with((string)($e['action'] ?? ''), 'SECOND_BRAIN_')
));
$allAuditText = json_encode($ledgerEntries);
$assert('4 SECOND_BRAIN_* audit entries recorded', count($ledgerEntries) >= 4, 'count=' . count($ledgerEntries));
$assert('Audit logs exclude raw doc body', !str_contains((string)$allAuditText, $rawSecretBody));
$assert('Audit logs exclude raw state value', !str_contains((string)$allAuditText, $rawSecretVal));

// 5. HTML view render & static security checks
$res = $controller->index($makeReq('GET', '/admin/second-brain'));
$html = $res->getContent();
$assert('Admin view renders 200 with title & CSP nonce', $res->getStatusCode() === 200 && str_contains($html, 'Second Brain Database Monitor') && str_contains($html, 'nonce='));

$jsContent = (string)file_get_contents($baseDir . '/js/second-brain-admin.js');
$assert('JS contains zero innerHTML usage', !preg_match('/\.\s*innerHTML\b|outerHTML\b|document\.write\s*\(/', $jsContent));
$assert('JS contains zero eval()', !preg_match('/\beval\s*\(/', $jsContent));

$viewContent = (string)file_get_contents($baseDir . '/resources/views/admin/second_brain.php');
$assert('View references appBase and second-brain-admin.js', str_contains($viewContent, '$baseEsc') && str_contains($viewContent, 'second-brain-admin.js'));

echo "Summary: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);

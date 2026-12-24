<?php
declare(strict_types=1);

namespace Nexus\Console;

use Nexus\Core\Container;
use Nexus\Database\Database;
use Nexus\Database\MigrationRunner;
use Nexus\Compliance\ComplianceVerifier;
use Nexus\Queue\Worker;
use Nexus\Schedule\Scheduler;
use Nexus\Cache\Cache;
use Nexus\Core\Router;
use Nexus\Mail\MailJail;
use Nexus\Security\ServerSecurityAuditor;

/**
 * Terminal Command Dispatcher & Scaffolding Engine
 */
class ConsoleKernel
{
    private Container $container;
    private string $basePath;

    public function __construct(Container $container, string $basePath)
    {
        $this->container = $container;
        $this->basePath = $basePath;
    }

    public function handle(array $argv): int
    {
        $command = $argv[1] ?? 'help';
        $arg1 = $argv[2] ?? '';

        return match ($command) {
            'migrate' => $this->handleMigrate(),
            'migrate:rollback' => $this->handleRollback(),
            'db:seed' => $this->handleSeed($arg1),
            'compliance:verify' => $this->handleComplianceVerify(),
            'server:audit' => $this->handleServerAudit(),
            'panel:env-check' => $this->handlePanelEnvCheck($argv),
            'panel:migrate' => $this->handlePanelMigrate(),
            'queue:work' => $this->handleQueueWork($argv),
            'schedule:run' => $this->handleScheduleRun(),
            'routes:list' => $this->handleRoutesList(),
            'cache:clear' => $this->handleCacheClear(),
            'mail:prune-jails' => $this->handlePruneJails(),
            'mail:ingest' => $this->handleMailIngest($arg1),
            'mail:sync-external' => $this->handleMailSyncExternal(),
            'pm:snapshot-sprints' => $this->handlePmSnapshotSprints(),
            'pm:run-recurring' => $this->handlePmRunRecurring(),
            'pm:reap-leases' => $this->handlePmReapLeases(),
            'pm:notify-overdue' => $this->handlePmNotifyOverdue(),
            'pm:send-digest' => $this->handlePmSendDigest(),
            'down' => $this->handleDown($arg1),
            'up' => $this->handleUp(),
            'make:model' => $this->handleMakeModel($arg1),
            'make:controller' => $this->handleMakeController($arg1),
            'make:migration' => $this->handleMakeMigration($arg1),
            default => $this->showHelp(),
        };
    }

    private function handleMigrate(): int
    {
        echo "\033[1;36m[Nexus]\033[0m Executing pending database migrations...\n";
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $runner = new MigrationRunner($db);
        $applied = $runner->migrate();

        if (empty($applied)) {
            echo "\033[0;32mNothing to migrate.\033[0m All schemas up to date.\n";
        } else {
            foreach ($applied as $m) {
                echo "  \033[0;32m✔\033[0m Applied: {$m}\n";
            }
        }

        return 0;
    }

    private function handleRollback(): int
    {
        echo "\033[1;33m[Nexus]\033[0m Rolling back last migration batch...\n";
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $runner = new MigrationRunner($db);
        $rolled = $runner->rollback();

        foreach ($rolled as $m) {
            echo "  \033[0;33m↺\033[0m Rolled back: {$m}\n";
        }

        return 0;
    }

    private function handleSeed(string $seederClass): int
    {
        $class = $seederClass ?: 'Database\Seeders\DatabaseSeeder';
        echo "\033[1;36m[Nexus]\033[0m Running seeder: {$class}...\n";

        /** @var Database $db */
        $db = $this->container->make(Database::class);
        if (class_exists($class) && is_subclass_of($class, \Nexus\Database\Seeder::class)) {
            $instance = new $class();
            $instance->run($db);
            echo "\033[0;32m✔\033[0m Database seeded successfully.\n";
            return 0;
        }

        echo "\033[0;31m✘\033[0m Seeder class '{$class}' not found.\n";
        return 1;
    }

    private function handleComplianceVerify(): int
    {
        echo "\033[1;35m════════════════════════════════════════════════════════════════\033[0m\n";
        echo "\033[1;35m  DREAMBOX NEXUS 10-POINT REGULATORY COMPLIANCE VERIFIER        \033[0m\n";
        echo "\033[1;35m  Standards: PCI-DSS v4.0 | HIPAA | NIST CSF 2.0 | EU GDPR      \033[0m\n";
        echo "\033[1;35m════════════════════════════════════════════════════════════════\033[0m\n\n";

        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $verifier = new ComplianceVerifier($db);
        $results = $verifier->verifyAll();

        $allPassed = true;
        foreach ($results as $check) {
            $badge = $check['passed'] ? "\033[0;32m[PASS]\033[0m" : "\033[0;31m[FAIL]\033[0m";
            if (!$check['passed']) $allPassed = false;
            echo "{$badge} {$check['name']}\n";
            echo "       └─ \033[0;90m{$check['details']}\033[0m\n";
        }

        echo "\n";
        if ($allPassed) {
            echo "\033[1;32m✔ 100% COMPLIANT: All 10 regulatory gates successfully passed.\033[0m\n";
            return 0;
        }

        echo "\033[1;31m✘ COMPLIANCE DEFICIT: Resolve failing items above before audit.\033[0m\n";
        return 1;
    }

    private function handleServerAudit(): int
    {
        echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n";
        echo "\033[1;36m  DREAMBOX NEXUS LIVE SERVER SECURITY POSTURE AUDITOR           \033[0m\n";
        echo "\033[1;36m  Domains: PHP | Nginx | TLS | Filesystem | Kernel | Ports      \033[0m\n";
        echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n\n";

        $auditor = new ServerSecurityAuditor($this->basePath);
        $report = $auditor->audit();
        $host = $report['host'] ?? [];

        echo "Host: \033[1;37m" . ($host['hostname'] ?? 'localhost') . "\033[0m | OS: " . ($host['os_name'] ?? '') . " (" . ($host['kernel'] ?? '') . ")\n";
        echo "PHP: " . ($host['php_version'] ?? PHP_VERSION) . " (" . ($host['php_sapi'] ?? PHP_SAPI) . ") | User: " . ($host['process_user'] ?? 'unknown') . " | Env: " . ($host['app_env'] ?? 'local') . "\n\n";

        $grouped = [];
        foreach ($report['checks'] as $check) {
            $grouped[$check['category']][] = $check;
        }

        foreach ($report['categories'] as $catId => $catMeta) {
            echo "\033[1;35m[{$catMeta['label']}] ({$catMeta['score']}% | {$catMeta['passed']}/{$catMeta['total']} passed)\033[0m\n";
            foreach ($grouped[$catId] ?? [] as $check) {
                $badge = match ($check['status']) {
                    'pass' => "\033[0;32m[PASS]\033[0m",
                    'warn' => "\033[0;33m[WARN]\033[0m",
                    default => "\033[0;31m[FAIL]\033[0m",
                };
                $sev = strtoupper($check['severity']);
                echo "  {$badge} [{$sev}] {$check['title']}\n";
                echo "         └─ \033[0;90mObserved: {$check['actual']} | Expected: {$check['expected']}\033[0m\n";
                if ($check['status'] !== 'pass') {
                    echo "         └─ \033[0;36mFix: {$check['remediation']}\033[0m\n";
                }
            }
            echo "\n";
        }

        $summary = $report['summary'];
        $color = $report['status'] === 'HARDENED' ? "\033[1;32m" : ($report['status'] === 'CRITICAL EXPOSURE' ? "\033[1;31m" : "\033[1;33m");
        echo "{$color}SCORE: {$report['score']}% (Grade {$report['grade']}) — {$report['status']}\033[0m ";
        echo "({$summary['passed']} passed, {$summary['warned']} warned, {$summary['failed']} failed, {$summary['listening_ports_total']} listening sockets)\n";

        return $summary['failed'] > 0 ? 1 : 0;
    }

    private function handleQueueWork(array $argv): int
    {
        echo "\033[1;36m[Nexus]\033[0m Starting background worker (SKIP LOCKED)...\n";
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $worker = new Worker($db);
        $worker->run('default', 0, 128, 2);
        return 0;
    }

    private function handleScheduleRun(): int
    {
        echo "\033[1;36m[Nexus]\033[0m Evaluating scheduled crontab tasks...\n";
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $scheduler = Scheduler::registerDefaultTasks(new Scheduler(null, $db));
        $results = $scheduler->run();

        foreach ($results as $res) {
            $badge = $res['success'] ? "\033[0;32m✔\033[0m" : "\033[0;31m✘\033[0m";
            echo "  {$badge} {$res['name']} ({$res['duration_ms']}ms)\n";
        }
        return 0;
    }

    private function handleRoutesList(): int
    {
        /** @var Router $router */
        $router = $this->container->make(Router::class);
        $routes = $router->getRoutes();

        echo "\n\033[1;37m" . str_pad("METHOD", 8) . str_pad("URI", 35) . "MIDDLEWARE\033[0m\n";
        echo str_repeat("─", 65) . "\n";

        foreach ($routes as $r) {
            $methodCol = "\033[0;36m" . str_pad($r['method'], 8) . "\033[0m";
            $uriCol = str_pad($r['uri'], 35);
            $mwCol = !empty($r['middleware']) ? implode(', ', array_map(fn($m) => is_string($m) ? basename(str_replace('\\', '/', $m)) : 'Closure', $r['middleware'])) : 'None';
            echo "{$methodCol}{$uriCol}{$mwCol}\n";
        }
        echo "\n";
        return 0;
    }

    private function handleCacheClear(): int
    {
        /** @var Cache $cache */
        $cache = $this->container->make(Cache::class);
        $cache->flush();
        $prunedJails = (new MailJail())->pruneExpired();
        echo "\033[0;32m✔\033[0m System cache and temporary session files flushed ({$prunedJails} expired reader jails shredded).\n";
        return 0;
    }

    private function handlePruneJails(): int
    {
        $pruned = (new MailJail())->pruneExpired();
        echo "\033[0;32m✔\033[0m Expired Webmail reader jails shredded: {$pruned}\n";
        return 0;
    }

    private function handleMailIngest(string $envelopeRecipient): int
    {
        $raw = stream_get_contents(STDIN);
        if (!is_string($raw) || trim($raw) === '') {
            echo "\033[0;31m✘\033[0m No RFC 5322 message data received on STDIN.\n";
            return 1;
        }
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $mailDir = $this->basePath . '/storage/app/private/mail';
        $mailRepo = new \Nexus\Mail\MailRepository($db, $mailDir);
        $wsRepo = new \Nexus\Mail\MailWorkspaceRepository($db, $mailDir);
        $ingest = new \Nexus\Mail\MailIngestService($mailRepo, $wsRepo, new \Nexus\Mail\MailScanner());
        $res = $ingest->ingestRawMessage($raw, trim($envelopeRecipient));
        if (!empty($res['delivered'])) {
            echo "\033[0;32m✔\033[0m {$res['reason']}\n";
            return 0;
        }
        echo "\033[0;33m!\033[0m {$res['reason']}\n";
        return 67; // EX_NOUSER: Postfix pipe(8) emits RFC 5321 550 User unknown
    }

    private function handleMailSyncExternal(): int
    {
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $mailDir = $this->basePath . '/storage/app/private/mail';
        $mailRepo = new \Nexus\Mail\MailRepository($db, $mailDir);
        $hasher = new \Nexus\Crypto\Hasher();
        $session = new \Nexus\Security\Session($db);
        $userRepo = new \Nexus\Auth\UserRepository($db, $hasher);
        $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
        $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
        $view = new \Nexus\View\View($this->basePath . '/resources/views');
        $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
        $controller = new \Nexus\Mail\MailController(
            $auth,
            $userRepo,
            $roleMgr,
            $mailRepo,
            new \Nexus\Mail\MailScanner(),
            new \Nexus\Mail\MailJail(),
            $db,
            $view,
            $csrf,
            $session
        );

        $now = time();
        $syncedTotal = 0;
        $accountsChecked = 0;

        foreach ($mailRepo->getAllMailboxes() as $mb) {
            $interval = (int)($mb['settings']['external_sync_interval_seconds'] ?? 0);
            if ($interval <= 0) {
                continue;
            }
            $uid = (string)($mb['user_id'] ?? '');
            if ($uid === '') {
                continue;
            }
            $user = $userRepo->findById($uid);
            if ($user === null || !$roleMgr->userHasPermission($user, 'mail.access')) {
                continue;
            }
            $effectiveCadence = max(60, $interval);
            foreach ($mailRepo->getAccounts($uid) as $accSummary) {
                $lastRaw = (string)($accSummary['last_synced_at'] ?? '');
                $lastTs = $lastRaw !== '' ? (strtotime($lastRaw . ' UTC') ?: 0) : 0;
                if ($lastTs > 0 && ($now - $lastTs) < $effectiveCadence) {
                    continue;
                }
                $accId = (string)($accSummary['id'] ?? '');
                $fullAcc = $accId !== '' ? $mailRepo->getAccountById($uid, $accId, true) : null;
                if ($fullAcc === null) {
                    continue;
                }
                $accountsChecked++;
                try {
                    $res = $controller->syncSingleAccountForUser($user, $mb, $fullAcc);
                    $syncedTotal += (int)$res['synced_count'];
                } catch (\Throwable $e) {
                    echo "\033[0;33m!\033[0m Account {$accId} sync failed: {$e->getMessage()}\n";
                }
            }
        }

        echo "\033[0;32m✔\033[0m Synced {$syncedTotal} new message(s) across {$accountsChecked} due external account(s).\n";
        return 0;
    }

    private function handlePmSnapshotSprints(): int
    {
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $projectRepo = new \Nexus\Pm\ProjectRepository($db);
        $taskRepo = new \Nexus\Pm\TaskRepository($db);
        $sprintRepo = new \Nexus\Pm\SprintRepository($db);
        $service = new \Nexus\Pm\SprintService($sprintRepo, $taskRepo, $projectRepo);
        $res = $service->captureAllActiveSnapshots();
        echo "\033[0;32m✔\033[0m PM Sprint burndown snapshots captured for {$res['date']}: {$res['captured']} active sprint(s).\n";
        return 0;
    }

    private function handlePmRunRecurring(): int
    {
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $svc = new \Nexus\Pm\RecurringTaskService(
            new \Nexus\Pm\ProjectRepository($db),
            new \Nexus\Pm\TaskRepository($db),
            $db
        );
        $res = $svc->runDueRules(null, null, 'system');
        echo "\033[0;32m✔\033[0m PM Recurring tasks executed: {$res['count']} task(s) spawned.\n";
        return 0;
    }

    private function handlePmReapLeases(): int
    {
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $agentRepo = new \Nexus\Pm\AgentRepository($db);
        $reaped = $agentRepo->expireStaleLeases();
        echo "\033[0;32m✔\033[0m PM Stale lease reaper completed: {$reaped} expired lease(s) released.\n";
        return 0;
    }

    private function handlePmNotifyOverdue(): int
    {
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $projectRepo = new \Nexus\Pm\ProjectRepository($db);
        $taskRepo = new \Nexus\Pm\TaskRepository($db);
        $notif = new \Nexus\Pm\NotificationService(new \Nexus\Pm\CollaborationRepository($db));
        $projects = $projectRepo->listAccessible(['id' => 'system'], true, 'active');
        $today = gmdate('Y-m-d');
        $sent = 0;

        foreach ($projects as $p) {
            $tasks = $taskRepo->listByProject((string)$p['id'], [], 500, 0)['tasks'];
            foreach ($tasks as $t) {
                $slug = strtolower((string)($t['status_slug'] ?? ''));
                if (in_array($slug, ['done', 'completed', 'closed', 'declined', 'vetting'], true)) {
                    continue;
                }
                $due = substr((string)($t['due_date'] ?? ''), 0, 10);
                if ($due === '' || $due > $today) {
                    continue;
                }
                $recipient = trim((string)($t['assignee_id'] ?? $p['owner_id'] ?? ''));
                if ($recipient === '') {
                    continue;
                }
                $notif->notify(
                    $recipient,
                    str_starts_with($recipient, 'agt_') ? 'agent' : 'human',
                    (string)$p['id'],
                    (string)$t['id'],
                    'task.overdue',
                    'Overdue Work Item: ' . (string)$t['task_key'],
                    '"' . (string)$t['title'] . '" was due on ' . $due . '.',
                    'system',
                    'human'
                );
                $sent++;
            }
        }

        echo "\033[0;32m✔\033[0m PM Overdue alert scan completed: {$sent} notification(s) dispatched.\n";
        return 0;
    }

    private function handlePmSendDigest(): int
    {
        /** @var Database $db */
        $db = $this->container->make(Database::class);
        $projectRepo = new \Nexus\Pm\ProjectRepository($db);
        $taskRepo = new \Nexus\Pm\TaskRepository($db);
        $govRepo = new \Nexus\Pm\GovernanceRepository($db);
        $planning = new \Nexus\Pm\PlanningService($projectRepo, $taskRepo, $govRepo, $db);
        $projects = $projectRepo->listAccessible(['id' => 'system'], true, 'active');
        $overview = $planning->buildPortfolioOverview($projects);
        $shareSvc = new \Nexus\Pm\ShareAndNotifyService($db);
        $digest = $shareSvc->buildWeeklyDigest($overview);

        $dir = $this->basePath . '/storage/app/private/pm/digests';
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $file = $dir . '/digest_' . gmdate('Y-m-d') . '.md';
        @file_put_contents($file, (string)($digest['markdown'] ?? ''), LOCK_EX);
        @chmod($file, 0600);

        echo "\033[0;32m✔\033[0m PM Weekly Portfolio Digest generated (" . count($projects) . " active projects) -> {$file}\n";
        return 0;
    }

    private function handleDown(string $secret): int
    {
        $downDir = $this->basePath . '/storage/framework';
        if (!is_dir($downDir)) {
            mkdir($downDir, 0700, true);
        }
        @chmod($downDir, 0700);

        $token = $secret ?: bin2hex(random_bytes(16));
        $appKey = (string)\Nexus\Core\Env::get('APP_KEY', '');
        $data = [
            'down_at' => time(),
            'secret_hmac' => hash_hmac('sha256', $token, $appKey),
            'message' => 'Service Unavailable for Maintenance.',
        ];

        $downFile = $downDir . '/down';
        file_put_contents($downFile, json_encode($data, JSON_PRETTY_PRINT), LOCK_EX);
        @chmod($downFile, 0600);
        echo "\033[0;33mApplication is now in maintenance mode.\033[0m\n";
        echo "Bypass Secret Cookie: \033[1;37mnexus_maintenance_bypass={$token}\033[0m\n";
        return 0;
    }

    private function handleUp(): int
    {
        $downFile = $this->basePath . '/storage/framework/down';
        if (file_exists($downFile)) {
            unlink($downFile);
        }
        echo "\033[0;32mApplication is now live and accepting traffic.\033[0m\n";
        return 0;
    }

    private function handleMakeModel(string $name): int
    {
        if (trim($name) === '') {
            echo "\033[0;31mPlease provide a model name: php bin/nexus make:model User\033[0m\n";
            return 1;
        }
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $name)) {
            echo "\033[0;31mInvalid model name. Only letters, numbers, and underscores starting with a letter/underscore are allowed.\033[0m\n";
            return 1;
        }

        $file = $this->basePath . "/src/Models/{$name}.php";
        $dir = dirname($file);
        if (!is_dir($dir)) mkdir($dir, 0755, true);

        $table = strtolower($name) . 's';
        $stub = "<?php\ndeclare(strict_types=1);\n\nnamespace Nexus\\Models;\n\nuse Nexus\\Database\\Model;\n\nclass {$name} extends Model\n{\n    protected string \$table = '{$table}';\n    protected array \$fillable = [];\n}\n";

        file_put_contents($file, $stub);
        echo "\033[0;32m✔\033[0m Model created: src/Models/{$name}.php\n";
        return 0;
    }

    private function handleMakeController(string $name): int
    {
        if (trim($name) === '') {
            echo "\033[0;31mPlease provide a controller name: php bin/nexus make:controller UserController\033[0m\n";
            return 1;
        }
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $name)) {
            echo "\033[0;31mInvalid controller name. Only letters, numbers, and underscores starting with a letter/underscore are allowed.\033[0m\n";
            return 1;
        }

        $file = $this->basePath . "/src/Controllers/{$name}.php";
        $dir = dirname($file);
        if (!is_dir($dir)) mkdir($dir, 0755, true);

        $stub = "<?php\ndeclare(strict_types=1);\n\nnamespace Nexus\\Controllers;\n\nuse Nexus\\Core\\Request;\nuse Nexus\\Core\\Response;\n\nclass {$name}\n{\n    public function index(Request \$request): Response\n    {\n        return Response::json([], 'Index retrieved.', 200, [], \$request->getTraceId());\n    }\n}\n";

        file_put_contents($file, $stub);
        echo "\033[0;32m✔\033[0m Controller created: src/Controllers/{$name}.php\n";
        return 0;
    }

    private function handlePanelEnvCheck(array $argv): int
    {
        $skipDb = in_array('--skip-db', $argv, true);
        $ensureStorage = in_array('--ensure-storage', $argv, true);

        echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n";
        echo "\033[1;36m  DBPANEL TIER 0 ENVIRONMENT & PRIVILEGE CHECK                  \033[0m\n";
        echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n\n";

        $configFile = $this->basePath . '/config/panel.php';
        $panelConfig = is_file($configFile) ? (require $configFile) : [];
        if (!is_array($panelConfig)) {
            $panelConfig = [];
        }

        $panelDb = new \Nexus\Panel\PanelDatabase(
            is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
        );
        $checker = new \Nexus\Panel\PanelEnvironmentChecker($this->basePath, $panelDb, $panelConfig);
        $report = $checker->runChecks(!$skipDb, $ensureStorage);

        foreach ($report['checks'] as $check) {
            if ($check['passed']) {
                $badge = $check['severity'] === 'info' ? "\033[0;36m[INFO]\033[0m" : "\033[0;32m[PASS]\033[0m";
            } elseif ($check['severity'] === 'warning') {
                $badge = "\033[0;33m[WARN]\033[0m";
            } else {
                $badge = "\033[0;31m[FAIL]\033[0m";
            }
            echo "{$badge} {$check['name']}\n";
            echo "       └─ \033[0;90m{$check['details']}\033[0m\n";
        }

        echo "\n";
        if ($report['ok']) {
            echo "\033[1;32m✔ DBPanel Tier 0 environment check passed.\033[0m\n";
            return 0;
        }

        echo "\033[1;31m✘ DBPanel Tier 0 environment check failed.\033[0m\n";
        return 1;
    }

    private function handlePanelMigrate(): int
    {
        echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n";
        echo "\033[1;36m  DBPANEL MONGODB 8.0 SCHEMA & INDEX MIGRATION                  \033[0m\n";
        echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n\n";

        try {
            $configFile = $this->basePath . '/config/panel.php';
            $panelConfig = is_file($configFile) ? (require $configFile) : [];
            $panelDb = new \Nexus\Panel\PanelDatabase(
                is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
            );
            $manager = new \Nexus\Panel\PanelSchemaManager($panelDb);
            $result = $manager->migrate();

            foreach ($result['collections'] as $coll => $idxCount) {
                echo "  \033[0;32m✔\033[0m {$coll} ({$idxCount} indexes ensured)\n";
            }
            echo "\n\033[1;32m✔ Schema v{$result['schema_version']} ready: " . count($result['collections']) . " collections, {$result['indexes_ensured']} indexes ensured.\033[0m\n";
            return 0;
        } catch (\Throwable $e) {
            echo "\033[1;31m✘ DBPanel migration failed: " . $e->getMessage() . "\033[0m\n";
            return 1;
        }
    }

    private function handleMakeMigration(string $name): int
    {
        if (trim($name) === '') {
            echo "\033[0;31mPlease provide a migration name: php bin/nexus make:migration create_orders_table\033[0m\n";
            return 1;
        }
        if (!preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $name)) {
            echo "\033[0;31mInvalid migration name. Only letters, numbers, and underscores starting with a letter/underscore are allowed.\033[0m\n";
            return 1;
        }

        $prefix = date('Ymd_His');
        $filename = "{$prefix}_{$name}.sql";
        $file = $this->basePath . "/database/migrations/{$filename}";

        $stub = "-- {$filename}\nCREATE TABLE IF NOT EXISTS {$name} (\n    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,\n    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;\n";

        file_put_contents($file, $stub);
        echo "\033[0;32m✔\033[0m Migration created: database/migrations/{$filename}\n";
        return 0;
    }

    private function showHelp(): int
    {
        echo "\033[1;36mDreambox Nexus CLI Runner (v0.1.0 Alpha)\033[0m\n\n";
        echo "Available Commands:\n";
        echo "  \033[0;32mmigrate\033[0m                 Run pending database schema migrations\n";
        echo "  \033[0;32mmigrate:rollback\033[0m        Undo the last database migration batch\n";
        echo "  \033[0;32mdb:seed\033[0m                 Run database seeders\n";
        echo "  \033[0;32mcompliance:verify\033[0m       Execute 10-point regulatory audit (PCI/HIPAA/NIST/GDPR)\n";
        echo "  \033[0;32mserver:audit\033[0m            Execute 6-domain host & server security posture audit\n";
        echo "  \033[0;32mpanel:env-check\033[0m         Verify DBPanel Tier 0 runtime, perms & dbpanel DB (--skip-db, --ensure-storage)\n";
        echo "  \033[0;32mpanel:migrate\033[0m           Idempotently create DBPanel MongoDB 8.0 collections & indexes\n";
        echo "  \033[0;32mqueue:work\033[0m              Start background queue worker daemon\n";
        echo "  \033[0;32mschedule:run\033[0m            Run scheduled recurring tasks\n";
        echo "  \033[0;32mroutes:list\033[0m             Display registered route directory and middleware map\n";
        echo "  \033[0;32mcache:clear\033[0m             Flush application cache store\n";
        echo "  \033[0;32mmail:ingest [addr]\033[0m      Ingest raw RFC 5322 email from STDIN (direct/alias/catch-all)\n";
        echo "  \033[0;32mmail:sync-external\033[0m      Auto-sync due external mail accounts per user schedule\n";
        echo "  \033[0;32mpm:snapshot-sprints\033[0m     Capture daily burndown snapshots for active sprints\n";
        echo "  \033[0;32mpm:run-recurring\033[0m        Spawn due recurring PM tasks across active projects\n";
        echo "  \033[0;32mpm:reap-leases\033[0m          Release expired AI agent task leases\n";
        echo "  \033[0;32mpm:notify-overdue\033[0m       Dispatch in-app alerts for overdue PM tasks\n";
        echo "  \033[0;32mpm:send-digest\033[0m          Generate weekly portfolio health digest snapshot\n";
        echo "  \033[0;32mdown / up\033[0m               Toggle zero-downtime maintenance mode\n";
        echo "  \033[0;32mmake:model\033[0m              Generate new mass-assignment safe model\n";
        echo "  \033[0;32mmake:controller\033[0m         Generate new HTTP controller\n";
        echo "  \033[0;32mmake:migration\033[0m          Create timestamped migration file\n\n";
        return 0;
    }
}


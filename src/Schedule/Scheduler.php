<?php
declare(strict_types=1);

namespace Nexus\Schedule;

use Closure;
use InvalidArgumentException;
use Nexus\Cache\Lock;
use Nexus\Console\ConsoleKernel;
use Nexus\Core\App;
use Nexus\Core\Container;
use Nexus\Core\Logger;
use Nexus\Database\Database;
use Throwable;

/**
 * Single-Cron Centralized Task Scheduler
 */
class Scheduler
{
    private const ALLOWED_COMMANDS = [
        'php bin/nexus cache:clear' => ['nexus', 'cache:clear'],
        'php bin/nexus compliance:verify' => ['nexus', 'compliance:verify'],
        'php bin/nexus mail:prune-jails' => ['nexus', 'mail:prune-jails'],
        'php bin/nexus mail:sync-external' => ['nexus', 'mail:sync-external'],
        'php bin/nexus pm:snapshot-sprints' => ['nexus', 'pm:snapshot-sprints'],
        'php bin/nexus migrate' => ['nexus', 'migrate'],
        'php bin/nexus migrate:rollback' => ['nexus', 'migrate:rollback'],
        'php bin/nexus queue:work' => ['nexus', 'queue:work'],
        'php bin/nexus routes:list' => ['nexus', 'routes:list'],
        'cache:clear' => ['nexus', 'cache:clear'],
        'compliance:verify' => ['nexus', 'compliance:verify'],
        'mail:prune-jails' => ['nexus', 'mail:prune-jails'],
        'mail:sync-external' => ['nexus', 'mail:sync-external'],
        'pm:snapshot-sprints' => ['nexus', 'pm:snapshot-sprints'],
        'migrate' => ['nexus', 'migrate'],
        'migrate:rollback' => ['nexus', 'migrate:rollback'],
        'queue:work' => ['nexus', 'queue:work'],
        'routes:list' => ['nexus', 'routes:list'],
    ];

    private array $events = [];
    private ?Logger $logger;
    private ?Database $db;
    private string $lockPath;

    public function __construct(?Logger $logger = null, ?Database $db = null, ?string $lockPath = null)
    {
        $this->logger = $logger;
        $this->db = $db;
        $this->lockPath = $lockPath ?? dirname(__DIR__, 2) . '/storage/cache';
    }

    public static function registerDefaultTasks(self $scheduler): self
    {
        $scheduler->command('php bin/nexus cache:clear', 'Prune Temporary Files')->daily();
        $scheduler->command('php bin/nexus mail:prune-jails', 'Prune Expired Webmail Jails')->hourly();
        $scheduler->command('php bin/nexus mail:sync-external', 'Auto-Sync External Mail Accounts')->everyMinute();
        $scheduler->command('php bin/nexus compliance:verify', 'Compliance Audit')->weekly();
        return $scheduler;
    }

    public static function registerPmTasks(self $scheduler): self
    {
        $scheduler->command('php bin/nexus pm:snapshot-sprints', 'Capture Daily PM Sprint Burndown Snapshots')->daily();
        return $scheduler;
    }

    public function call(Closure|callable $callback, string $name = 'anonymous'): static
    {
        $this->events[] = [
            'type' => 'callback',
            'handler' => $callback,
            'name' => $name,
            'interval' => '* * * * *',
            'last_run' => null,
        ];
        return $this;
    }

    public function command(string $command, string $name = ''): static
    {
        $this->assertSafeCommand($command);

        $this->events[] = [
            'type' => 'command',
            'handler' => $command,
            'name' => $name ?: $command,
            'interval' => '* * * * *',
            'last_run' => null,
        ];
        return $this;
    }

    private function assertSafeCommand(string $command): void
    {
        $normalized = trim($command);
        if (!isset(self::ALLOWED_COMMANDS[$normalized])) {
            throw new InvalidArgumentException("Disallowed scheduled command: '{$command}'. Only allowlisted Nexus console commands are permitted.");
        }
    }

    public function everyMinute(): static
    {
        $this->setLastInterval('* * * * *');
        return $this;
    }

    public function hourly(): static
    {
        $this->setLastInterval('0 * * * *');
        return $this;
    }

    public function daily(): static
    {
        $this->setLastInterval('0 0 * * *');
        return $this;
    }

    public function weekly(): static
    {
        $this->setLastInterval('0 0 * * 0');
        return $this;
    }

    public function monthly(): static
    {
        $this->setLastInterval('0 0 1 * *');
        return $this;
    }

    private function setLastInterval(string $cron): void
    {
        $idx = count($this->events) - 1;
        if ($idx >= 0) {
            $this->events[$idx]['interval'] = $cron;
        }
    }

    public function getEvents(): array
    {
        $state = $this->loadState();
        $events = [];
        foreach ($this->events as $event) {
            $name = $event['name'];
            if (isset($state[$name])) {
                $event['last_run'] = $state[$name]['last_run'] ?? $event['last_run'];
                $event['last_success'] = $state[$name]['success'] ?? null;
                $event['last_duration_ms'] = $state[$name]['duration_ms'] ?? null;
            }
            $events[] = $event;
        }
        return $events;
    }

    public function run(bool $enforceSchedule = true): array
    {
        $executed = [];
        $state = $this->loadState();
        $baseDir = dirname(__DIR__, 2);
        $kernelContainer = null;

        foreach ($this->events as &$event) {
            $recordedLast = $state[$event['name']]['last_run'] ?? ($event['last_run'] ?? null);
            $lastRun = $recordedLast !== null ? (int)$recordedLast : null;
            if ($enforceSchedule && !$this->isEventDue($event, $lastRun, time())) {
                $executed[] = [
                    'name' => $event['name'],
                    'success' => true,
                    'skipped' => true,
                    'duration_ms' => 0.0,
                    'output' => 'Skipped: schedule interval not due yet.',
                ];
                continue;
            }

            $lock = new Lock($this->db, 'schedule:' . md5($event['name']), 300, $this->lockPath);
            if (!$lock->acquire()) {
                $executed[] = [
                    'name' => $event['name'],
                    'success' => false,
                    'skipped' => true,
                    'duration_ms' => 0.0,
                    'output' => 'Skipped: overlapping execution prevented by mutex lock.',
                ];
                continue;
            }

            $startTime = microtime(true);
            $success = true;
            $output = '';

            try {
                if ($event['type'] === 'callback') {
                    $handler = $event['handler'];
                    $res = $handler();
                    $output = is_string($res) ? $res : 'Done';
                } else {
                    $this->assertSafeCommand((string)$event['handler']);
                    $argv = self::ALLOWED_COMMANDS[trim((string)$event['handler'])];
                    if ($kernelContainer === null) {
                        $existing = Container::getInstance();
                        try {
                            $existing->make(Database::class);
                            $kernelContainer = $existing;
                        } catch (Throwable) {
                            $app = new App($baseDir);
                            $kernelContainer = $app->getContainer();
                        }
                    }
                    $kernel = new ConsoleKernel($kernelContainer, $baseDir);
                    ob_start();
                    try {
                        $exitCode = $kernel->handle($argv);
                    } finally {
                        $output = (string)ob_get_clean();
                    }
                    if ($exitCode !== 0) {
                        $success = false;
                    }
                }
            } catch (Throwable $e) {
                $success = false;
                $output = $e->getMessage();
                if ($this->logger !== null) {
                    $this->logger->error("Scheduled task [{$event['name']}] failed: " . $e->getMessage());
                }
            } finally {
                $lock->release();
            }

            $duration = round((microtime(true) - $startTime) * 1000, 2);
            $now = time();
            $event['last_run'] = $now;

            $state[$event['name']] = [
                'last_run' => $now,
                'success' => $success,
                'duration_ms' => $duration,
            ];

            $executed[] = [
                'name' => $event['name'],
                'success' => $success,
                'duration_ms' => $duration,
                'output' => trim($output),
            ];
        }

        $this->saveState($state);

        return $executed;
    }

    private function isEventDue(array $event, ?int $lastRun, int $now): bool
    {
        if ($lastRun === null || $lastRun <= 0) {
            return true;
        }

        return match ((string)($event['interval'] ?? '* * * * *')) {
            '0 * * * *' => gmdate('Y-m-d H', $lastRun) !== gmdate('Y-m-d H', $now),
            '0 0 * * *' => gmdate('Y-m-d', $lastRun) !== gmdate('Y-m-d', $now),
            '0 0 * * 0' => gmdate('o-W', $lastRun) !== gmdate('o-W', $now),
            '0 0 1 * *' => gmdate('Y-m', $lastRun) !== gmdate('Y-m', $now),
            default => ($now - $lastRun) >= 60,
        };
    }

    private function loadState(): array
    {
        $stateFile = $this->lockPath . '/scheduler_state.json';
        if (!file_exists($stateFile) || is_link($stateFile) || !is_readable($stateFile)) {
            return [];
        }
        $raw = (string)@file_get_contents($stateFile);
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    private function saveState(array $state): void
    {
        if (!is_dir($this->lockPath)) {
            @mkdir($this->lockPath, 0750, true);
        }
        $stateFile = $this->lockPath . '/scheduler_state.json';
        if (is_link($stateFile)) {
            return;
        }
        $isNew = !file_exists($stateFile);
        @file_put_contents($stateFile, json_encode($state, JSON_PRETTY_PRINT), LOCK_EX);
        if ($isNew) {
            @chmod($stateFile, 0640);
        }
    }
}


<?php
declare(strict_types=1);

namespace Nexus\Panel\DevTools;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\PanelDatabase;

/**
 * DBPanel Per-Tenant User-Space Cron / `systemd --user` Timer Manager
 */
class CronService
{
    public const COLLECTION = 'panel_cron_jobs';

    /** @var array<string, string> */
    private const PRESETS = [
        '@hourly' => '0 * * * *',
        '@daily' => '0 0 * * *',
        '@weekly' => '0 0 * * 0',
        '@monthly' => '0 0 1 * *',
    ];

    /** @var list<string> */
    private const FORBIDDEN_CMD_PATTERNS = [
        'sudo ',
        '/usr/bin/sudo',
        'docker.sock',
        'rm -rf /',
        '/etc/shadow',
        'mkfs.',
        'dd if=',
        'chmod 777 /',
    ];

    private ?PanelDatabase $panelDb;
    private ?AuditLedger $audit;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb, ?AuditLedger $audit = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->audit = $audit;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 3) . '/storage/app/private/panel/cron_jobs.json');
    }

    /**
     * Strictly validate a 5-field POSIX cron expression or preset.
     *
     * @return array{expression: string, normalized: string, on_calendar: string}
     */
    public static function validateCronExpression(string $expr): array
    {
        $raw = strtolower(trim($expr));
        $normalized = self::PRESETS[$raw] ?? $raw;
        $parts = preg_split('/\s+/', $normalized) ?: [];
        if (count($parts) !== 5) {
            throw new InvalidArgumentException("Invalid cron schedule '{$expr}'. Expected 5 fields (min hour dom mon dow) or @hourly/@daily/@weekly/@monthly.");
        }

        $bounds = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
        foreach ($parts as $i => $field) {
            [$min, $max] = $bounds[$i];
            if (!self::isValidCronField($field, $min, $max)) {
                throw new InvalidArgumentException("Invalid cron field '{$field}' at position " . ($i + 1) . " (expected {$min}..{$max}).");
            }
        }

        $onCalendar = match ($raw) {
            '@hourly' => 'hourly',
            '@daily' => 'daily',
            '@weekly' => 'weekly',
            '@monthly' => 'monthly',
            default => "* {$parts[3]}-{$parts[2]} {$parts[1]}:{$parts[0]}:00",
        };

        return ['expression' => $raw, 'normalized' => implode(' ', $parts), 'on_calendar' => $onCalendar];
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function saveJob(array $input, string $actor, string $traceId = ''): array
    {
        $slug = strtolower(trim((string)($input['slug'] ?? '')));
        $tenantSlug = strtolower(trim((string)($input['tenant_slug'] ?? '')));
        $schedule = self::validateCronExpression((string)($input['schedule'] ?? ''));
        $command = trim((string)($input['command'] ?? ''));

        if (preg_match('/^[a-z][a-z0-9-]{2,40}$/', $slug) !== 1) {
            throw new InvalidArgumentException("Invalid cron job slug '{$slug}'.");
        }
        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }
        if ($command === '' || preg_match('/[\r\n\0]/', $command) === 1 || strlen($command) > 512) {
            throw new InvalidArgumentException('Invalid cron command.');
        }
        $lowerCmd = strtolower($command);
        foreach (self::FORBIDDEN_CMD_PATTERNS as $pat) {
            if (str_contains($lowerCmd, $pat)) {
                throw new InvalidArgumentException("Forbidden pattern '{$pat}' detected in cron command.");
            }
        }
        if (str_starts_with($lowerCmd, 'su ')) {
            throw new InvalidArgumentException('Privilege escalation (su) is forbidden in user-space cron jobs.');
        }

        $tenantRoot = '/srv/tenants/' . $tenantSlug;
        $workingDir = rtrim(trim((string)($input['working_dir'] ?? $tenantRoot)), '/');
        if (str_contains($workingDir, '..') || ($workingDir !== $tenantRoot && !str_starts_with($workingDir, $tenantRoot . '/'))) {
            throw new InvalidArgumentException("working_dir must reside strictly under {$tenantRoot}.");
        }

        $timerName = "dbpanel-cron-{$tenantSlug}-{$slug}.timer";
        $serviceName = "dbpanel-cron-{$tenantSlug}-{$slug}.service";
        $serviceUnit = implode("\n", [
            '[Unit]',
            "Description=DBPanel Cron {$slug} (tenant={$tenantSlug})",
            '',
            '[Service]',
            'Type=oneshot',
            "WorkingDirectory={$workingDir}",
            "ExecStart={$command}",
            'NoNewPrivileges=true',
            'PrivateTmp=true',
            'MemoryMax=256M',
            'CPUQuota=50%',
        ]) . "\n";

        $timerUnit = implode("\n", [
            '[Unit]',
            "Description=DBPanel Timer {$slug} (tenant={$tenantSlug})",
            '',
            '[Timer]',
            "OnCalendar={$schedule['on_calendar']}",
            'Persistent=true',
            '',
            '[Install]',
            'WantedBy=timers.target',
        ]) . "\n";

        $diffHash = AuditLedger::computeDiffHash($serviceUnit . "\n" . $timerUnit);
        $now = gmdate('c');
        $record = [
            'id' => 'crn_' . bin2hex(random_bytes(8)),
            'slug' => $slug,
            'tenant_slug' => $tenantSlug,
            'schedule' => $schedule['normalized'],
            'command' => $command,
            'working_dir' => $workingDir,
            'timer_name' => $timerName,
            'service_name' => $serviceName,
            'timer_unit' => $timerUnit,
            'service_unit' => $serviceUnit,
            'diff_hash' => $diffHash,
            'enabled' => array_key_exists('enabled', $input) ? (bool)$input['enabled'] : true,
            'last_run_at' => null,
            'last_exit_code' => null,
            'last_output' => '',
            'updated_by' => $actor,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $this->persist($record);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'devtools.cron.save',
            'target' => "cron:{$tenantSlug}:{$slug}",
            'diff_hash' => $diffHash,
            'diff' => ['schedule' => $schedule['normalized'], 'timer' => $timerName],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return $record;
    }

    /** @return array<string, mixed>|null */
    public function recordRunLog(string $id, int $exitCode, string $output): ?array
    {
        $job = $this->findById($id);
        if ($job === null) {
            return null;
        }
        $job['last_run_at'] = gmdate('c');
        $job['last_exit_code'] = $exitCode;
        $job['last_output'] = substr($output, 0, 2000);
        $job['updated_at'] = gmdate('c');
        $this->persist($job);
        return $job;
    }

    public function deleteById(string $id, string $actor = 'system', string $traceId = ''): bool
    {
        $existing = $this->findById($id);
        if ($existing === null) {
            return false;
        }
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoDelete(self::COLLECTION, ['id' => $id], ['limit' => 1]);
        } else {
            $filtered = array_values(array_filter($this->readAll(), static fn (array $r): bool => ($r['id'] ?? '') !== $id));
            $this->writeAll($filtered);
        }
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'devtools.cron.delete',
            'target' => "cron:{$existing['tenant_slug']}:{$existing['slug']}",
            'diff' => ['id' => $id],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);
        return true;
    }

    /** @return array<string, mixed>|null */
    public function findById(string $id): ?array
    {
        $id = trim($id);
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            if ($doc !== null) {
                unset($doc['_id']);
                return $doc;
            }
            return null;
        }
        foreach ($this->readAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }
        return null;
    }

    /** @return list<array<string, mixed>> */
    public function listAll(?string $tenantSlug = null): array
    {
        if ($this->useMongo()) {
            $filter = ($tenantSlug !== null && $tenantSlug !== '') ? ['tenant_slug' => $tenantSlug] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['slug' => 1]]);
            return array_map(static function (array $d): array {
                unset($d['_id']);
                return $d;
            }, $docs);
        }
        $all = $this->readAll();
        if ($tenantSlug !== null && $tenantSlug !== '') {
            return array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $tenantSlug));
        }
        return $all;
    }

    private static function isValidCronField(string $field, int $min, int $max): bool
    {
        foreach (explode(',', $field) as $part) {
            if ($part === '*') {
                continue;
            }
            if (preg_match('/^\*\/(\d+)$/', $part, $m) === 1) {
                $step = (int)$m[1];
                if ($step < 1 || $step > $max) {
                    return false;
                }
                continue;
            }
            if (preg_match('/^(\d+)-(\d+)(?:\/(\d+))?$/', $part, $m) === 1) {
                $a = (int)$m[1];
                $b = (int)$m[2];
                if ($a < $min || $b > $max || $a > $b) {
                    return false;
                }
                continue;
            }
            if (ctype_digit($part)) {
                $n = (int)$part;
                if ($n < $min || $n > $max) {
                    return false;
                }
                continue;
            }
            return false;
        }
        return true;
    }

    /** @param array<string, mixed> $record */
    private function persist(array $record): void
    {
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(self::COLLECTION, ['id' => $record['id']], ['$set' => $record], ['upsert' => true]);
            return;
        }
        $all = $this->readAll();
        $found = false;
        foreach ($all as &$row) {
            if (($row['id'] ?? '') === $record['id']) {
                $row = $record;
                $found = true;
                break;
            }
        }
        unset($row);
        if (!$found) {
            $all[] = $record;
        }
        $this->writeAll($all);
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /** @return list<array<string, mixed>> */
    private function readAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }
        $d = json_decode((string)@file_get_contents($this->fallbackFile), true);
        return is_array($d) ? array_values($d) : [];
    }

    /** @param list<array<string, mixed>> $records */
    private function writeAll(array $records): void
    {
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        file_put_contents($this->fallbackFile, (string)json_encode($records, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), LOCK_EX);
        @chmod($this->fallbackFile, 0600);
    }
}

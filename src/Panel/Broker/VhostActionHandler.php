<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use Nexus\Panel\WebServer\VhostTemplateEngine;

/**
 * Tier 2 Declarative Nginx Vhost Reload Broker Action (`reload_vhost`)
 *
 * Stages rendered config inside `/etc/nginx/dbpanel-vhosts/staging`, snapshots
 * any existing live file to `backups/`, atomically swaps into `enabled/`, runs
 * `/usr/sbin/nginx -t`, and AUTOMATICALLY ROLLS BACK on any failure without
 * reloading Nginx.
 */
class VhostActionHandler
{
    public const DEFAULT_BASE_DIR = '/etc/nginx/dbpanel-vhosts';

    private SafeProcessRunner $runner;
    private string $baseDir;

    public function __construct(?SafeProcessRunner $runner = null, string $vhostBaseDir = self::DEFAULT_BASE_DIR)
    {
        $this->runner = $runner ?? new SafeProcessRunner();
        $this->baseDir = rtrim($vhostBaseDir, '/');
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'reload_vhost',
            [
                'domain' => ['type' => 'string', 'required' => true, 'min' => 4, 'max' => 253, 'pattern' => VhostTemplateEngine::FQDN_PATTERN],
                'tenant_slug' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 32, 'pattern' => '/^[a-z][a-z0-9_-]{2,31}$/'],
                'mode' => ['type' => 'string', 'required' => true, 'enum' => VhostTemplateEngine::VALID_MODES],
                'docroot' => ['type' => 'string', 'required' => false, 'allow_abs_prefix' => ['/srv/tenants/']],
                'php_socket' => ['type' => 'string', 'required' => false, 'allow_abs_prefix' => ['/run/php/']],
                'upstream_port' => ['type' => 'int', 'required' => false, 'min' => 1024, 'max' => 65535],
                'tls_mode' => ['type' => 'string', 'required' => false, 'enum' => VhostTemplateEngine::VALID_TLS_MODES],
                'ssl_cert_path' => ['type' => 'string', 'required' => false, 'allow_abs_prefix' => ['/etc/letsencrypt/live/', '/etc/ssl/dbpanel/']],
                'ssl_key_path' => ['type' => 'string', 'required' => false, 'allow_abs_prefix' => ['/etc/letsencrypt/live/', '/etc/ssl/dbpanel/']],
                'client_max_body_mb' => ['type' => 'int', 'required' => false, 'min' => 1, 'max' => 512],
                'security_headers' => ['type' => 'bool', 'required' => false],
                'aliases' => ['type' => 'array', 'required' => false, 'max' => 20],
                'redirects' => ['type' => 'array', 'required' => false, 'max' => 25],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->reloadVhost($params),
            false
        );
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function reloadVhost(array $params): array
    {
        $rendered = VhostTemplateEngine::render($params);
        $domain = $rendered['domain'];
        $filename = $rendered['filename'];
        $conf = $rendered['config'];
        $diffHash = $rendered['diff_hash'];
        $dryRun = !empty($params['dry_run']);

        if ($dryRun) {
            return [
                'target' => "vhost:{$domain}",
                'domain' => $domain,
                'filename' => $filename,
                'diff_hash' => $diffHash,
                'bytes' => strlen($conf),
                'dry_run' => true,
                'rolled_back' => false,
                'syntax_check' => 'pass',
                'exit_code' => 0,
            ];
        }

        $stagingDir = $this->baseDir . '/staging';
        $enabledDir = $this->baseDir . '/enabled';
        $backupDir = $this->baseDir . '/backups';
        foreach ([$stagingDir, $enabledDir, $backupDir] as $dir) {
            if (!is_dir($dir)) {
                @mkdir($dir, 0750, true);
                @chmod($dir, 0750);
            }
        }

        $stagedTmp = $stagingDir . '/.' . $filename . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $stagedPath = $stagingDir . '/' . $filename;
        $livePath = $enabledDir . '/' . $filename;
        $backupPath = $backupDir . '/' . $filename . '.bak';

        // 1. Write to staging atomically
        file_put_contents($stagedTmp, $conf, LOCK_EX);
        @chmod($stagedTmp, 0644);
        rename($stagedTmp, $stagedPath);

        // 2. Snapshot prior production file (if any)
        $hadPrevious = is_file($livePath);
        $previousContent = $hadPrevious ? (string)file_get_contents($livePath) : null;
        if ($hadPrevious && $previousContent !== null) {
            file_put_contents($backupPath, $previousContent, LOCK_EX);
            @chmod($backupPath, 0640);
        }

        // 3. Atomic swap into enabled/
        rename($stagedPath, $livePath);

        // 4. Pre-reload nginx -t check
        $testRes = $this->runner->run(['/usr/sbin/nginx', '-t'], false);
        if ($testRes['exit_code'] !== 0) {
            $this->rollback($livePath, $hadPrevious, $previousContent);
            return [
                'target' => "vhost:{$domain}",
                'domain' => $domain,
                'filename' => $filename,
                'diff_hash' => $diffHash,
                'dry_run' => false,
                'rolled_back' => true,
                'syntax_check' => 'fail',
                'exit_code' => $testRes['exit_code'],
                'error' => trim($testRes['stderr'] !== '' ? $testRes['stderr'] : $testRes['stdout']),
            ];
        }

        // 5. Graceful reload
        $reloadRes = $this->runner->run(['/usr/sbin/nginx', '-s', 'reload'], false);
        if ($reloadRes['exit_code'] !== 0) {
            $this->rollback($livePath, $hadPrevious, $previousContent);
            return [
                'target' => "vhost:{$domain}",
                'domain' => $domain,
                'filename' => $filename,
                'diff_hash' => $diffHash,
                'dry_run' => false,
                'rolled_back' => true,
                'syntax_check' => 'pass',
                'exit_code' => $reloadRes['exit_code'],
                'error' => trim($reloadRes['stderr'] !== '' ? $reloadRes['stderr'] : $reloadRes['stdout']),
            ];
        }

        return [
            'target' => "vhost:{$domain}",
            'domain' => $domain,
            'filename' => $filename,
            'diff_hash' => $diffHash,
            'bytes' => strlen($conf),
            'dry_run' => false,
            'rolled_back' => false,
            'syntax_check' => 'pass',
            'exit_code' => 0,
        ];
    }

    private function rollback(string $livePath, bool $hadPrevious, ?string $previousContent): void
    {
        if ($hadPrevious && $previousContent !== null) {
            $restoreTmp = $livePath . '.rollback.' . bin2hex(random_bytes(3));
            file_put_contents($restoreTmp, $previousContent, LOCK_EX);
            @chmod($restoreTmp, 0644);
            rename($restoreTmp, $livePath);
        } elseif (is_file($livePath)) {
            @unlink($livePath);
        }
    }
}

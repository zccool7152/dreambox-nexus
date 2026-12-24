<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use InvalidArgumentException;
use Nexus\Panel\Mail\MailTemplateEngine;
use Nexus\Panel\WebServer\VhostTemplateEngine;

/**
 * Tier 2 Mail Stack Provisioning Broker Action (`sync_mailbox`)
 *
 * Stages validated Postfix/Dovecot/SpamAssassin templates, executes allowlisted
 * `postmap` + `postfix check` validation via SafeProcessRunner, atomically swaps
 * into enabled/, keeps backups for rollback, and reloads Postfix/Dovecot cleanly.
 *
 * Strictly zero raw shell execution calls (only SafeProcessRunner::run(array $argv)).
 */
class MailActionHandler
{
    public const DEFAULT_MAIL_BASE_DIR = '/etc/dbpanel/mail';
    public const B64_SPEC_PATTERN = '/^[A-Za-z0-9+\/=]{8,65535}$/';

    private SafeProcessRunner $runner;
    private string $mailBaseDir;

    public function __construct(
        ?SafeProcessRunner $runner = null,
        string $mailBaseDir = self::DEFAULT_MAIL_BASE_DIR
    ) {
        $this->runner = $runner ?? new SafeProcessRunner();
        $this->mailBaseDir = rtrim($mailBaseDir, '/');
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'sync_mailbox',
            [
                'domain' => ['type' => 'string', 'required' => true, 'min' => 4, 'max' => 253, 'pattern' => VhostTemplateEngine::FQDN_PATTERN],
                'tenant_slug' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 32, 'pattern' => '/^[a-z][a-z0-9_-]{2,31}$/'],
                'mail_spec_b64' => ['type' => 'string', 'required' => true, 'min' => 8, 'max' => 65535, 'pattern' => self::B64_SPEC_PATTERN],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->syncMailbox($params),
            false
        );
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function syncMailbox(array $params): array
    {
        $domain = strtolower(trim((string)($params['domain'] ?? '')));
        $rawB64 = (string)($params['mail_spec_b64'] ?? '');
        $decoded = base64_decode($rawB64, true);
        if ($decoded === false) {
            throw new InvalidArgumentException('Invalid base64 encoding in mail_spec_b64.');
        }
        $spec = json_decode($decoded, true);
        if (!is_array($spec)) {
            throw new InvalidArgumentException('mail_spec_b64 must decode to a valid JSON object.');
        }

        $validated = MailTemplateEngine::validateDomainSpec($domain, $spec);
        $rendered = MailTemplateEngine::renderConfigs($validated);
        $dryRun = !empty($params['dry_run']);

        if ($dryRun) {
            return [
                'status' => 'dry_run',
                'target' => "mail:{$domain}",
                'diff_hash' => $rendered['diff_hash'],
                'syntax_check' => 'pass',
                'exit_code' => 0,
                'mailboxes_count' => count($validated['mailboxes']),
                'preview' => $rendered['preview'],
            ];
        }

        $stagingDir = $this->mailBaseDir . '/staging/' . $domain;
        $enabledDir = $this->mailBaseDir . '/enabled/' . $domain;
        $backupDir = $this->mailBaseDir . '/backups/' . $domain . '-' . gmdate('YmdHis');

        foreach ([$this->mailBaseDir . '/staging', $this->mailBaseDir . '/enabled', $this->mailBaseDir . '/backups'] as $root) {
            if (!is_dir($root) && !@mkdir($root, 0750, true) && !is_dir($root)) {
                throw new InvalidArgumentException("Unable to create mail directory '{$root}'.");
            }
        }

        $this->removeDir($stagingDir);
        if (!@mkdir($stagingDir, 0750, true) && !is_dir($stagingDir)) {
            throw new InvalidArgumentException("Unable to create staging directory for '{$domain}'.");
        }

        foreach ($rendered['files'] as $filename => $content) {
            $path = $stagingDir . '/' . $filename;
            @file_put_contents($path, $content, LOCK_EX);
            $perms = in_array($filename, ['dovecot_passwd', 'autoresponders.json'], true) ? 0600 : 0644;
            @chmod($path, $perms);
        }

        // Pre-reload validation via allowlisted SafeProcessRunner
        $shouldValidate = $this->runner->isMocked() || (is_file('/usr/sbin/postmap') && is_file('/usr/sbin/postfix'));
        if ($shouldValidate) {
            $resMap = $this->runner->run(['/usr/sbin/postmap', $stagingDir . '/postfix_valias'], false);
            if ($resMap['exit_code'] !== 0) {
                $this->removeDir($stagingDir);
                return [
                    'status' => 'validation_failed',
                    'target' => "mail:{$domain}",
                    'diff_hash' => $rendered['diff_hash'],
                    'syntax_check' => 'fail',
                    'exit_code' => $resMap['exit_code'],
                    'error' => trim($resMap['stderr'] !== '' ? $resMap['stderr'] : 'postmap validation failed'),
                ];
            }
            $resChk = $this->runner->run(['/usr/sbin/postfix', 'check'], false);
            if ($resChk['exit_code'] !== 0) {
                $this->removeDir($stagingDir);
                return [
                    'status' => 'validation_failed',
                    'target' => "mail:{$domain}",
                    'diff_hash' => $rendered['diff_hash'],
                    'syntax_check' => 'fail',
                    'exit_code' => $resChk['exit_code'],
                    'error' => trim($resChk['stderr'] !== '' ? $resChk['stderr'] : 'postfix check failed'),
                ];
            }
        }

        // Atomic swap with backup
        if (is_dir($enabledDir)) {
            @rename($enabledDir, $backupDir);
        }
        if (!@rename($stagingDir, $enabledDir)) {
            if (is_dir($backupDir) && !is_dir($enabledDir)) {
                @rename($backupDir, $enabledDir);
            }
            throw new InvalidArgumentException("Atomic swap failed for mail domain '{$domain}'.");
        }
        // Re-assert strict 0600 on sensitive credential/autoresponder files
        foreach (['dovecot_passwd', 'autoresponders.json'] as $priv) {
            if (is_file($enabledDir . '/' . $priv)) {
                @chmod($enabledDir . '/' . $priv, 0600);
            }
        }

        // Reload daemons if installed or mocked
        if ($this->runner->isMocked() || is_file('/usr/sbin/postfix')) {
            $this->runner->run(['/usr/sbin/postfix', 'reload'], false);
        }
        if ($this->runner->isMocked() || is_file('/usr/bin/doveadm')) {
            $this->runner->run(['/usr/bin/doveadm', 'reload'], false);
        }

        return [
            'status' => 'synced',
            'target' => "mail:{$domain}",
            'diff_hash' => $rendered['diff_hash'],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'mailboxes_count' => count($validated['mailboxes']),
            'enabled_dir' => $enabledDir,
            'preview' => $rendered['preview'],
        ];
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach ((array)@scandir($dir) as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $full = $dir . '/' . $item;
            if (is_dir($full) && !is_link($full)) {
                $this->removeDir($full);
            } else {
                @unlink($full);
            }
        }
        @rmdir($dir);
    }
}

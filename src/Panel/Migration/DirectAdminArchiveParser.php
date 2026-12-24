<?php
declare(strict_types=1);

namespace Nexus\Panel\Migration;

/**
 * DirectAdmin User / Reseller Backup Archive Parser
 */
class DirectAdminArchiveParser implements ArchiveParserInterface
{
    public function panelType(): string
    {
        return 'directadmin';
    }

    public function canParse(string $extractedDir): bool
    {
        return is_file($extractedDir . '/backup/user.conf')
            || (is_file($extractedDir . '/user.conf') && is_file($extractedDir . '/domains.list'));
    }

    public function parse(string $extractedDir): array
    {
        $confFile = is_file($extractedDir . '/backup/user.conf')
            ? ($extractedDir . '/backup/user.conf')
            : ($extractedDir . '/user.conf');
        $username = 'migrated_da';
        $email = '';
        $domains = [];
        $databases = [];
        $mailboxes = [];
        $forwarders = [];
        $dnsRecords = [];
        $cronJobs = [];
        $sslCerts = [];
        $warnings = [];

        foreach (preg_split('/\r?\n/', (string)@file_get_contents($confFile)) ?: [] as $ln) {
            if (preg_match('/^username=(.+)$/i', $ln, $m) === 1) {
                $username = trim($m[1]);
            } elseif (preg_match('/^domain=(.+)$/i', $ln, $m) === 1) {
                $d = strtolower(trim($m[1]));
                if ($d !== '' && !in_array($d, $domains, true)) {
                    $domains[] = $d;
                }
            } elseif (preg_match('/^email=(.+)$/i', $ln, $m) === 1) {
                $email = trim($m[1]);
            }
        }

        $domList = is_file($extractedDir . '/backup/domains.list')
            ? ($extractedDir . '/backup/domains.list')
            : ($extractedDir . '/domains.list');
        if (is_file($domList)) {
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($domList)) ?: [] as $d) {
                $d = strtolower(trim($d));
                if ($d !== '' && !in_array($d, $domains, true)) {
                    $domains[] = $d;
                }
            }
        }

        foreach (glob($extractedDir . '/backup/*.sql') ?: [] as $sql) {
            $databases[] = [
                'engine' => 'mysql',
                'name' => basename($sql, '.sql'),
                'dump_file' => basename($sql),
                'size_bytes' => (int)(@filesize($sql) ?: 0),
            ];
        }

        foreach (glob($extractedDir . '/backup/*/email/passwd') ?: [] as $pw) {
            $dom = basename(dirname(dirname($pw)));
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($pw)) ?: [] as $ln) {
                if (str_contains($ln, ':')) {
                    $local = trim(explode(':', $ln)[0]);
                    if ($local !== '') {
                        $mailboxes[] = ['email' => strtolower("{$local}@{$dom}"), 'domain' => strtolower($dom)];
                    }
                }
            }
        }

        foreach (glob($extractedDir . '/backup/*/email/aliases') ?: [] as $af) {
            $dom = basename(dirname(dirname($af)));
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($af)) ?: [] as $ln) {
                if (str_contains($ln, ':')) {
                    [$src, $dst] = array_map('trim', explode(':', $ln, 2));
                    if ($src !== '' && $dst !== '') {
                        $forwarders[] = ['source' => strtolower("{$src}@{$dom}"), 'target' => strtolower($dst), 'domain' => strtolower($dom)];
                    }
                }
            }
        }

        foreach (glob($extractedDir . '/backup/*/*.db') ?: [] as $zf) {
            $dom = basename($zf, '.db');
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($zf)) ?: [] as $ln) {
                if (preg_match('/^(\S+)\s+(?:\d+\s+)?IN\s+(A|AAAA|CNAME|MX|TXT)\s+(.+)$/i', trim($ln), $m) === 1) {
                    $name = rtrim(strtolower($m[1]), '.');
                    if ($name === '@') {
                        $name = $dom;
                    } elseif (!str_contains($name, '.')) {
                        $name .= '.' . $dom;
                    }
                    $dnsRecords[] = ['name' => $name, 'type' => strtoupper($m[2]), 'content' => trim($m[3], " \t\""), 'ttl' => 300, 'proxied' => false];
                }
            }
        }

        foreach (glob($extractedDir . '/backup/*/crontab.conf') ?: [] as $cf) {
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($cf)) ?: [] as $ln) {
                $ln = trim($ln);
                if ($ln !== '' && !str_starts_with($ln, '#')) {
                    $cronJobs[] = $ln;
                }
            }
        }

        $primaryDom = $domains[0] ?? '';
        $docroot = $primaryDom !== '' && is_dir($extractedDir . "/domains/{$primaryDom}/public_html")
            ? ($extractedDir . "/domains/{$primaryDom}/public_html")
            : null;
        if ($docroot !== null && is_file($docroot . '/.htaccess')) {
            $warnings[] = 'Detected .htaccess file in DirectAdmin docroot; verify Nginx rewrite/location rules.';
        }

        return [
            'source_panel' => 'directadmin',
            'account' => ['username' => $username, 'contact_email' => $email],
            'domains' => $domains,
            'databases' => $databases,
            'mailboxes' => $mailboxes,
            'forwarders' => $forwarders,
            'dns_records' => $dnsRecords,
            'cron_jobs' => $cronJobs,
            'ssl_certs' => $sslCerts,
            'homedir_path' => $docroot,
            'warnings' => $warnings,
        ];
    }
}

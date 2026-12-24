<?php
declare(strict_types=1);

namespace Nexus\Panel\Migration;

/**
 * cPanel `cpmove-*.tar.gz` Archive Parser
 */
class CpanelArchiveParser implements ArchiveParserInterface
{
    public function panelType(): string
    {
        return 'cpanel';
    }

    public function canParse(string $extractedDir): bool
    {
        $root = $this->locateRoot($extractedDir);
        return is_dir($root . '/cp') && is_dir($root . '/homedir');
    }

    public function parse(string $extractedDir): array
    {
        $root = $this->locateRoot($extractedDir);
        $domains = [];
        $databases = [];
        $mailboxes = [];
        $forwarders = [];
        $dnsRecords = [];
        $cronJobs = [];
        $sslCerts = [];
        $warnings = [];
        $username = '';
        $email = '';

        foreach (glob($root . '/cp/*') ?: [] as $cpFile) {
            if (!is_file($cpFile)) {
                continue;
            }
            $username = basename($cpFile);
            $raw = (string)@file_get_contents($cpFile);
            foreach (preg_split('/\r?\n/', $raw) ?: [] as $line) {
                if (preg_match('/^DNS=(.+)$/i', $line, $m) === 1) {
                    $d = strtolower(trim($m[1]));
                    if ($d !== '' && !in_array($d, $domains, true)) {
                        $domains[] = $d;
                    }
                } elseif (preg_match('/^CONTACTEMAIL=(.+)$/i', $line, $m) === 1) {
                    $email = trim($m[1]);
                }
            }
        }

        // Addon domains / subdomains
        foreach ([$root . '/addons', $root . '/sds'] as $extraDomFile) {
            if (!is_file($extraDomFile)) {
                continue;
            }
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($extraDomFile)) ?: [] as $ln) {
                $ln = trim($ln);
                if ($ln === '' || str_starts_with($ln, '#')) {
                    continue;
                }
                $d = strtolower(trim(explode('=', explode(':', $ln)[0])[0]));
                if ($d !== '' && str_contains($d, '.') && !in_array($d, $domains, true)) {
                    $domains[] = $d;
                }
            }
        }

        // MySQL dumps
        foreach (glob($root . '/mysql/*.sql') ?: [] as $sql) {
            $databases[] = [
                'engine' => 'mysql',
                'name' => basename($sql, '.sql'),
                'dump_file' => basename($sql),
                'size_bytes' => (int)(@filesize($sql) ?: 0),
            ];
        }

        // Mailboxes (homedir/etc/<domain>/passwd)
        foreach (glob($root . '/homedir/etc/*/passwd') ?: [] as $pwFile) {
            $dom = basename(dirname($pwFile));
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($pwFile)) ?: [] as $ln) {
                $ln = trim($ln);
                if ($ln === '' || !str_contains($ln, ':')) {
                    continue;
                }
                $local = explode(':', $ln)[0];
                if ($local !== '') {
                    $mailboxes[] = ['email' => strtolower("{$local}@{$dom}"), 'domain' => strtolower($dom)];
                }
            }
        }

        // Forwarders (va/<domain>)
        foreach (glob($root . '/va/*') ?: [] as $vaFile) {
            if (!is_file($vaFile)) {
                continue;
            }
            $dom = basename($vaFile);
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($vaFile)) ?: [] as $ln) {
                if (str_contains($ln, ':')) {
                    [$src, $dst] = array_map('trim', explode(':', $ln, 2));
                    if ($src !== '' && $dst !== '' && $dst !== ':fail:') {
                        $forwarders[] = ['source' => strtolower($src), 'target' => strtolower($dst), 'domain' => strtolower($dom)];
                    }
                }
            }
        }

        // DNS zones (dnszones/*.db)
        foreach (glob($root . '/dnszones/*.db') ?: [] as $zf) {
            $dom = basename($zf, '.db');
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($zf)) ?: [] as $ln) {
                $ln = trim($ln);
                if ($ln === '' || str_starts_with($ln, ';') || str_starts_with($ln, '$')) {
                    continue;
                }
                if (preg_match('/^(\S+)\s+(?:\d+\s+)?IN\s+(A|AAAA|CNAME|MX|TXT)\s+(.+)$/i', $ln, $m) === 1) {
                    $name = rtrim(strtolower($m[1]), '.');
                    if ($name === '@') {
                        $name = $dom;
                    } elseif (!str_contains($name, '.')) {
                        $name .= '.' . $dom;
                    }
                    $type = strtoupper($m[2]);
                    $content = trim($m[3], " \t\"");
                    $dnsRecords[] = ['name' => $name, 'type' => $type, 'content' => $content, 'ttl' => 300, 'proxied' => false];
                }
            }
        }

        // Cron jobs
        foreach (glob($root . '/cron/*') ?: [] as $cf) {
            if (!is_file($cf)) {
                continue;
            }
            foreach (preg_split('/\r?\n/', (string)@file_get_contents($cf)) ?: [] as $ln) {
                $ln = trim($ln);
                if ($ln !== '' && !str_starts_with($ln, '#') && !str_contains($ln, '=')) {
                    $cronJobs[] = $ln;
                }
            }
        }

        // SSL certs
        foreach (glob($root . '/sslcerts/*') ?: [] as $sc) {
            if (is_file($sc)) {
                $sslCerts[] = basename($sc);
            }
        }

        // Flag unsupported Apache .htaccess directives
        $htaccess = $root . '/homedir/public_html/.htaccess';
        if (is_file($htaccess)) {
            $ht = (string)@file_get_contents($htaccess);
            if (preg_match('/\b(php_flag|php_value|RewriteRule|RewriteEngine)\b/i', $ht) === 1) {
                $warnings[] = 'Detected Apache .htaccess directives (php_flag/mod_rewrite) requiring manual translation to declarative Nginx vhost spec.';
            }
        }

        return [
            'source_panel' => 'cpanel',
            'account' => ['username' => $username !== '' ? $username : 'migrated_cpanel', 'contact_email' => $email],
            'domains' => $domains,
            'databases' => $databases,
            'mailboxes' => $mailboxes,
            'forwarders' => $forwarders,
            'dns_records' => $dnsRecords,
            'cron_jobs' => $cronJobs,
            'ssl_certs' => $sslCerts,
            'homedir_path' => is_dir($root . '/homedir/public_html') ? ($root . '/homedir/public_html') : null,
            'warnings' => $warnings,
        ];
    }

    private function locateRoot(string $dir): string
    {
        if (is_dir($dir . '/cp')) {
            return $dir;
        }
        foreach (glob($dir . '/cpmove-*') ?: [] as $sub) {
            if (is_dir($sub)) {
                return $sub;
            }
        }
        return $dir;
    }
}

<?php
declare(strict_types=1);

namespace Nexus\Panel\Migration;

use InvalidArgumentException;

/**
 * Plesk XML Backup Archive Parser (XXE-Hardened)
 */
class PleskArchiveParser implements ArchiveParserInterface
{
    public function panelType(): string
    {
        return 'plesk';
    }

    public function canParse(string $extractedDir): bool
    {
        return $this->findManifest($extractedDir) !== null;
    }

    public function parse(string $extractedDir): array
    {
        $manifestFile = $this->findManifest($extractedDir);
        if ($manifestFile === null) {
            throw new InvalidArgumentException('Plesk XML manifest not found in archive.');
        }

        $xmlRaw = (string)@file_get_contents($manifestFile);
        // Strict XXE defense: refuse any DOCTYPE or ENTITY declarations before parsing.
        if (preg_match('/<!\s*(DOCTYPE|ENTITY)\b/i', $xmlRaw) === 1) {
            throw new InvalidArgumentException('Forbidden XML DOCTYPE/ENTITY declaration detected in Plesk manifest (XXE blocked).');
        }

        $prevUseErrors = libxml_use_internal_errors(true);
        $xml = simplexml_load_string($xmlRaw, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOCDATA);
        libxml_clear_errors();
        libxml_use_internal_errors($prevUseErrors);

        if ($xml === false) {
            throw new InvalidArgumentException('Malformed Plesk XML manifest.');
        }

        $username = (string)($xml->client['name'] ?? 'migrated_plesk');
        $email = (string)($xml->client['email'] ?? '');
        $domains = [];
        $databases = [];
        $mailboxes = [];
        $forwarders = [];
        $dnsRecords = [];
        $cronJobs = [];
        $sslCerts = [];
        $warnings = [];

        foreach ($xml->xpath('//domain') ?: [] as $dom) {
            $name = strtolower(trim((string)($dom['name'] ?? '')));
            if ($name !== '' && !in_array($name, $domains, true)) {
                $domains[] = $name;
            }
            if ((string)($dom['hosting_type'] ?? '') === 'iis') {
                $warnings[] = "Domain '{$name}' uses Windows IIS hosting type; manual Linux/Nginx conversion required.";
            }
        }
        foreach ($xml->xpath('//database') ?: [] as $db) {
            $databases[] = [
                'engine' => strtolower((string)($db['type'] ?? 'mysql')) === 'postgresql' ? 'postgres' : 'mysql',
                'name' => (string)($db['name'] ?? ''),
                'dump_file' => (string)($db['dump'] ?? ''),
                'size_bytes' => (int)($db['size'] ?? 0),
            ];
        }
        foreach ($xml->xpath('//mailname') ?: [] as $mn) {
            $mail = strtolower(trim((string)($mn['email'] ?? '')));
            if ($mail !== '') {
                $dom = substr(strrchr($mail, '@') ?: '', 1);
                $mailboxes[] = ['email' => $mail, 'domain' => $dom];
            }
        }
        foreach ($xml->xpath('//dnsrec') ?: [] as $dr) {
            $dnsRecords[] = [
                'name' => strtolower((string)($dr['host'] ?? '')),
                'type' => strtoupper((string)($dr['type'] ?? 'A')),
                'content' => (string)($dr['value'] ?? ''),
                'ttl' => (int)($dr['ttl'] ?? 300),
                'proxied' => false,
            ];
        }
        foreach ($xml->xpath('//crontab') ?: [] as $cr) {
            $line = trim((string)$cr);
            if ($line !== '') {
                $cronJobs[] = $line;
            }
        }
        foreach ($xml->xpath('//certificate') ?: [] as $cert) {
            $cname = trim((string)($cert['name'] ?? ''));
            if ($cname !== '') {
                $sslCerts[] = $cname;
            }
        }

        $homedir = is_dir($extractedDir . '/httpdocs') ? ($extractedDir . '/httpdocs') : null;

        return [
            'source_panel' => 'plesk',
            'account' => ['username' => $username, 'contact_email' => $email],
            'domains' => $domains,
            'databases' => $databases,
            'mailboxes' => $mailboxes,
            'forwarders' => $forwarders,
            'dns_records' => $dnsRecords,
            'cron_jobs' => $cronJobs,
            'ssl_certs' => $sslCerts,
            'homedir_path' => $homedir,
            'warnings' => $warnings,
        ];
    }

    private function findManifest(string $dir): ?string
    {
        if (is_file($dir . '/manifest.xml')) {
            return $dir . '/manifest.xml';
        }
        $matches = glob($dir . '/backup_info_*.xml') ?: [];
        return $matches[0] ?? null;
    }
}

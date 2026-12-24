<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use InvalidArgumentException;
use Nexus\Panel\WebServer\VhostTemplateEngine;

/**
 * Tier 2 SSL/TLS Certificate Issuance & Installation Broker Action (`issue_ssl`)
 *
 * Supports:
 *  - `acme`: Let's Encrypt webroot issuance & renewal via allowlisted `/usr/bin/certbot`.
 *  - `manual`: Base64-encoded PEM cert/chain/key validation using native PHP OpenSSL
 *    (`openssl_x509_parse` + expiry check + `openssl_x509_check_private_key`), storing
 *    `fullchain.pem` with `0644` and `privkey.pem` strictly with `0600`.
 *
 * Private keys are NEVER returned in broker responses or written to AuditLedger.
 */
class SslActionHandler
{
    public const DEFAULT_SSL_BASE_DIR = '/etc/ssl/dbpanel';
    public const DEFAULT_LE_LIVE_DIR = '/etc/letsencrypt/live';
    public const DEFAULT_WEBROOT = '/var/www/certbot';
    public const VALID_MODES = ['acme', 'manual'];
    public const B64_PATTERN = '/^[A-Za-z0-9+\/=]{16,32768}$/';
    public const EMAIL_PATTERN = '/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$/';

    private SafeProcessRunner $runner;
    private string $sslBaseDir;
    private string $leLiveDir;
    private string $webroot;
    /** @var callable */
    private $clock;

    public function __construct(
        ?SafeProcessRunner $runner = null,
        string $sslBaseDir = self::DEFAULT_SSL_BASE_DIR,
        string $leLiveDir = self::DEFAULT_LE_LIVE_DIR,
        string $webroot = self::DEFAULT_WEBROOT,
        ?callable $clock = null
    ) {
        $this->runner = $runner ?? new SafeProcessRunner();
        $this->sslBaseDir = rtrim($sslBaseDir, '/');
        $this->leLiveDir = rtrim($leLiveDir, '/');
        $this->webroot = rtrim($webroot, '/');
        $this->clock = $clock ?? static fn (): int => time();
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'issue_ssl',
            [
                'domain' => ['type' => 'string', 'required' => true, 'min' => 4, 'max' => 253, 'pattern' => VhostTemplateEngine::FQDN_PATTERN],
                'tenant_slug' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 32, 'pattern' => '/^[a-z][a-z0-9_-]{2,31}$/'],
                'mode' => ['type' => 'string', 'required' => true, 'enum' => self::VALID_MODES],
                'email' => ['type' => 'string', 'required' => false, 'min' => 5, 'max' => 190, 'pattern' => self::EMAIL_PATTERN],
                'san_domains' => ['type' => 'array', 'required' => false, 'max' => 10],
                'force_renewal' => ['type' => 'bool', 'required' => false],
                'cert_pem_b64' => ['type' => 'string', 'required' => false, 'min' => 16, 'max' => 32768, 'pattern' => self::B64_PATTERN],
                'chain_pem_b64' => ['type' => 'string', 'required' => false, 'min' => 16, 'max' => 32768, 'pattern' => self::B64_PATTERN],
                'key_pem_b64' => ['type' => 'string', 'required' => false, 'min' => 16, 'max' => 32768, 'pattern' => self::B64_PATTERN],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->issueSsl($params),
            false
        );
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function issueSsl(array $params): array
    {
        $domain = strtolower(trim((string)($params['domain'] ?? '')));
        if ($domain === '' || str_contains($domain, '..') || str_contains($domain, '/') || preg_match(VhostTemplateEngine::FQDN_PATTERN, $domain) !== 1) {
            throw new InvalidArgumentException("Invalid domain FQDN '{$domain}'.");
        }
        if (in_array($domain, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
            throw new InvalidArgumentException("Domain '{$domain}' is reserved for the control plane and cannot be modified.");
        }

        $tenantSlug = strtolower(trim((string)($params['tenant_slug'] ?? '')));
        $mode = strtolower(trim((string)($params['mode'] ?? '')));
        if (!in_array($mode, self::VALID_MODES, true)) {
            throw new InvalidArgumentException("Invalid SSL mode '{$mode}'. Expected: acme or manual.");
        }

        $sanDomains = [];
        if (isset($params['san_domains']) && is_array($params['san_domains'])) {
            foreach ($params['san_domains'] as $san) {
                $s = strtolower(trim((string)$san));
                if ($s === '' || $s === $domain) {
                    continue;
                }
                if (str_contains($s, '..') || str_contains($s, '/') || preg_match(VhostTemplateEngine::FQDN_PATTERN, $s) !== 1) {
                    throw new InvalidArgumentException("Invalid SAN domain '{$s}'.");
                }
                if (in_array($s, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
                    throw new InvalidArgumentException("SAN domain '{$s}' is reserved for the control plane.");
                }
                if (!in_array($s, $sanDomains, true)) {
                    $sanDomains[] = $s;
                }
            }
        }

        $dryRun = !empty($params['dry_run']);
        $now = (int)($this->clock)();

        if ($mode === 'manual') {
            return $this->handleManual($domain, $tenantSlug, $params, $dryRun, $now);
        }

        return $this->handleAcme($domain, $tenantSlug, $sanDomains, $params, $dryRun, $now);
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    private function handleManual(string $domain, string $tenantSlug, array $params, bool $dryRun, int $now): array
    {
        $certB64 = (string)($params['cert_pem_b64'] ?? '');
        $keyB64 = (string)($params['key_pem_b64'] ?? '');
        $chainB64 = (string)($params['chain_pem_b64'] ?? '');

        if ($certB64 === '' || $keyB64 === '') {
            throw new InvalidArgumentException('Manual SSL requires cert_pem_b64 and key_pem_b64.');
        }

        $certPem = base64_decode($certB64, true);
        $keyPem = base64_decode($keyB64, true);
        if ($certPem === false || $keyPem === false) {
            throw new InvalidArgumentException('Invalid Base64 encoding in certificate or private key payload.');
        }

        if (!str_contains($certPem, '-----BEGIN CERTIFICATE-----')) {
            throw new InvalidArgumentException('Certificate payload is not a valid PEM X.509 certificate.');
        }
        if (!str_contains($keyPem, 'PRIVATE KEY-----')) {
            throw new InvalidArgumentException('Private key payload is not a valid PEM private key.');
        }

        $x509 = @openssl_x509_read($certPem);
        if ($x509 === false) {
            throw new InvalidArgumentException('Failed to parse X.509 certificate PEM.');
        }

        $parsed = @openssl_x509_parse($x509);
        if (!is_array($parsed)) {
            throw new InvalidArgumentException('Failed to extract X.509 certificate metadata.');
        }

        $validFrom = (int)($parsed['validFrom_time_t'] ?? 0);
        $validTo = (int)($parsed['validTo_time_t'] ?? 0);
        if ($validTo <= $now) {
            throw new InvalidArgumentException('Certificate is expired and cannot be installed.');
        }
        if ($validFrom > $now + 86400) {
            throw new InvalidArgumentException('Certificate is not yet valid.');
        }

        $pkey = @openssl_pkey_get_private($keyPem);
        if ($pkey === false) {
            throw new InvalidArgumentException('Failed to parse PEM private key.');
        }

        $keyMatches = @openssl_x509_check_private_key($x509, $pkey);
        if (!$keyMatches) {
            throw new InvalidArgumentException('Private key does not match certificate.');
        }

        $fullchain = rtrim($certPem) . "\n";
        if ($chainB64 !== '') {
            $chainPem = base64_decode($chainB64, true);
            if ($chainPem === false || !str_contains($chainPem, '-----BEGIN CERTIFICATE-----') || @openssl_x509_read($chainPem) === false) {
                throw new InvalidArgumentException('Invalid CA chain certificate PEM.');
            }
            $fullchain .= rtrim($chainPem) . "\n";
        }

        $meta = $this->extractX509Metadata($x509, $parsed, $domain, $now);
        $domainDir = $this->sslBaseDir . '/' . $domain;
        $certPath = $domainDir . '/fullchain.pem';
        $keyPath = $domainDir . '/privkey.pem';

        if (!$dryRun) {
            if (!is_dir($domainDir)) {
                @mkdir($domainDir, 0750, true);
                @chmod($domainDir, 0750);
            }

            $certTmp = $domainDir . '/.fullchain.' . bin2hex(random_bytes(4)) . '.tmp';
            $keyTmp = $domainDir . '/.privkey.' . bin2hex(random_bytes(4)) . '.tmp';

            // Write cert atomically (0644)
            file_put_contents($certTmp, $fullchain, LOCK_EX);
            @chmod($certTmp, 0644);
            rename($certTmp, $certPath);
            @chmod($certPath, 0644);

            // Write private key atomically (0600)
            $oldUmask = umask(0077);
            try {
                file_put_contents($keyTmp, rtrim($keyPem) . "\n", LOCK_EX);
                @chmod($keyTmp, 0600);
                rename($keyTmp, $keyPath);
                @chmod($keyPath, 0600);
            } finally {
                umask($oldUmask);
            }
        }

        return [
            'target' => "ssl:{$domain}",
            'domain' => $domain,
            'tenant_slug' => $tenantSlug,
            'mode' => 'manual',
            'provider' => 'manual',
            'status' => 'active',
            'cert_path' => $certPath,
            'key_path' => $keyPath,
            'auto_renew' => false,
            'fingerprint_sha256' => $meta['fingerprint_sha256'],
            'subject_cn' => $meta['subject_cn'],
            'issuer_cn' => $meta['issuer_cn'],
            'san' => $meta['san'],
            'valid_from' => $meta['valid_from'],
            'expires_at' => $meta['expires_at'],
            'days_remaining' => $meta['days_remaining'],
            'dry_run' => $dryRun,
            'syntax_check' => 'pass',
            'exit_code' => 0,
        ];
    }

    /**
     * @param list<string> $sanDomains
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    private function handleAcme(string $domain, string $tenantSlug, array $sanDomains, array $params, bool $dryRun, int $now): array
    {
        $email = trim((string)($params['email'] ?? ''));
        if ($email === '' || preg_match(self::EMAIL_PATTERN, $email) !== 1) {
            throw new InvalidArgumentException('ACME AutoSSL requires a valid contact email.');
        }

        $forceRenewal = !empty($params['force_renewal']);
        $argv = [
            '/usr/bin/certbot',
            'certonly',
            '--webroot',
            '-w',
            $this->webroot,
            '--non-interactive',
            '--agree-tos',
            '--email',
            $email,
            '--keep-until-expiring',
            '-d',
            $domain,
        ];

        if ($forceRenewal) {
            $argv[] = '--force-renewal';
        }
        foreach ($sanDomains as $san) {
            $argv[] = '-d';
            $argv[] = $san;
        }

        $res = $this->runner->run($argv, $dryRun);
        if ($res['exit_code'] !== 0) {
            return [
                'target' => "ssl:{$domain}",
                'domain' => $domain,
                'tenant_slug' => $tenantSlug,
                'mode' => 'acme',
                'provider' => 'letsencrypt',
                'status' => 'error',
                'dry_run' => $dryRun,
                'syntax_check' => 'fail',
                'exit_code' => $res['exit_code'],
                'error' => trim($res['stderr'] !== '' ? $res['stderr'] : $res['stdout']),
                'argv' => $argv,
            ];
        }

        $certPath = $this->leLiveDir . '/' . $domain . '/fullchain.pem';
        $keyPath = $this->leLiveDir . '/' . $domain . '/privkey.pem';

        $meta = [
            'fingerprint_sha256' => '',
            'subject_cn' => $domain,
            'issuer_cn' => "Let's Encrypt",
            'san' => array_merge([$domain], $sanDomains),
            'valid_from' => gmdate('c', $now),
            'expires_at' => gmdate('c', $now + (90 * 86400)),
            'days_remaining' => 90,
        ];

        if (!$dryRun && is_file($certPath)) {
            $certPem = @file_get_contents($certPath);
            if (is_string($certPem) && ($x509 = @openssl_x509_read($certPem)) !== false) {
                $parsed = @openssl_x509_parse($x509);
                if (is_array($parsed)) {
                    $meta = $this->extractX509Metadata($x509, $parsed, $domain, $now);
                }
            }
        }

        return [
            'target' => "ssl:{$domain}",
            'domain' => $domain,
            'tenant_slug' => $tenantSlug,
            'mode' => 'acme',
            'provider' => 'letsencrypt',
            'status' => 'active',
            'cert_path' => $certPath,
            'key_path' => $keyPath,
            'auto_renew' => true,
            'fingerprint_sha256' => $meta['fingerprint_sha256'],
            'subject_cn' => $meta['subject_cn'],
            'issuer_cn' => $meta['issuer_cn'],
            'san' => $meta['san'],
            'valid_from' => $meta['valid_from'],
            'expires_at' => $meta['expires_at'],
            'days_remaining' => $meta['days_remaining'],
            'argv' => $argv,
            'dry_run' => $dryRun,
            'syntax_check' => 'pass',
            'exit_code' => 0,
        ];
    }

    /**
     * @param \OpenSSLCertificate|resource $x509
     * @param array<string, mixed> $parsed
     * @return array{fingerprint_sha256: string, subject_cn: string, issuer_cn: string, san: list<string>, valid_from: string, expires_at: string, days_remaining: int}
     */
    private function extractX509Metadata(mixed $x509, array $parsed, string $fallbackCn, int $now): array
    {
        $fp = @openssl_x509_fingerprint($x509, 'sha256');
        $subjectCn = (string)($parsed['subject']['CN'] ?? $fallbackCn);
        $issuerCn = (string)($parsed['issuer']['CN'] ?? ($parsed['issuer']['O'] ?? 'Self-Signed / Unknown'));
        $validFrom = (int)($parsed['validFrom_time_t'] ?? $now);
        $validTo = (int)($parsed['validTo_time_t'] ?? $now);

        $san = [];
        $sanRaw = (string)($parsed['extensions']['subjectAltName'] ?? '');
        if ($sanRaw !== '') {
            foreach (explode(',', $sanRaw) as $part) {
                $part = trim($part);
                if (str_starts_with($part, 'DNS:')) {
                    $san[] = strtolower(trim(substr($part, 4)));
                }
            }
        }
        if ($san === []) {
            $san[] = $subjectCn;
        }

        return [
            'fingerprint_sha256' => is_string($fp) ? strtolower($fp) : '',
            'subject_cn' => $subjectCn,
            'issuer_cn' => $issuerCn,
            'san' => array_values(array_unique($san)),
            'valid_from' => gmdate('c', $validFrom),
            'expires_at' => gmdate('c', $validTo),
            'days_remaining' => (int)floor(($validTo - $now) / 86400),
        ];
    }
}

<?php
declare(strict_types=1);

namespace Nexus\Panel\WebServer;

use InvalidArgumentException;
use Nexus\Core\Env;

/**
 * Declarative Nginx Virtual Host Template Engine
 *
 * Compiles strictly validated JSON/YAML specs into hardened Nginx server blocks,
 * eliminating raw config editing and blocking directive/newline injection.
 */
class VhostTemplateEngine
{
    public const VALID_MODES = ['static', 'php_fpm', 'reverse_proxy'];
    public const VALID_TLS_MODES = ['http_only', 'https_redirect', 'https_only'];
    public const RESERVED_DOMAINS = ['localhost'];

    private static function readEnv(string $key): string
    {
        $raw = getenv($key);
        if ($raw !== false) {
            return trim((string)$raw);
        }
        return trim((string)Env::get($key, ''));
    }

    /**
     * Resolve reserved control-plane domains dynamically from environment variables.
     *
     * @return list<string>
     */
    public static function getReservedDomains(): array
    {
        $domains = self::RESERVED_DOMAINS;

        $extra = self::readEnv('DBPANEL_RESERVED_DOMAINS');
        if ($extra !== '') {
            foreach (explode(',', $extra) as $item) {
                $domains[] = strtolower(trim($item));
            }
        }

        $appUrl = self::readEnv('APP_URL');
        if ($appUrl !== '') {
            $host = strtolower(trim((string)(parse_url($appUrl, PHP_URL_HOST) ?? '')));
            if ($host !== '' && filter_var($host, FILTER_VALIDATE_IP) === false) {
                $domains[] = $host;
                if (str_starts_with($host, 'www.')) {
                    $domains[] = substr($host, 4);
                } else {
                    $domains[] = 'www.' . $host;
                }
            }
        }

        $brainUrl = self::readEnv('SECOND_BRAIN_BASE_URL');
        if ($brainUrl !== '') {
            $brainHost = strtolower(trim((string)(parse_url($brainUrl, PHP_URL_HOST) ?? '')));
            if ($brainHost !== '' && filter_var($brainHost, FILTER_VALIDATE_IP) === false) {
                $domains[] = $brainHost;
            }
        }

        $mailDomain = strtolower(self::readEnv('MAIL_DOMAIN'));
        if ($mailDomain !== '' && $mailDomain !== 'nexus.local') {
            $domains[] = $mailDomain;
            $domains[] = 'mail.' . $mailDomain;
        }

        foreach (['DBPANEL_IMAP_HOST', 'DBPANEL_SMTP_HOST'] as $key) {
            $mailHost = strtolower(self::readEnv($key));
            if ($mailHost !== '') {
                $domains[] = $mailHost;
            }
        }

        $normalized = array_values(array_unique(array_filter(array_map(
            static fn (string $d): string => strtolower(trim($d)),
            $domains
        ))));

        return $normalized;
    }

    public static function isReservedDomain(string $domain): bool
    {
        return in_array(strtolower(trim($domain)), self::getReservedDomains(), true);
    }
    public const FQDN_PATTERN = '/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/';
    public const PHP_SOCKET_PATTERN = '/^\/run\/php\/php8\.[2-9]-fpm(?:-[a-z0-9_-]+)?\.sock$/';
    public const DOCROOT_PATTERN = '/^\/srv\/tenants\/[a-zA-Z0-9._\/-]{3,180}$/';
    public const SSL_PATH_PATTERN = '/^\/etc\/(?:letsencrypt\/live|ssl\/dbpanel)\/[a-zA-Z0-9._\/-]{3,180}$/';
    public const REDIRECT_FROM_PATTERN = '/^\/[a-zA-Z0-9._\/-]{0,120}$/';

    /**
     * Validate and normalize a declarative vhost specification.
     *
     * @param array<string, mixed> $spec
     * @return array<string, mixed>
     */
    public static function validateSpec(array $spec): array
    {
        self::assertNoInjectionChars($spec);

        $domain = strtolower(trim((string)($spec['domain'] ?? '')));
        if ($domain === '' || preg_match(self::FQDN_PATTERN, $domain) !== 1) {
            throw new InvalidArgumentException("Invalid domain FQDN '{$domain}'.");
        }
        if (self::isReservedDomain($domain)) {
            throw new InvalidArgumentException("Domain '{$domain}' is reserved for the control plane and cannot be overwritten.");
        }

        $aliases = [];
        if (isset($spec['aliases'])) {
            if (!is_array($spec['aliases']) || count($spec['aliases']) > 20) {
                throw new InvalidArgumentException('aliases must be an array of at most 20 FQDNs.');
            }
            foreach ($spec['aliases'] as $alias) {
                $a = strtolower(trim((string)$alias));
                if (preg_match(self::FQDN_PATTERN, $a) !== 1 || self::isReservedDomain($a)) {
                    throw new InvalidArgumentException("Invalid or reserved alias domain '{$a}'.");
                }
                if ($a !== $domain && !in_array($a, $aliases, true)) {
                    $aliases[] = $a;
                }
            }
        }

        $tenantSlug = strtolower(trim((string)($spec['tenant_slug'] ?? '')));
        if ($tenantSlug === '' || preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }

        $mode = strtolower(trim((string)($spec['mode'] ?? '')));
        if (!in_array($mode, self::VALID_MODES, true)) {
            throw new InvalidArgumentException("Invalid mode '{$mode}'. Expected: static, php_fpm, reverse_proxy.");
        }

        $docroot = null;
        $phpSocket = null;
        $upstreamPort = null;

        if ($mode === 'static' || $mode === 'php_fpm') {
            $docroot = trim((string)($spec['docroot'] ?? ''));
            if ($docroot === '' || str_contains($docroot, '..') || preg_match(self::DOCROOT_PATTERN, $docroot) !== 1) {
                throw new InvalidArgumentException('docroot must be under /srv/tenants/ with no path traversal.');
            }
            $docroot = rtrim($docroot, '/');
        }

        if ($mode === 'php_fpm') {
            $phpSocket = trim((string)($spec['php_socket'] ?? '/run/php/php8.4-fpm.sock'));
            if (preg_match(self::PHP_SOCKET_PATTERN, $phpSocket) !== 1) {
                throw new InvalidArgumentException("Invalid php_socket '{$phpSocket}'.");
            }
        }

        if ($mode === 'reverse_proxy') {
            $upstreamPort = $spec['upstream_port'] ?? null;
            if (!is_int($upstreamPort) || $upstreamPort < 1024 || $upstreamPort > 65535) {
                throw new InvalidArgumentException('upstream_port must be an integer between 1024 and 65535.');
            }
        }

        $tlsMode = strtolower(trim((string)($spec['tls_mode'] ?? 'http_only')));
        if (!in_array($tlsMode, self::VALID_TLS_MODES, true)) {
            throw new InvalidArgumentException("Invalid tls_mode '{$tlsMode}'.");
        }

        $sslCertPath = null;
        $sslKeyPath = null;
        if ($tlsMode !== 'http_only') {
            $sslCertPath = trim((string)($spec['ssl_cert_path'] ?? ''));
            $sslKeyPath = trim((string)($spec['ssl_key_path'] ?? ''));
            if ($sslCertPath === '' || str_contains($sslCertPath, '..') || preg_match(self::SSL_PATH_PATTERN, $sslCertPath) !== 1) {
                throw new InvalidArgumentException('ssl_cert_path must be under /etc/letsencrypt/live/ or /etc/ssl/dbpanel/.');
            }
            if ($sslKeyPath === '' || str_contains($sslKeyPath, '..') || preg_match(self::SSL_PATH_PATTERN, $sslKeyPath) !== 1) {
                throw new InvalidArgumentException('ssl_key_path must be under /etc/letsencrypt/live/ or /etc/ssl/dbpanel/.');
            }
        }

        $maxBodyMb = isset($spec['client_max_body_mb']) ? (int)$spec['client_max_body_mb'] : 32;
        if ($maxBodyMb < 1 || $maxBodyMb > 512) {
            throw new InvalidArgumentException('client_max_body_mb must be between 1 and 512.');
        }

        $securityHeaders = array_key_exists('security_headers', $spec) ? (bool)$spec['security_headers'] : true;

        $redirects = [];
        if (isset($spec['redirects'])) {
            if (!is_array($spec['redirects']) || count($spec['redirects']) > 25) {
                throw new InvalidArgumentException('redirects must be an array of at most 25 rules.');
            }
            foreach ($spec['redirects'] as $r) {
                if (!is_array($r)) {
                    throw new InvalidArgumentException('Each redirect rule must be an object.');
                }
                $from = trim((string)($r['from'] ?? ''));
                $to = trim((string)($r['to'] ?? ''));
                $code = (int)($r['code'] ?? 301);
                if (preg_match(self::REDIRECT_FROM_PATTERN, $from) !== 1 || str_contains($from, '..')) {
                    throw new InvalidArgumentException("Invalid redirect source path '{$from}'.");
                }
                if (preg_match('#^https?://[a-zA-Z0-9.-]+(?::\d+)?(?:/[^\s;{}\"\'`$]*)?$#', $to) !== 1) {
                    throw new InvalidArgumentException("Invalid redirect target URL '{$to}'.");
                }
                if (!in_array($code, [301, 302], true)) {
                    throw new InvalidArgumentException('Redirect HTTP status code must be 301 or 302.');
                }
                $redirects[] = ['from' => $from, 'to' => $to, 'code' => $code];
            }
        }

        return [
            'domain' => $domain,
            'aliases' => $aliases,
            'tenant_slug' => $tenantSlug,
            'mode' => $mode,
            'docroot' => $docroot,
            'php_socket' => $phpSocket,
            'upstream_port' => $upstreamPort,
            'tls_mode' => $tlsMode,
            'ssl_cert_path' => $sslCertPath,
            'ssl_key_path' => $sslKeyPath,
            'client_max_body_mb' => $maxBodyMb,
            'security_headers' => $securityHeaders,
            'redirects' => $redirects,
        ];
    }

    /**
     * Compile a validated declarative spec into a hardened Nginx config string.
     *
     * @param array<string, mixed> $spec
     * @return array{domain: string, filename: string, config: string, diff_hash: string, spec: array<string, mixed>}
     */
    public static function render(array $spec): array
    {
        $norm = self::validateSpec($spec);
        $domain = (string)$norm['domain'];
        $serverNames = implode(' ', array_merge([$domain], $norm['aliases']));
        $tlsMode = (string)$norm['tls_mode'];
        $blocks = ["# Managed by DBPanel (declarative) — tenant={$norm['tenant_slug']} domain={$domain}"];

        if ($tlsMode === 'https_redirect') {
            $blocks[] = implode("\n", [
                'server {',
                '    listen 80;',
                '    listen [::]:80;',
                "    server_name {$serverNames};",
                '    server_tokens off;',
                '',
                '    location ^~ /.well-known/acme-challenge/ {',
                '        root /var/www/certbot;',
                '        default_type "text/plain";',
                '    }',
                '',
                '    location / {',
                "        return 301 https://{$domain}\$request_uri;",
                '    }',
                '}',
            ]);
        }

        $lines = ['server {'];
        if ($tlsMode === 'http_only') {
            $lines[] = '    listen 80;';
            $lines[] = '    listen [::]:80;';
        } else {
            $lines[] = '    listen 443 ssl;';
            $lines[] = '    listen [::]:443 ssl;';
            $lines[] = '    http2 on;';
        }
        $lines[] = "    server_name {$serverNames};";
        $lines[] = '    server_tokens off;';
        $lines[] = "    client_max_body_size {$norm['client_max_body_mb']}M;";

        if ($tlsMode !== 'http_only') {
            $lines[] = '';
            $lines[] = "    ssl_certificate {$norm['ssl_cert_path']};";
            $lines[] = "    ssl_certificate_key {$norm['ssl_key_path']};";
            $lines[] = '    ssl_protocols TLSv1.2 TLSv1.3;';
            $lines[] = '    ssl_prefer_server_ciphers off;';
        }

        if (!empty($norm['security_headers'])) {
            $lines[] = '';
            if ($tlsMode !== 'http_only') {
                $lines[] = '    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;';
            }
            $lines[] = '    add_header X-Content-Type-Options "nosniff" always;';
            $lines[] = '    add_header X-Frame-Options "DENY" always;';
            $lines[] = '    add_header Referrer-Policy "strict-origin-when-cross-origin" always;';
        }

        $lines[] = '';
        $lines[] = '    location ^~ /.well-known/acme-challenge/ {';
        $lines[] = '        root /var/www/certbot;';
        $lines[] = '        default_type "text/plain";';
        $lines[] = '    }';
        $lines[] = '';
        $lines[] = '    location ~ /\\.(?!well-known) {';
        $lines[] = '        deny all;';
        $lines[] = '        return 404;';
        $lines[] = '    }';

        foreach ($norm['redirects'] as $redir) {
            $lines[] = '';
            $lines[] = "    location = {$redir['from']} {";
            $lines[] = "        return {$redir['code']} {$redir['to']};";
            $lines[] = '    }';
        }

        $lines[] = '';
        if ($norm['mode'] === 'static') {
            $lines[] = "    root {$norm['docroot']};";
            $lines[] = '    index index.html index.htm;';
            $lines[] = '    location / {';
            $lines[] = '        try_files $uri $uri/ =404;';
            $lines[] = '    }';
        } elseif ($norm['mode'] === 'php_fpm') {
            $lines[] = "    root {$norm['docroot']};";
            $lines[] = '    index index.php index.html;';
            $lines[] = '    location / {';
            $lines[] = '        try_files $uri $uri/ /index.php?$query_string;';
            $lines[] = '    }';
            $lines[] = '    location ~ \\.php$ {';
            $lines[] = '        include snippets/fastcgi-php.conf;';
            $lines[] = "        fastcgi_pass unix:{$norm['php_socket']};";
            $lines[] = '        fastcgi_param HTTP_PROXY "";';
            $lines[] = '    }';
        } else {
            $lines[] = '    location / {';
            $lines[] = "        proxy_pass http://127.0.0.1:{$norm['upstream_port']};";
            $lines[] = '        proxy_set_header Host $host;';
            $lines[] = '        proxy_set_header X-Real-IP $remote_addr;';
            $lines[] = '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;';
            $lines[] = '        proxy_set_header X-Forwarded-Proto $scheme;';
            $lines[] = '    }';
        }

        $lines[] = '}';
        $blocks[] = implode("\n", $lines);

        $config = implode("\n\n", $blocks) . "\n";

        return [
            'domain' => $domain,
            'filename' => "dbpanel-{$domain}.conf",
            'config' => $config,
            'diff_hash' => hash('sha256', $config),
            'spec' => $norm,
        ];
    }

    /**
     * Compute deterministic diff metadata between previous and newly rendered configs.
     *
     * @return array{previous_hash: ?string, new_hash: string, changed: bool, added_lines: int, removed_lines: int}
     */
    public static function previewDiff(?string $previousConfig, string $newConfig): array
    {
        $prevHash = $previousConfig !== null ? hash('sha256', $previousConfig) : null;
        $newHash = hash('sha256', $newConfig);

        $prevLines = $previousConfig !== null ? explode("\n", rtrim($previousConfig, "\n")) : [];
        $newLines = explode("\n", rtrim($newConfig, "\n"));

        $added = count(array_diff($newLines, $prevLines));
        $removed = count(array_diff($prevLines, $newLines));

        return [
            'previous_hash' => $prevHash,
            'new_hash' => $newHash,
            'changed' => $prevHash !== $newHash,
            'added_lines' => $added,
            'removed_lines' => $removed,
        ];
    }

    /**
     * Reject directive/shell injection characters recursively across all string fields.
     *
     * @param array<mixed> $data
     */
    private static function assertNoInjectionChars(array $data): void
    {
        foreach ($data as $k => $v) {
            if (is_string($v)) {
                if (preg_match('/[;{}\r\n\0"\'`$]/', $v) === 1) {
                    throw new InvalidArgumentException("Forbidden directive or injection character detected in field '{$k}'.");
                }
            } elseif (is_array($v)) {
                self::assertNoInjectionChars($v);
            }
        }
    }
}

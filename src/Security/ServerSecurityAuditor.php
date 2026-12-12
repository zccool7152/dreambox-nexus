<?php
declare(strict_types=1);

namespace Nexus\Security;

use Nexus\Core\Env;

/**
 * Pure-PHP Host & Server Security Posture Auditor
 *
 * Inspects the server runtime hosting Dreambox Nexus across 6 hardening domains
 * using only native PHP introspection and read-only OS/config inspection.
 * Never executes external shell binaries and never exposes .env secrets or PII.
 */
class ServerSecurityAuditor
{
    public const CATEGORIES = [
        'php_runtime',
        'web_server',
        'transport_tls',
        'filesystem_perms',
        'os_kernel',
        'network_ports',
    ];

    private const CATEGORY_META = [
        'php_runtime' => [
            'label' => 'PHP Runtime Hardening',
            'description' => 'Interpreter version, error exposure, dangerous directives, session ini flags, resource limits, and crypto extensions.',
        ],
        'web_server' => [
            'label' => 'Web Server & Reverse Proxy',
            'description' => 'Nginx server_tokens, dotfile blocking, internal directory isolation, HTTPoxy mitigation, and worker privilege separation.',
        ],
        'transport_tls' => [
            'label' => 'TLS, Transport & Environment',
            'description' => 'HTTPS transport enforcement, TLS protocol baseline, trusted proxy scoping, and production debug posture.',
        ],
        'filesystem_perms' => [
            'label' => 'Filesystem & Secret Permissions',
            'description' => 'Mode bits on .env secrets, 0700 session storage, private app storage, core entrypoints, PHP-FPM sockets, and disk headroom.',
        ],
        'os_kernel' => [
            'label' => 'OS, Kernel & Process Isolation',
            'description' => 'Non-root worker execution, ASLR, SYN cookies, symlink/hardlink guards, kernel pointer/dmesg restrictions, and IP routing sysctls.',
        ],
        'network_ports' => [
            'label' => 'Network Listeners & Attack Surface',
            'description' => 'Live TCP/TCP6 listening sockets parsed from /proc/net, datastore loopback binding, public port surface, and SSH daemon posture.',
        ],
    ];

    private const SEVERITY_WEIGHTS = [
        'critical' => 15,
        'high' => 10,
        'medium' => 5,
        'low' => 2,
        'info' => 0,
    ];

    private const SEVERITY_ORDER = [
        'critical' => 0,
        'high' => 1,
        'medium' => 2,
        'low' => 3,
        'info' => 4,
    ];

    private const DATASTORE_PORTS = [3306, 5432, 6379, 9000, 11211, 27017, 3310, 11333];

    private const WELL_KNOWN_PORTS = [
        22 => 'SSH',
        25 => 'SMTP',
        53 => 'DNS',
        80 => 'HTTP',
        110 => 'POP3',
        143 => 'IMAP',
        443 => 'HTTPS',
        465 => 'SMTPS',
        587 => 'SMTP Submission',
        993 => 'IMAPS',
        995 => 'POP3S',
        3306 => 'MySQL / MariaDB',
        3310 => 'ClamAV Daemon',
        5432 => 'PostgreSQL',
        6379 => 'Redis',
        9000 => 'PHP-FPM TCP',
        11211 => 'Memcached',
        11333 => 'Rspamd',
        27017 => 'MongoDB',
    ];

    private string $basePath;
    private array $overrides;

    public function __construct(?string $basePath = null, array $overrides = [])
    {
        $this->basePath = rtrim($basePath ?? dirname(__DIR__, 2), '/');
        $this->overrides = $overrides;
    }

    /**
     * Execute full (or single-category) server security posture audit.
     */
    public function audit(?string $categoryFilter = null): array
    {
        if ($categoryFilter !== null && $categoryFilter !== '' && !in_array($categoryFilter, self::CATEGORIES, true)) {
            throw new \InvalidArgumentException('Unsupported server security audit category: ' . $categoryFilter);
        }

        $nginxConfigs = $this->loadNginxConfigs();
        $listeningPorts = $this->collectListeningPorts();

        $allChecks = array_merge(
            $this->auditPhpRuntime(),
            $this->auditWebServer($nginxConfigs),
            $this->auditTransportTls($nginxConfigs),
            $this->auditFilesystemPerms(),
            $this->auditOsKernel(),
            $this->auditNetworkPorts($listeningPorts)
        );

        $categorySummary = $this->buildCategorySummary($allChecks);

        $filteredChecks = ($categoryFilter !== null && $categoryFilter !== '')
            ? array_values(array_filter($allChecks, static fn(array $c): bool => $c['category'] === $categoryFilter))
            : $allChecks;

        $scoreMeta = $this->computeScore($filteredChecks);
        $remediationQueue = $this->buildRemediationQueue($filteredChecks);

        $publicPorts = array_values(array_filter(
            $listeningPorts,
            static fn(array $p): bool => ($p['exposure'] ?? '') !== 'loopback'
        ));

        return [
            'score' => $scoreMeta['score'],
            'grade' => $scoreMeta['grade'],
            'status' => $scoreMeta['status'],
            'audited_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'filter_category' => ($categoryFilter !== null && $categoryFilter !== '') ? $categoryFilter : null,
            'host' => $this->collectHostProfile($nginxConfigs),
            'summary' => [
                'total' => count($filteredChecks),
                'passed' => $scoreMeta['passed'],
                'warned' => $scoreMeta['warned'],
                'failed' => $scoreMeta['failed'],
                'critical_failures' => $scoreMeta['critical_failures'],
                'high_failures' => $scoreMeta['high_failures'],
                'listening_ports_total' => count($listeningPorts),
                'public_ports_count' => count($publicPorts),
            ],
            'categories' => $categorySummary,
            'checks' => $filteredChecks,
            'listening_ports' => $listeningPorts,
            'remediation_queue' => $remediationQueue,
        ];
    }

    /**
     * Parse Linux /proc/net/tcp or /proc/net/tcp6 content for LISTEN (0A) sockets.
     */
    public function parseProcNetTcp(string $content, bool $isIpv6 = false): array
    {
        $lines = preg_split('/\r?\n/', trim($content)) ?: [];
        $ports = [];
        $seen = [];

        foreach ($lines as $idx => $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || ($idx === 0 && str_starts_with(strtolower($trimmed), 'sl'))) {
                continue;
            }

            $cols = preg_split('/\s+/', $trimmed);
            if (!is_array($cols) || count($cols) < 4) {
                continue;
            }

            // Column 3 is socket state; 0A = TCP_LISTEN
            if (strtoupper($cols[3]) !== '0A') {
                continue;
            }

            $localParts = explode(':', $cols[1]);
            if (count($localParts) !== 2) {
                continue;
            }

            [$hexAddr, $hexPort] = $localParts;
            $port = (int)hexdec($hexPort);
            if ($port <= 0 || $port > 65535) {
                continue;
            }

            $ip = $this->decodeProcAddress($hexAddr, $isIpv6);
            if ($ip === null) {
                continue;
            }

            $protocol = $isIpv6 ? 'tcp6' : 'tcp';
            $dedupeKey = "{$protocol}:{$ip}:{$port}";
            if (isset($seen[$dedupeKey])) {
                continue;
            }
            $seen[$dedupeKey] = true;

            $exposure = $this->classifyAddressExposure($ip);
            $service = self::WELL_KNOWN_PORTS[$port] ?? 'Custom / Unregistered';
            $isSensitive = in_array($port, self::DATASTORE_PORTS, true);

            if ($exposure !== 'loopback' && $isSensitive) {
                $risk = 'high';
            } elseif ($exposure === 'wildcard' && !in_array($port, [80, 443], true)) {
                $risk = 'review';
            } else {
                $risk = 'ok';
            }

            $ports[] = [
                'protocol' => $protocol,
                'address' => $ip,
                'port' => $port,
                'exposure' => $exposure,
                'is_public' => $exposure !== 'loopback',
                'service_hint' => $service,
                'risk' => $risk,
            ];
        }

        usort($ports, static function (array $a, array $b): int {
            return ($a['port'] <=> $b['port']) ?: strcmp($a['protocol'], $b['protocol']);
        });

        return $ports;
    }

    private function auditPhpRuntime(): array
    {
        $checks = [];
        $sapi = $this->getSapi();
        $versionId = (int)($this->overrides['php_version_id'] ?? PHP_VERSION_ID);
        $versionStr = (string)($this->overrides['php_version'] ?? PHP_VERSION);

        // 1. PHP Version >= 8.2
        $checks[] = $this->makeCheck(
            'php_version_supported',
            'php_runtime',
            'Supported PHP 8.2+ Security Release Line',
            'high',
            $versionId >= 80200 ? 'pass' : 'fail',
            'PHP ' . $versionStr . ' (' . $sapi . ')',
            'PHP >= 8.2.0',
            $versionId >= 80200
                ? 'Active PHP runtime receives security updates and satisfies Nexus 8.2+ requirement.'
                : 'PHP runtime is below the 8.2 baseline and lacks active security support.',
            'Upgrade PHP-FPM and CLI packages to PHP 8.2 or newer.',
            ['OWASP ASVS V14', 'PCI-DSS Req 6.3.3']
        );

        // 2. expose_php
        $exposePhp = $this->getIni('expose_php');
        $exposeDisabled = !$this->isIniTruthy($exposePhp);
        $checks[] = $this->makeCheck(
            'php_expose_off',
            'php_runtime',
            'PHP Version Header Suppression (expose_php)',
            'medium',
            $exposeDisabled ? 'pass' : 'fail',
            $exposeDisabled ? 'Off' : 'On (' . (string)$exposePhp . ')',
            'Off (0)',
            $exposeDisabled
                ? 'X-Powered-By PHP header banner is suppressed.'
                : 'PHP advertises its exact version via X-Powered-By HTTP headers, aiding targeted fingerprinting.',
            'Set expose_php = Off in both PHP-FPM and CLI php.ini files and reload php-fpm.',
            ['CIS PHP', 'OWASP A05:2021']
        );

        // 3. display_errors & display_startup_errors
        $displayErrors = $this->getIni('display_errors');
        $displayStartup = $this->getIni('display_startup_errors');
        $errorsOff = !$this->isIniTruthy($displayErrors) && !$this->isIniTruthy($displayStartup);
        $checks[] = $this->makeCheck(
            'php_display_errors_off',
            'php_runtime',
            'Runtime & Startup Error Disclosure Disabled',
            'high',
            $errorsOff ? 'pass' : 'fail',
            'display_errors=' . ($this->isIniTruthy($displayErrors) ? 'On' : 'Off')
                . ', display_startup_errors=' . ($this->isIniTruthy($displayStartup) ? 'On' : 'Off'),
            'Both Off',
            $errorsOff
                ? 'PHP suppresses raw stack traces and startup errors from HTTP responses.'
                : 'Enabling display_errors or display_startup_errors risks leaking internal paths and environment state.',
            'Set display_errors = Off and display_startup_errors = Off in php.ini; rely on ErrorHandler log sinks.',
            ['PCI-DSS Req 6.5.5', 'OWASP A05:2021']
        );

        // 4. allow_url_include
        $allowUrlInclude = $this->getIni('allow_url_include');
        $urlIncludeOff = !$this->isIniTruthy($allowUrlInclude);
        $checks[] = $this->makeCheck(
            'php_allow_url_include_off',
            'php_runtime',
            'Remote File Inclusion Disabled (allow_url_include)',
            'critical',
            $urlIncludeOff ? 'pass' : 'fail',
            $urlIncludeOff ? 'Off' : 'On',
            'Off (0)',
            $urlIncludeOff
                ? 'Remote URL include/require execution is blocked.'
                : 'allow_url_include=On allows remote file inclusion (RFI) if any dynamic include is reached.',
            'Set allow_url_include = Off in php.ini immediately.',
            ['CIS PHP', 'OWASP A03:2021']
        );

        // 5. disable_functions
        $rawDisabled = (string)($this->getIni('disable_functions') ?: '');
        $disabledList = array_values(array_filter(array_map(
            static fn(string $fn): string => strtolower(trim($fn)),
            explode(',', $rawDisabled)
        )));
        $dangerous = ['exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen'];
        $missingDisabled = array_values(array_diff($dangerous, $disabledList));
        $fnStatus = empty($missingDisabled) ? 'pass' : 'warn';
        $checks[] = $this->makeCheck(
            'php_dangerous_functions_restricted',
            'php_runtime',
            'OS Command Execution Functions Restricted (disable_functions)',
            'medium',
            $fnStatus,
            empty($disabledList) ? 'None disabled' : count($disabledList) . ' disabled (missing: ' . implode(', ', $missingDisabled) . ')',
            'Disable exec, shell_exec, system, passthru, proc_open, popen (in FPM)',
            empty($missingDisabled)
                ? 'All high-risk OS command execution functions are disabled in this runtime.'
                : 'Unrestricted OS execution primitives (' . implode(', ', $missingDisabled) . ') are enabled in the ' . $sapi . ' SAPI.',
            'Add disable_functions = exec,shell_exec,system,passthru,proc_open,popen to PHP-FPM php.ini.',
            ['CIS PHP', 'NIST CM-7']
        );

        // 6. Session INI Hardening
        $useStrict = $this->isIniTruthy($this->getIni('session.use_strict_mode'));
        $onlyCookies = $this->isIniTruthy($this->getIni('session.use_only_cookies'));
        $cookieHttpOnly = $this->isIniTruthy($this->getIni('session.cookie_httponly'));
        $sameSite = (string)($this->getIni('session.cookie_samesite') ?: '');
        $sameSiteOk = in_array(strtolower($sameSite), ['strict', 'lax'], true);

        if ($useStrict && $onlyCookies && $cookieHttpOnly && $sameSiteOk) {
            $sessStatus = 'pass';
            $sessDetail = 'PHP INI enforces strict mode, cookie-only sessions, HttpOnly, and SameSite=' . $sameSite . '.';
        } elseif (!$onlyCookies) {
            $sessStatus = 'fail';
            $sessDetail = 'session.use_only_cookies is disabled, permitting URL-based session fixation vectors.';
        } else {
            $sessStatus = 'warn';
            $sessDetail = 'PHP INI session defaults are partially permissive (Nexus Session class enforces runtime cookie flags, but php.ini should match).';
        }
        $checks[] = $this->makeCheck(
            'php_session_ini_hardening',
            'php_runtime',
            'PHP Session INI Baseline Hardening',
            'high',
            $sessStatus,
            sprintf(
                'strict=%d, only_cookies=%d, httponly=%d, samesite=%s',
                $useStrict ? 1 : 0,
                $onlyCookies ? 1 : 0,
                $cookieHttpOnly ? 1 : 0,
                $sameSite !== '' ? $sameSite : 'unset'
            ),
            'strict=1, only_cookies=1, httponly=1, samesite=Lax|Strict',
            $sessDetail,
            'Set session.use_strict_mode=1, session.use_only_cookies=1, session.cookie_httponly=1, session.cookie_samesite=Strict in php.ini.',
            ['HIPAA §164.312(a)(1)', 'OWASP A07:2021']
        );

        // 7. cgi.fix_pathinfo
        $fixPathinfo = $this->getIni('cgi.fix_pathinfo');
        if ($fixPathinfo === false || $fixPathinfo === '') {
            $fixStatus = 'pass';
            $fixActual = 'Not exposed in ' . $sapi . ' SAPI';
            $fixDetails = 'cgi.fix_pathinfo is inactive in the current SAPI; Nginx fastcgi rules still isolate PHP execution.';
        } elseif (!$this->isIniTruthy($fixPathinfo)) {
            $fixStatus = 'pass';
            $fixActual = '0';
            $fixDetails = 'cgi.fix_pathinfo=0 prevents arbitrary upload path-confusion execution.';
        } else {
            $fixStatus = 'fail';
            $fixActual = (string)$fixPathinfo;
            $fixDetails = 'cgi.fix_pathinfo=1 allows PHP to guess closest script paths on misconfigured Nginx blocks.';
        }
        $checks[] = $this->makeCheck(
            'php_cgi_fix_pathinfo',
            'php_runtime',
            'Path Confusion Guard (cgi.fix_pathinfo)',
            'high',
            $fixStatus,
            $fixActual,
            '0 (or SAPI inactive)',
            $fixDetails,
            'Set cgi.fix_pathinfo = 0 in PHP-FPM php.ini.',
            ['CIS Nginx', 'OWASP A05:2021']
        );

        // 8. Resource Limits
        $memLimit = (string)($this->getIni('memory_limit') ?: '');
        $maxExec = (int)($this->getIni('max_execution_time') ?: 0);
        $postMax = (string)($this->getIni('post_max_size') ?: '');
        $uploadMax = (string)($this->getIni('upload_max_filesize') ?: '');
        $isCli = str_contains(strtolower($sapi), 'cli');

        if ($isCli) {
            $resStatus = 'pass';
            $resDetail = 'CLI SAPI intentionally runs with memory_limit=' . ($memLimit ?: '-1') . ' and max_execution_time=' . $maxExec . '; verify FPM pool limits under web traffic.';
        } else {
            $memBounded = $memLimit !== '' && $memLimit !== '-1';
            $execBounded = $maxExec > 0 && $maxExec <= 120;
            $resStatus = ($memBounded && $execBounded) ? 'pass' : 'warn';
            $resDetail = ($memBounded && $execBounded)
                ? 'FPM memory and execution timeouts are bounded to mitigate resource exhaustion.'
                : 'Unbounded memory_limit or high max_execution_time in web SAPI increases DoS exposure.';
        }
        $checks[] = $this->makeCheck(
            'php_resource_limits',
            'php_runtime',
            'Memory, Execution & Upload Resource Bounds',
            'medium',
            $resStatus,
            "memory={$memLimit}, max_exec={$maxExec}s, post={$postMax}, upload={$uploadMax}",
            $isCli ? 'CLI unbounded expected; FPM bounded' : 'memory != -1, max_exec 1-120s',
            $resDetail,
            'Configure memory_limit = 256M, max_execution_time = 30, post_max_size = 16M, upload_max_filesize = 10M in FPM php.ini.',
            ['NIST SC-5', 'OWASP API4:2023']
        );

        // 9. Crypto & Datastore Extensions
        $requiredExts = ['openssl', 'fileinfo', 'hash'];
        $missingExts = [];
        foreach ($requiredExts as $ext) {
            if (!$this->isExtensionLoaded($ext)) {
                $missingExts[] = $ext;
            }
        }
        $hasDbExt = $this->isExtensionLoaded('mongodb') || $this->isExtensionLoaded('pdo_mysql') || $this->isExtensionLoaded('pdo_sqlite');
        if (!$hasDbExt) {
            $missingExts[] = 'mongodb|pdo_mysql|pdo_sqlite';
        }
        $extOk = empty($missingExts);
        $checks[] = $this->makeCheck(
            'php_crypto_extensions',
            'php_runtime',
            'Required Cryptography, MIME & Datastore Extensions',
            'high',
            $extOk ? 'pass' : 'fail',
            $extOk ? 'All loaded (openssl, fileinfo, hash, datastore)' : 'Missing: ' . implode(', ', $missingExts),
            'openssl, fileinfo, hash + datastore driver',
            $extOk
                ? 'AEAD encryption, MIME sniffing, hashing, and datastore drivers are active.'
                : 'Required runtime extensions are missing: ' . implode(', ', $missingExts),
            'Install and enable missing PHP extensions via apt/phpenmod and reload php-fpm.',
            ['PCI-DSS Req 3.5', 'HIPAA §164.312(c)(1)']
        );

        return $checks;
    }

    private function auditWebServer(array $nginxConfigs): array
    {
        $checks = [];
        if (empty($nginxConfigs)) {
            $checks[] = $this->makeCheck(
                'nginx_config_visibility',
                'web_server',
                'Nginx Configuration Inspection',
                'medium',
                'warn',
                'No readable configs in /etc/nginx/',
                'Readable nginx.conf & active site block',
                'Nginx configuration files were not readable by the current PHP process; manual or privileged review is required.',
                'Deploy deploy/nginx-dreambox-nexus.conf, validate with sudo nginx -t, and reload Nginx.',
                ['CIS Nginx', 'NIST CM-6']
            );
            return $checks;
        }

        $stripped = [];
        foreach ($nginxConfigs as $name => $raw) {
            $stripped[$name] = $this->stripNginxComments($raw);
        }

        $combined = implode("\n", $stripped);
        $mainConf = $stripped['/etc/nginx/nginx.conf'] ?? '';
        $siteConfs = [];
        foreach ($stripped as $path => $body) {
            if ($path !== '/etc/nginx/nginx.conf') {
                $siteConfs[$path] = $body;
            }
        }
        $siteCombined = implode("\n", $siteConfs);

        // 1. server_tokens off
        $hasOffGlobal = (bool)preg_match('/\bserver_tokens\s+off\s*;/i', $mainConf);
        $hasBadGlobal = (bool)preg_match('/\bserver_tokens\s+(on|build)\s*;/i', $mainConf);
        $hasOffSite = (bool)preg_match('/\bserver_tokens\s+off\s*;/i', $siteCombined);
        $hasBadSite = (bool)preg_match('/\bserver_tokens\s+(on|build)\s*;/i', $siteCombined);

        if (($hasOffGlobal || $hasOffSite) && !$hasBadGlobal && !$hasBadSite) {
            $tokStatus = 'pass';
            $tokActual = 'server_tokens off';
            $tokDetail = 'Nginx suppresses server version numbers and OS build metadata in responses.';
        } elseif ($hasOffSite && $hasBadGlobal && !$hasBadSite) {
            $tokStatus = 'warn';
            $tokActual = 'Site: off / nginx.conf: build|on';
            $tokDetail = 'Active site block overrides server_tokens off, but /etc/nginx/nginx.conf still leaks build/version in global http context.';
        } else {
            $tokStatus = 'fail';
            $tokActual = $hasBadGlobal || $hasBadSite ? 'server_tokens build/on' : 'server_tokens not set to off';
            $tokDetail = 'Nginx exposes server software version/build details in HTTP headers and error pages.';
        }
        $checks[] = $this->makeCheck(
            'nginx_server_tokens_off',
            'web_server',
            'Nginx Version Banner Suppression (server_tokens off)',
            'medium',
            $tokStatus,
            $tokActual,
            'server_tokens off;',
            $tokDetail,
            'Set server_tokens off; in /etc/nginx/nginx.conf (http block) and deploy deploy/nginx-dreambox-nexus.conf.',
            ['CIS Nginx 2.5.1', 'OWASP A05:2021']
        );

        // 2. Dotfile blocking
        $dotfileBlocked = (bool)preg_match('/location\s+[~*^\s]*[^\{]*\\\\\.[^\{]*\{[^}]*(?:deny\s+all|return\s+40[34])\s*;/is', $combined);
        $checks[] = $this->makeCheck(
            'nginx_dotfile_blocking',
            'web_server',
            'Dotfile & VCS/Env Exposure Blocking',
            'critical',
            $dotfileBlocked ? 'pass' : 'fail',
            $dotfileBlocked ? 'Blocked (deny all / 404)' : 'No dotfile deny rule active',
            'location ~ /\\.(?!well-known) { deny all; return 404; }',
            $dotfileBlocked
                ? 'Active Nginx rules block direct HTTP access to .env, .git, and hidden dotfiles.'
                : 'Active Nginx virtual host lacks a dotfile block; .env or .git files under webroot could be served statically.',
            'Apply the dotfile location block from deploy/nginx-dreambox-nexus.conf, test with sudo nginx -t, and reload.',
            ['CIS Nginx 2.5.4', 'PCI-DSS Req 2.2', 'OWASP A01:2021']
        );

        // 3. Internal directory isolation
        $requiredInternal = ['src', 'config', 'database', 'storage', 'tests', 'bin', 'resources', 'deploy'];
        $missingDirs = [];
        $hasDenyBlock = false;
        if (preg_match_all('/location\s+[~*^\s]*([^\{]+)\{([^}]*)\}/is', $combined, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $locExpr = $m[1];
                $locBody = $m[2];
                if (preg_match('/(?:deny\s+all|return\s+40[34])\s*;/i', $locBody)) {
                    $matchedCount = 0;
                    foreach ($requiredInternal as $dir) {
                        if (preg_match('/\b' . preg_quote($dir, '/') . '\b/i', $locExpr)) {
                            $matchedCount++;
                        }
                    }
                    if ($matchedCount >= 4) {
                        $hasDenyBlock = true;
                        foreach ($requiredInternal as $dir) {
                            if (!preg_match('/\b' . preg_quote($dir, '/') . '\b/i', $locExpr)) {
                                $missingDirs[] = $dir;
                            }
                        }
                        break;
                    }
                }
            }
        }
        $internalOk = $hasDenyBlock && empty($missingDirs);
        $checks[] = $this->makeCheck(
            'nginx_internal_dirs_blocked',
            'web_server',
            'Internal Application Directories Blocked Over HTTP',
            'critical',
            $internalOk ? 'pass' : 'fail',
            $hasDenyBlock
                ? (empty($missingDirs) ? 'All internal dirs blocked' : 'Missing: ' . implode(', ', $missingDirs))
                : 'No internal directory deny rule active',
            'Deny src, config, database, storage, tests, bin, resources, deploy',
            $internalOk
                ? 'Nginx blocks direct HTTP access to source, config, database, storage, tests, and deploy folders.'
                : 'Active Nginx site lacks a deny rule for internal Dreambox Nexus directories under /var/www/html.',
            'Enable deploy/nginx-dreambox-nexus.conf as active site config and run sudo nginx -t && sudo systemctl reload nginx.',
            ['OWASP A01:2021', 'NIST PR.AC-4']
        );

        // 4. HTTPoxy mitigation
        $httpoxySafe = (bool)preg_match('/fastcgi_param\s+HTTP_PROXY\s+["\']{2}\s*;/i', $combined);
        $checks[] = $this->makeCheck(
            'nginx_httpoxy_mitigation',
            'web_server',
            'FastCGI HTTPoxy Header Mitigation (HTTP_PROXY)',
            'high',
            $httpoxySafe ? 'pass' : 'fail',
            $httpoxySafe ? 'fastcgi_param HTTP_PROXY ""; present' : 'Missing HTTP_PROXY strip',
            'fastcgi_param HTTP_PROXY "";',
            $httpoxySafe
                ? 'Proxy request header is scrubbed before passing requests to PHP-FPM.'
                : 'Active Nginx PHP block does not clear HTTP_PROXY, exposing outbound HTTP calls to HTTPoxy (CVE-2016-5385).',
            'Add fastcgi_param HTTP_PROXY ""; inside the location ~ \\.php$ block.',
            ['CVE-2016-5385', 'CIS Nginx']
        );

        // 5. Non-root worker user
        $workerUser = null;
        if (preg_match('/^\s*user\s+([a-zA-Z0-9_-]+)(?:\s+[a-zA-Z0-9_-]+)?\s*;/m', $mainConf, $um)) {
            $workerUser = $um[1];
        }
        $workerOk = $workerUser !== null && strtolower($workerUser) !== 'root';
        $checks[] = $this->makeCheck(
            'nginx_non_root_worker',
            'web_server',
            'Unprivileged Nginx Worker Process User',
            'high',
            $workerOk ? 'pass' : ($workerUser === null ? 'warn' : 'fail'),
            $workerUser !== null ? $workerUser : 'Unset in nginx.conf',
            'Non-root user (e.g. www-data)',
            $workerOk
                ? "Nginx worker processes run as unprivileged user '{$workerUser}'."
                : 'Nginx worker user is missing or configured as root.',
            'Ensure "user www-data;" is set at the top of /etc/nginx/nginx.conf.',
            ['CIS Nginx 2.1.1', 'NIST AC-6']
        );

        // 6. Hardened template sync
        $templateSynced = ($tokStatus === 'pass') && $dotfileBlocked && $internalOk && $httpoxySafe;
        $checks[] = $this->makeCheck(
            'nginx_hardened_template_sync',
            'web_server',
            'Hardened Nginx Template Alignment (deploy/nginx-dreambox-nexus.conf)',
            'medium',
            $templateSynced ? 'pass' : 'fail',
            $templateSynced ? 'Aligned with hardened baseline' : 'Drifted from deploy/nginx-dreambox-nexus.conf',
            'All 4 template hardening invariants active',
            $templateSynced
                ? 'Live Nginx configuration matches Dreambox Nexus hardened server block baseline.'
                : 'Live /etc/nginx/sites-enabled/default differs from deploy/nginx-dreambox-nexus.conf.',
            'Link/copy deploy/nginx-dreambox-nexus.conf to /etc/nginx/sites-available/default, validate with sudo nginx -t, and reload.',
            ['NIST CM-2', 'PCI-DSS Req 2.2']
        );

        return $checks;
    }

    private function auditTransportTls(array $nginxConfigs): array
    {
        $checks = [];
        $appEnv = strtolower(trim((string)$this->getEnvValue('APP_ENV', 'local')));
        $isProd = $appEnv === 'production';

        // 1. HTTPS Transport Active
        $server = $this->overrides['server'] ?? $_SERVER;
        $trustedRaw = (string)$this->getEnvValue('TRUSTED_PROXIES', '127.0.0.1,::1');
        $trustedProxies = array_filter(array_map('trim', explode(',', $trustedRaw)));
        $remoteAddr = (string)($server['REMOTE_ADDR'] ?? '');
        $forwardedProto = strtolower((string)($server['HTTP_X_FORWARDED_PROTO'] ?? ''));
        $isHttps = (!empty($server['HTTPS']) && strtolower((string)$server['HTTPS']) !== 'off')
            || ((int)($server['SERVER_PORT'] ?? 80) === 443)
            || ($remoteAddr !== '' && in_array($remoteAddr, $trustedProxies, true) && $forwardedProto === 'https');

        if ($isHttps) {
            $tlsStatus = 'pass';
            $tlsDetail = 'Active request arrived over TLS/HTTPS; HSTS enforcement is armed.';
        } elseif ($isProd) {
            $tlsStatus = 'fail';
            $tlsDetail = 'APP_ENV=production is running without active HTTPS transport on this endpoint.';
        } else {
            $tlsStatus = 'warn';
            $tlsDetail = "Non-production environment ({$appEnv}) is currently accessed over plaintext HTTP; terminate TLS 1.2/1.3 before production exposure.";
        }
        $checks[] = $this->makeCheck(
            'https_transport_active',
            'transport_tls',
            'HTTPS Transport & HSTS Activation',
            $isProd ? 'critical' : 'medium',
            $tlsStatus,
            $isHttps ? 'HTTPS Active' : 'HTTP (plaintext) on port ' . (string)($server['SERVER_PORT'] ?? '80/cli'),
            'HTTPS / TLS 1.2+ active',
            $tlsDetail,
            'Configure TLS 1.3 certificates on Nginx port 443 or terminate HTTPS behind a trusted reverse proxy.',
            ['PCI-DSS Req 4.2.1', 'HIPAA §164.312(e)(1)']
        );

        // 2. Nginx TLS Protocols
        $combined = $this->stripNginxComments(implode("\n", $nginxConfigs));
        if ($combined === '') {
            $protoStatus = 'warn';
            $protoActual = 'Nginx config unavailable';
            $protoDetail = 'Unable to inspect ssl_protocols directive.';
        } elseif (preg_match_all('/\bssl_protocols\s+([^;]+);/i', $combined, $pm)) {
            $protoLine = implode(' ', $pm[1]);
            $hasLegacy = (bool)preg_match('/(?:SSLv[23]|TLSv1(?:\.0|\.1)?)(?![.\d])/i', $protoLine);
            $hasModern = (bool)preg_match('/\bTLSv1\.[23]\b/i', $protoLine);
            if ($hasModern && !$hasLegacy) {
                $protoStatus = 'pass';
                $protoDetail = 'Nginx restricts TLS negotiation strictly to modern TLSv1.2 / TLSv1.3 suites.';
            } else {
                $protoStatus = 'fail';
                $protoDetail = 'Deprecated SSL/TLS protocol detected in Nginx ssl_protocols configuration.';
            }
            $protoActual = trim($protoLine);
        } else {
            $protoStatus = 'warn';
            $protoActual = 'No ssl_protocols directive found';
            $protoDetail = 'Nginx does not explicitly declare ssl_protocols in readable configurations.';
        }
        $checks[] = $this->makeCheck(
            'nginx_tls_protocols',
            'transport_tls',
            'Modern TLS Protocol Suite (TLSv1.2 / TLSv1.3 Only)',
            'high',
            $protoStatus,
            $protoActual,
            'TLSv1.2 TLSv1.3 (no SSLv3/TLSv1.0/1.1)',
            $protoDetail,
            'Ensure "ssl_protocols TLSv1.2 TLSv1.3;" is configured in /etc/nginx/nginx.conf.',
            ['PCI-DSS Req 4.2.1', 'NIST SC-8']
        );

        // 3. Trusted Proxies Scoped
        $proxyItems = array_values(array_filter(array_map('trim', explode(',', $trustedRaw))));
        $allValidProxies = !empty($proxyItems) && !in_array('*', $proxyItems, true);
        if ($allValidProxies) {
            foreach ($proxyItems as $item) {
                if (!$this->isValidIpOrCidr($item)) {
                    $allValidProxies = false;
                    break;
                }
            }
        }
        $checks[] = $this->makeCheck(
            'trusted_proxies_scoped',
            'transport_tls',
            'Trusted Reverse Proxy IP Allowlist Scoped',
            'medium',
            $allValidProxies ? 'pass' : 'fail',
            $trustedRaw !== '' ? $trustedRaw : 'Empty',
            'Explicit IPs/CIDRs (e.g. 127.0.0.1,::1)',
            $allValidProxies
                ? 'X-Forwarded-* headers are accepted only from explicitly allowlisted proxy addresses.'
                : 'TRUSTED_PROXIES contains wildcards or invalid entries, allowing client IP spoofing via X-Forwarded-For.',
            'Restrict TRUSTED_PROXIES in .env to explicit loopback or load-balancer IPs.',
            ['OWASP A01:2021', 'NIST AU-3']
        );

        // 4. APP_DEBUG Mode
        $rawDebug = $this->getEnvValue('APP_DEBUG', false);
        $debugOn = filter_var($rawDebug, FILTER_VALIDATE_BOOLEAN);
        if (!$debugOn) {
            $dbgStatus = 'pass';
            $dbgDetail = 'APP_DEBUG is disabled; internal exception details are masked from clients.';
        } elseif ($isProd) {
            $dbgStatus = 'fail';
            $dbgDetail = 'APP_DEBUG is enabled under APP_ENV=production, risking stack trace and configuration disclosure.';
        } else {
            $dbgStatus = 'warn';
            $dbgDetail = "APP_DEBUG=true is active in {$appEnv} mode; verify it remains false in production.";
        }
        $checks[] = $this->makeCheck(
            'app_debug_mode',
            'transport_tls',
            'Application Debug Mode Disabled',
            $isProd ? 'critical' : 'low',
            $dbgStatus,
            $debugOn ? "true (APP_ENV={$appEnv})" : "false (APP_ENV={$appEnv})",
            'APP_DEBUG=false',
            $dbgDetail,
            'Set APP_DEBUG=false in .env before any network-exposed deployment.',
            ['OWASP A05:2021', 'PCI-DSS Req 6.5.5']
        );

        return $checks;
    }

    private function auditFilesystemPerms(): array
    {
        $checks = [];
        $onWslDrv = str_starts_with($this->basePath, '/mnt/');

        // 1. .env permissions
        $envPerms = $this->getPathPerms($this->basePath . '/.env', 'env');
        if ($envPerms === null) {
            $envStatus = 'warn';
            $envActual = 'Missing';
            $envDetail = '.env file not found at repository root.';
        } elseif (($envPerms & 0007) === 0) {
            $envStatus = 'pass';
            $envActual = $this->formatOctal($envPerms);
            $envDetail = '.env secret configuration denies all world read/write/execute permissions.';
        } else {
            $envStatus = 'fail';
            $envActual = $this->formatOctal($envPerms);
            $envDetail = '.env is world-readable/accessible (' . $envActual . '), exposing APP_KEY and database credentials to local OS users.'
                . ($onWslDrv ? ' Note: Windows DrvFS (/mnt/) requires WSL metadata mount option to enforce POSIX chmod.' : '');
        }
        $checks[] = $this->makeCheck(
            'env_file_permissions',
            'filesystem_perms',
            '.env Secret Configuration Permissions',
            'critical',
            $envStatus,
            $envActual,
            '0600 or 0640 (world bits = 0)',
            $envDetail,
            'Run chmod 600 .env (on WSL2 ensure /etc/wsl.conf enables automount options="metadata").',
            ['PCI-DSS Req 3.5', 'NIST PR.DS-1']
        );

        // 2. storage/sessions 0700
        $sessPerms = $this->getPathPerms($this->basePath . '/storage/sessions', 'storage/sessions');
        $sessOk = $sessPerms !== null && ($sessPerms & 0777) === 0700;
        $checks[] = $this->makeCheck(
            'session_dir_permissions',
            'filesystem_perms',
            'Session Storage Directory Lock (0700)',
            'critical',
            $sessOk ? 'pass' : 'fail',
            $sessPerms !== null ? $this->formatOctal($sessPerms) : 'Missing',
            '0700',
            $sessOk
                ? 'storage/sessions is locked to owner-only access (0700).'
                : 'storage/sessions permissions deviate from 0700, exposing active session tokens.',
            'Run chmod 0700 storage/sessions.',
            ['PCI-DSS Req 3.5', 'HIPAA §164.312(a)(1)']
        );

        // 3. Private storage & logs
        $privPerms = $this->getPathPerms($this->basePath . '/storage/app/private', 'storage/app/private');
        $logsPerms = $this->getPathPerms($this->basePath . '/storage/logs', 'storage/logs');
        $privWorld = $privPerms !== null && ($privPerms & 0007) !== 0;
        $logsWorld = $logsPerms !== null && ($logsPerms & 0007) !== 0;
        $privOk = ($privPerms !== null || $logsPerms !== null) && !$privWorld && !$logsWorld;
        $checks[] = $this->makeCheck(
            'private_storage_permissions',
            'filesystem_perms',
            'Private Storage & Forensic Logs Isolation',
            'high',
            $privOk ? 'pass' : 'fail',
            'private=' . ($privPerms !== null ? $this->formatOctal($privPerms) : 'missing')
                . ', logs=' . ($logsPerms !== null ? $this->formatOctal($logsPerms) : 'missing'),
            '0700 / 0750 (world bits = 0)',
            $privOk
                ? 'Private uploads, mailbox files, and audit logs block world-level filesystem access.'
                : 'storage/app/private or storage/logs grants world read/traverse permissions.',
            'Run chmod 750 storage/logs && chmod 700 storage/app/private.',
            ['HIPAA §164.312(c)(1)', 'EU GDPR Art. 32']
        );

        // 4. Critical entrypoints & config not world-writable
        $criticalFiles = [
            'public/index.php',
            'config/routes.php',
            'config/auth.php',
            'config/database.php',
            'bin/nexus',
        ];
        $worldWritable = [];
        foreach ($criticalFiles as $rel) {
            $p = $this->getPathPerms($this->basePath . '/' . $rel, $rel);
            if ($p !== null && ($p & 0002) !== 0) {
                $worldWritable[] = $rel . ' (' . $this->formatOctal($p) . ')';
            }
        }
        $checks[] = $this->makeCheck(
            'critical_files_not_world_writable',
            'filesystem_perms',
            'Core Entrypoints & Configs Protected from World Write',
            'high',
            empty($worldWritable) ? 'pass' : 'fail',
            empty($worldWritable) ? 'None world-writable' : 'World-writable: ' . implode(', ', $worldWritable),
            'No world-writable bits (mode & 0002 == 0)',
            empty($worldWritable)
                ? 'Front controller, routing table, config files, and CLI binary forbid world modification.'
                : 'Critical application files are world-writable: ' . implode(', ', $worldWritable),
            'Remove world-write bits with chmod o-w on critical PHP and config files.',
            ['NIST CM-5', 'OWASP A08:2021']
        );

        // 5. PHP-FPM socket permissions
        $sockets = $this->getFpmSockets();
        if (empty($sockets)) {
            $sockStatus = 'warn';
            $sockActual = 'No /run/php/*.sock detected';
            $sockDetail = 'No active PHP-FPM Unix socket found under /run/php/ (PHP-FPM may use TCP or be stopped).';
        } else {
            $badSocks = [];
            $sockSummary = [];
            foreach ($sockets as $sockPath => $perm) {
                $sockSummary[] = basename($sockPath) . '=' . $this->formatOctal($perm);
                if (($perm & 0006) !== 0) {
                    $badSocks[] = basename($sockPath) . ' (' . $this->formatOctal($perm) . ')';
                }
            }
            $sockStatus = empty($badSocks) ? 'pass' : 'fail';
            $sockActual = implode(', ', $sockSummary);
            $sockDetail = empty($badSocks)
                ? 'PHP-FPM Unix socket restricts access to owner/web-server group.'
                : 'PHP-FPM socket grants world read/write permissions: ' . implode(', ', $badSocks);
        }
        $checks[] = $this->makeCheck(
            'php_fpm_socket_permissions',
            'filesystem_perms',
            'PHP-FPM Socket Access Isolation',
            'high',
            $sockStatus,
            $sockActual,
            '0660 (world rw = 0)',
            $sockDetail,
            'Set listen.mode = 0660 and listen.owner/group = www-data in PHP-FPM pool config.',
            ['CIS Nginx', 'NIST AC-6']
        );

        // 6. Disk headroom
        $disk = $this->getDiskStats();
        if ($disk['total'] <= 0) {
            $diskStatus = 'warn';
            $diskActual = 'Unavailable';
            $diskDetail = 'Unable to query filesystem capacity.';
        } else {
            $freePct = round(($disk['free'] / $disk['total']) * 100, 1);
            $diskActual = $freePct . '% free (' . $this->formatBytes((int)$disk['free']) . ' / ' . $this->formatBytes((int)$disk['total']) . ')';
            if ($freePct >= 15.0) {
                $diskStatus = 'pass';
                $diskDetail = 'Sufficient disk capacity available for audit ledgers, logs, and temp reader jails.';
            } elseif ($freePct >= 5.0) {
                $diskStatus = 'warn';
                $diskDetail = 'Disk headroom is below 15%; monitor log growth and ephemeral cache usage.';
            } else {
                $diskStatus = 'fail';
                $diskDetail = 'Critical low disk space (< 5% free) may halt audit logging and session persistence.';
            }
        }
        $checks[] = $this->makeCheck(
            'disk_space_headroom',
            'filesystem_perms',
            'Host Storage & Audit Ledger Headroom',
            'medium',
            $diskStatus,
            $diskActual,
            '>= 15% free space',
            $diskDetail,
            'Prune stale logs/caches or expand host volume before audit chain writes fail.',
            ['NIST AU-4', 'HIPAA Availability']
        );

        return $checks;
    }

    private function auditOsKernel(): array
    {
        $checks = [];

        // 1. Non-root process UID
        $uid = $this->getProcessUid();
        if ($uid === null) {
            $uidStatus = 'warn';
            $uidActual = 'posix extension unavailable';
            $uidDetail = 'Unable to inspect process effective UID because ext-posix is not loaded.';
        } elseif ($uid === 0) {
            $uidStatus = 'fail';
            $uidActual = 'UID 0 (root)';
            $uidDetail = 'Application runtime is executing with root privileges (UID 0).';
        } else {
            $uidStatus = 'pass';
            $uidActual = 'UID ' . $uid . ' (' . $this->getProcessUserName($uid) . ')';
            $uidDetail = 'Process executes under an unprivileged OS identity.';
        }
        $checks[] = $this->makeCheck(
            'process_non_root',
            'os_kernel',
            'Non-Root Runtime Privilege Isolation',
            'critical',
            $uidStatus,
            $uidActual,
            'UID != 0',
            $uidDetail,
            'Run PHP-FPM workers and CLI jobs under a dedicated unprivileged user (e.g. www-data).',
            ['CIS Linux', 'NIST AC-6']
        );

        // 2. ASLR
        $aslr = $this->readSysctl('/proc/sys/kernel/randomize_va_space');
        $checks[] = $this->makeCheck(
            'kernel_aslr',
            'os_kernel',
            'Kernel Address Space Layout Randomization (ASLR)',
            'high',
            $aslr === '2' ? 'pass' : ($aslr === null ? 'warn' : 'fail'),
            $aslr ?? 'Unreadable',
            '2 (Full randomization)',
            $aslr === '2'
                ? 'Full ASLR (randomize_va_space=2) protects heap, stack, and mmap memory.'
                : 'Full kernel ASLR is not active (expected 2).',
            'Set kernel.randomize_va_space = 2 via sysctl.',
            ['CIS Linux 1.5.1', 'NIST SI-16']
        );

        // 3. TCP SYN Cookies
        $syn = $this->readSysctl('/proc/sys/net/ipv4/tcp_syncookies');
        $checks[] = $this->makeCheck(
            'kernel_syn_cookies',
            'os_kernel',
            'TCP SYN Flood Defense (tcp_syncookies)',
            'high',
            $syn === '1' ? 'pass' : ($syn === null ? 'warn' : 'fail'),
            $syn ?? 'Unreadable',
            '1',
            $syn === '1'
                ? 'Kernel TCP SYN cookies are enabled to resist SYN flood exhaustion.'
                : 'TCP SYN cookies are disabled or unreadable.',
            'Set net.ipv4.tcp_syncookies = 1 via sysctl.',
            ['CIS Linux 3.3.8', 'NIST SC-5']
        );

        // 4. Symlink & Hardlink Protection
        $sym = $this->readSysctl('/proc/sys/fs/protected_symlinks');
        $hard = $this->readSysctl('/proc/sys/fs/protected_hardlinks');
        if ($sym === '1' && $hard === '1') {
            $linkStatus = 'pass';
            $linkDetail = 'Kernel blocks unsafe cross-user symlink/hardlink following in world-writable directories.';
        } elseif ($sym === null || $hard === null) {
            $linkStatus = 'warn';
            $linkDetail = 'Kernel symlink/hardlink sysctl parameters could not be read.';
        } else {
            $linkStatus = 'fail';
            $linkDetail = 'Kernel symlink or hardlink protection is disabled, increasing /tmp race risk.';
        }
        $checks[] = $this->makeCheck(
            'kernel_fs_link_protection',
            'os_kernel',
            'Filesystem Symlink & Hardlink Protections',
            'high',
            $linkStatus,
            'symlinks=' . ($sym ?? '?') . ', hardlinks=' . ($hard ?? '?'),
            'protected_symlinks=1, protected_hardlinks=1',
            $linkDetail,
            'Set fs.protected_symlinks = 1 and fs.protected_hardlinks = 1 via sysctl.',
            ['CIS Linux', 'NIST SI-7']
        );

        // 5. Kernel Pointer & dmesg Restrictions
        $kptr = $this->readSysctl('/proc/sys/kernel/kptr_restrict');
        $dmesg = $this->readSysctl('/proc/sys/kernel/dmesg_restrict');
        if ($kptr === null && $dmesg === null) {
            $leakStatus = 'warn';
            $leakDetail = 'Kernel pointer and dmesg restriction sysctls are unreadable.';
        } elseif ((int)$kptr >= 1 && $dmesg === '1') {
            $leakStatus = 'pass';
            $leakDetail = 'Kernel symbol pointers and dmesg ring buffer are restricted from unprivileged users.';
        } elseif ((int)$kptr === 0 && $dmesg === '0') {
            $leakStatus = 'fail';
            $leakDetail = 'Unprivileged users can read kernel pointers (kptr_restrict=0) and kernel dmesg logs (dmesg_restrict=0).';
        } else {
            $leakStatus = 'warn';
            $leakDetail = 'Partial kernel info-leak restriction: recommend kptr_restrict >= 1 and dmesg_restrict = 1.';
        }
        $checks[] = $this->makeCheck(
            'kernel_info_leak_restrictions',
            'os_kernel',
            'Kernel Pointer & dmesg Log Restrictions',
            'medium',
            $leakStatus,
            'kptr_restrict=' . ($kptr ?? '?') . ', dmesg_restrict=' . ($dmesg ?? '?'),
            'kptr_restrict >= 1, dmesg_restrict = 1',
            $leakDetail,
            'Set kernel.kptr_restrict = 2 and kernel.dmesg_restrict = 1 in /etc/sysctl.d/99-hardening.conf.',
            ['CIS Linux', 'NIST SI-11']
        );

        // 6. IP Forwarding Disabled
        $ipFwd = $this->readSysctl('/proc/sys/net/ipv4/ip_forward');
        $checks[] = $this->makeCheck(
            'kernel_ip_forward_off',
            'os_kernel',
            'IPv4 Packet Forwarding Disabled',
            'medium',
            $ipFwd === '0' ? 'pass' : ($ipFwd === null ? 'warn' : 'warn'),
            $ipFwd ?? 'Unreadable',
            '0 (unless container/router host)',
            $ipFwd === '0'
                ? 'Host does not forward IPv4 packets across network interfaces.'
                : 'IPv4 forwarding is active (expected only if host routes container/WSL bridges).',
            'Set net.ipv4.ip_forward = 0 if host is not acting as a router/Docker bridge.',
            ['CIS Linux 3.1.1', 'NIST SC-7']
        );

        // 7. Reverse Path Filtering
        $rp = $this->readSysctl('/proc/sys/net/ipv4/conf/all/rp_filter');
        $rpOk = $rp !== null && (int)$rp >= 1;
        $checks[] = $this->makeCheck(
            'kernel_rp_filter',
            'os_kernel',
            'Reverse Path Spoofing Filter (rp_filter)',
            'medium',
            $rpOk ? 'pass' : 'warn',
            $rp ?? 'Unreadable',
            '1 (strict) or 2 (loose)',
            $rpOk
                ? 'Kernel validates source route reachability to mitigate IP spoofing.'
                : 'Reverse path filtering is disabled (0) or unreadable.',
            'Set net.ipv4.conf.all.rp_filter = 1 via sysctl.',
            ['CIS Linux 3.3.7', 'NIST SC-7']
        );

        return $checks;
    }

    private function auditNetworkPorts(array $listeningPorts): array
    {
        $checks = [];

        // 1. Datastore & Internal Service Ports Loopback-Only
        $exposedDatastores = [];
        foreach ($listeningPorts as $p) {
            if (($p['is_public'] ?? false) && in_array((int)$p['port'], self::DATASTORE_PORTS, true)) {
                $exposedDatastores[] = "{$p['address']}:{$p['port']} ({$p['service_hint']})";
            }
        }
        $checks[] = $this->makeCheck(
            'datastore_ports_loopback_only',
            'network_ports',
            'Datastore & Internal Daemon Ports Bound to Loopback',
            'critical',
            empty($exposedDatastores) ? 'pass' : 'fail',
            empty($exposedDatastores) ? 'No datastores exposed externally' : 'Publicly bound: ' . implode(', ', $exposedDatastores),
            'Bind 3306, 5432, 6379, 9000, 11211, 27017, 3310, 11333 to 127.0.0.1 / ::1',
            empty($exposedDatastores)
                ? 'All detected database, cache, FPM, and AV/anti-spam daemons listen strictly on loopback or are offline.'
                : 'Sensitive internal services are listening on wildcard or external interfaces: ' . implode(', ', $exposedDatastores),
            'Update bindIp/listen directives (e.g. mongod.conf net.bindIp: 127.0.0.1) so internal services never listen on 0.0.0.0 or ::.',
            ['PCI-DSS Req 1.3', 'NIST PR.AC-4']
        );

        // 2. Public / Wildcard Surface
        $nonWebWildcards = [];
        foreach ($listeningPorts as $p) {
            if (($p['exposure'] ?? '') === 'wildcard' && !in_array((int)$p['port'], [80, 443], true)) {
                $nonWebWildcards[] = "{$p['protocol']}://{$p['address']}:{$p['port']} ({$p['service_hint']})";
            }
        }
        $checks[] = $this->makeCheck(
            'public_listening_surface',
            'network_ports',
            'Minimal Public / Wildcard Listening Surface',
            'medium',
            empty($nonWebWildcards) ? 'pass' : 'warn',
            empty($nonWebWildcards) ? count($listeningPorts) . ' sockets inspected; no non-web wildcards' : implode(', ', $nonWebWildcards),
            'Only HTTP (80) / HTTPS (443) on wildcard; others loopback/firewalled',
            empty($nonWebWildcards)
                ? 'No unexpected non-web services are listening on wildcard interfaces.'
                : 'Non-web services are bound to wildcard interfaces and should be verified against firewall policy.',
            'Bind non-public daemons to 127.0.0.1 or enforce UFW/iptables ingress allowlists.',
            ['NIST CM-7', 'CIS Linux']
        );

        // 3. SSH Daemon Hardening
        $sshd = $this->readSshdConfig();
        if ($sshd === null) {
            $checks[] = $this->makeCheck(
                'ssh_hardening_status',
                'network_ports',
                'SSH Daemon Attack Surface & Config Hardening',
                'high',
                'pass',
                'sshd_config absent (SSH server not installed)',
                'Disabled or PermitRootLogin no + PasswordAuthentication no',
                'OpenSSH daemon is not installed or configured on this host, minimizing remote shell attack surface.',
                'If SSH is added later, enforce PermitRootLogin no and PasswordAuthentication no.',
                ['CIS Linux 5.2', 'PCI-DSS Req 2.2']
            );
        } else {
            $strippedSsh = $this->stripNginxComments($sshd);
            $rootNo = (bool)preg_match('/^\s*PermitRootLogin\s+no\b/im', $strippedSsh);
            $passNo = (bool)preg_match('/^\s*PasswordAuthentication\s+no\b/im', $strippedSsh);
            $rootYes = (bool)preg_match('/^\s*PermitRootLogin\s+yes\b/im', $strippedSsh);
            $passYes = (bool)preg_match('/^\s*PasswordAuthentication\s+yes\b/im', $strippedSsh);

            if ($rootNo && $passNo) {
                $sshStatus = 'pass';
                $sshDetail = 'sshd_config explicitly disables root login and password authentication.';
            } elseif ($rootYes || $passYes) {
                $sshStatus = 'fail';
                $sshDetail = 'sshd_config permits root login or password authentication.';
            } else {
                $sshStatus = 'warn';
                $sshDetail = 'sshd_config does not explicitly set both PermitRootLogin no and PasswordAuthentication no.';
            }

            $checks[] = $this->makeCheck(
                'ssh_hardening_status',
                'network_ports',
                'SSH Daemon Attack Surface & Config Hardening',
                'high',
                $sshStatus,
                'PermitRootLogin=' . ($rootNo ? 'no' : ($rootYes ? 'yes' : 'default'))
                    . ', PasswordAuthentication=' . ($passNo ? 'no' : ($passYes ? 'yes' : 'default')),
                'PermitRootLogin no, PasswordAuthentication no',
                $sshDetail,
                'Set PermitRootLogin no and PasswordAuthentication no in /etc/ssh/sshd_config and reload sshd.',
                ['CIS Linux 5.2', 'PCI-DSS Req 8.3']
            );
        }

        return $checks;
    }

    private function collectListeningPorts(): array
    {
        $tcpRaw = array_key_exists('proc_net_tcp', $this->overrides)
            ? $this->overrides['proc_net_tcp']
            : (@file_exists('/proc/net/tcp') && @is_readable('/proc/net/tcp') ? @file_get_contents('/proc/net/tcp') : null);
        $tcp6Raw = array_key_exists('proc_net_tcp6', $this->overrides)
            ? $this->overrides['proc_net_tcp6']
            : (@file_exists('/proc/net/tcp6') && @is_readable('/proc/net/tcp6') ? @file_get_contents('/proc/net/tcp6') : null);

        $ports = [];
        if (is_string($tcpRaw) && $tcpRaw !== '') {
            $ports = array_merge($ports, $this->parseProcNetTcp($tcpRaw, false));
        }
        if (is_string($tcp6Raw) && $tcp6Raw !== '') {
            $ports = array_merge($ports, $this->parseProcNetTcp($tcp6Raw, true));
        }

        usort($ports, static function (array $a, array $b): int {
            return ($a['port'] <=> $b['port']) ?: strcmp($a['protocol'], $b['protocol']);
        });

        return $ports;
    }

    private function decodeProcAddress(string $hexAddr, bool $isIpv6): ?string
    {
        $hexAddr = strtoupper(trim($hexAddr));
        if (!$isIpv6 && strlen($hexAddr) === 8 && ctype_xdigit($hexAddr)) {
            $bytes = [
                hexdec(substr($hexAddr, 6, 2)),
                hexdec(substr($hexAddr, 4, 2)),
                hexdec(substr($hexAddr, 2, 2)),
                hexdec(substr($hexAddr, 0, 2)),
            ];
            return implode('.', $bytes);
        }

        if ($isIpv6 && strlen($hexAddr) === 32 && ctype_xdigit($hexAddr)) {
            $networkHex = '';
            for ($i = 0; $i < 4; $i++) {
                $word = substr($hexAddr, $i * 8, 8);
                $networkHex .= substr($word, 6, 2)
                    . substr($word, 4, 2)
                    . substr($word, 2, 2)
                    . substr($word, 0, 2);
            }
            $packed = @hex2bin($networkHex);
            if ($packed === false) {
                return null;
            }
            $ip = @inet_ntop($packed);
            return is_string($ip) ? $ip : null;
        }

        return null;
    }

    private function classifyAddressExposure(string $ip): string
    {
        if ($ip === '0.0.0.0' || $ip === '::' || $ip === '::ffff:0.0.0.0') {
            return 'wildcard';
        }
        if (str_starts_with($ip, '127.') || $ip === '::1' || $ip === '::ffff:127.0.0.1') {
            return 'loopback';
        }
        return 'interface';
    }

    private function collectHostProfile(array $nginxConfigs): array
    {
        $uid = $this->getProcessUid();
        $disk = $this->getDiskStats();
        $diskUsedPct = $disk['total'] > 0
            ? round((($disk['total'] - $disk['free']) / $disk['total']) * 100, 1)
            : null;

        $osName = (string)($this->overrides['os_release'] ?? '');
        if ($osName === '' && @is_readable('/etc/os-release')) {
            $osRaw = (string)@file_get_contents('/etc/os-release');
            if (preg_match('/^PRETTY_NAME="?([^"\n]+)"?/m', $osRaw, $m)) {
                $osName = trim($m[1]);
            }
        }
        if ($osName === '') {
            $osName = php_uname('s');
        }

        $uptimeHuman = (string)($this->overrides['uptime'] ?? '');
        if ($uptimeHuman === '' && @is_readable('/proc/uptime')) {
            $upRaw = trim((string)@file_get_contents('/proc/uptime'));
            $parts = preg_split('/\s+/', $upRaw);
            $secs = (int)floor((float)($parts[0] ?? 0));
            $days = intdiv($secs, 86400);
            $hours = intdiv($secs % 86400, 3600);
            $mins = intdiv($secs % 3600, 60);
            $uptimeHuman = ($days > 0 ? "{$days}d " : '') . "{$hours}h {$mins}m";
        }
        if ($uptimeHuman === '') {
            $uptimeHuman = 'Unavailable';
        }

        $server = $this->overrides['server'] ?? $_SERVER;
        $webServer = (string)($server['SERVER_SOFTWARE'] ?? '');
        if ($webServer === '') {
            $webServer = !empty($nginxConfigs) ? 'Nginx (config detected)' : 'CLI / Unknown';
        }

        return [
            'hostname' => (string)($this->overrides['hostname'] ?? (gethostname() ?: 'localhost')),
            'os_name' => $osName,
            'kernel' => php_uname('r'),
            'arch' => php_uname('m'),
            'php_version' => (string)($this->overrides['php_version'] ?? PHP_VERSION),
            'php_sapi' => $this->getSapi(),
            'web_server' => $webServer,
            'process_user' => $uid !== null ? $this->getProcessUserName($uid) : 'unknown',
            'process_uid' => $uid,
            'uptime_human' => $uptimeHuman,
            'disk_used_pct' => $diskUsedPct,
            'disk_free_human' => $this->formatBytes((int)$disk['free']),
            'disk_total_human' => $this->formatBytes((int)$disk['total']),
            'app_env' => (string)$this->getEnvValue('APP_ENV', 'local'),
        ];
    }

    private function buildCategorySummary(array $checks): array
    {
        $summary = [];
        foreach (self::CATEGORIES as $cat) {
            $meta = self::CATEGORY_META[$cat];
            $catChecks = array_values(array_filter($checks, static fn(array $c): bool => $c['category'] === $cat));
            $scoreMeta = $this->computeScore($catChecks);
            $summary[$cat] = [
                'id' => $cat,
                'label' => $meta['label'],
                'description' => $meta['description'],
                'total' => count($catChecks),
                'passed' => $scoreMeta['passed'],
                'warned' => $scoreMeta['warned'],
                'failed' => $scoreMeta['failed'],
                'score' => $scoreMeta['score'],
            ];
        }
        return $summary;
    }

    private function computeScore(array $checks): array
    {
        $totalWeight = 0.0;
        $earnedWeight = 0.0;
        $passed = 0;
        $warned = 0;
        $failed = 0;
        $criticalFailures = 0;
        $highFailures = 0;

        foreach ($checks as $c) {
            $weight = (float)(self::SEVERITY_WEIGHTS[$c['severity']] ?? 5);
            $totalWeight += $weight;

            if ($c['status'] === 'pass') {
                $passed++;
                $earnedWeight += $weight;
            } elseif ($c['status'] === 'warn') {
                $warned++;
                $earnedWeight += ($weight * 0.5);
            } else {
                $failed++;
                if ($c['severity'] === 'critical') {
                    $criticalFailures++;
                } elseif ($c['severity'] === 'high') {
                    $highFailures++;
                }
            }
        }

        $score = $totalWeight > 0.0 ? (int)round(($earnedWeight / $totalWeight) * 100) : 100;
        $grade = match (true) {
            $score >= 90 => 'A',
            $score >= 80 => 'B',
            $score >= 70 => 'C',
            $score >= 60 => 'D',
            default => 'F',
        };

        if ($criticalFailures > 0) {
            $status = 'CRITICAL EXPOSURE';
        } elseif ($failed > 0 || $score < 85) {
            $status = 'ATTENTION REQUIRED';
        } else {
            $status = 'HARDENED';
        }

        return [
            'score' => $score,
            'grade' => $grade,
            'status' => $status,
            'passed' => $passed,
            'warned' => $warned,
            'failed' => $failed,
            'critical_failures' => $criticalFailures,
            'high_failures' => $highFailures,
        ];
    }

    private function buildRemediationQueue(array $checks): array
    {
        $queue = array_values(array_filter(
            $checks,
            static fn(array $c): bool => $c['status'] !== 'pass'
        ));

        usort($queue, static function (array $a, array $b): int {
            $sevCmp = (self::SEVERITY_ORDER[$a['severity']] ?? 9) <=> (self::SEVERITY_ORDER[$b['severity']] ?? 9);
            if ($sevCmp !== 0) {
                return $sevCmp;
            }
            $statOrder = ['fail' => 0, 'warn' => 1];
            return ($statOrder[$a['status']] ?? 2) <=> ($statOrder[$b['status']] ?? 2);
        });

        return $queue;
    }

    private function makeCheck(
        string $id,
        string $category,
        string $title,
        string $severity,
        string $status,
        string $actual,
        string $expected,
        string $details,
        string $remediation,
        array $frameworks
    ): array {
        return [
            'id' => $id,
            'category' => $category,
            'title' => $title,
            'severity' => $severity,
            'status' => $status,
            'actual' => $actual,
            'expected' => $expected,
            'details' => $details,
            'remediation' => $remediation,
            'frameworks' => $frameworks,
        ];
    }

    private function loadNginxConfigs(): array
    {
        if (array_key_exists('nginx_configs', $this->overrides)) {
            return is_array($this->overrides['nginx_configs']) ? $this->overrides['nginx_configs'] : [];
        }

        $configs = [];
        $candidates = ['/etc/nginx/nginx.conf'];
        foreach (['/etc/nginx/conf.d/*.conf', '/etc/nginx/sites-enabled/*'] as $pattern) {
            $globbed = @glob($pattern);
            if (is_array($globbed)) {
                foreach ($globbed as $f) {
                    $candidates[] = $f;
                }
            }
        }

        foreach (array_unique($candidates) as $path) {
            if (@is_file($path) && @is_readable($path)) {
                $content = @file_get_contents($path);
                if (is_string($content)) {
                    $configs[$path] = $content;
                }
            }
        }

        return $configs;
    }

    private function stripNginxComments(string $content): string
    {
        return (string)preg_replace('/(?:^|[ \t]+)#.*$/m', '', $content);
    }

    private function getSapi(): string
    {
        return (string)($this->overrides['sapi'] ?? PHP_SAPI);
    }

    private function getIni(string $directive): string|false
    {
        if (isset($this->overrides['ini']) && array_key_exists($directive, $this->overrides['ini'])) {
            $val = $this->overrides['ini'][$directive];
            return $val === false ? false : (string)$val;
        }
        return ini_get($directive);
    }

    private function isIniTruthy(string|false $val): bool
    {
        if ($val === false) {
            return false;
        }
        $norm = strtolower(trim($val));
        return !in_array($norm, ['', '0', 'off', 'false', 'no', 'none'], true);
    }

    private function isExtensionLoaded(string $ext): bool
    {
        if (isset($this->overrides['extensions']) && array_key_exists($ext, $this->overrides['extensions'])) {
            return (bool)$this->overrides['extensions'][$ext];
        }
        return extension_loaded($ext);
    }

    private function getEnvValue(string $key, mixed $default = null): mixed
    {
        if (isset($this->overrides['env']) && array_key_exists($key, $this->overrides['env'])) {
            return $this->overrides['env'][$key];
        }
        return Env::get($key, $default);
    }

    private function getPathPerms(string $path, string $overrideKey): ?int
    {
        if (isset($this->overrides['file_perms'])) {
            if (array_key_exists($overrideKey, $this->overrides['file_perms'])) {
                $v = $this->overrides['file_perms'][$overrideKey];
                return $v === null ? null : (int)$v;
            }
            if (array_key_exists($path, $this->overrides['file_perms'])) {
                $v = $this->overrides['file_perms'][$path];
                return $v === null ? null : (int)$v;
            }
        }

        clearstatcache(true, $path);
        if (!@file_exists($path)) {
            return null;
        }
        $perms = @fileperms($path);
        return $perms === false ? null : ($perms & 0777);
    }

    private function getFpmSockets(): array
    {
        if (array_key_exists('fpm_sockets', $this->overrides)) {
            return is_array($this->overrides['fpm_sockets']) ? $this->overrides['fpm_sockets'] : [];
        }

        $sockets = [];
        $globbed = @glob('/run/php/*.sock');
        if (is_array($globbed)) {
            foreach ($globbed as $sock) {
                clearstatcache(true, $sock);
                $perms = @fileperms($sock);
                if ($perms !== false) {
                    $sockets[$sock] = $perms & 0777;
                }
            }
        }
        return $sockets;
    }

    private function getDiskStats(): array
    {
        if (isset($this->overrides['disk'])) {
            return [
                'free' => (float)($this->overrides['disk']['free'] ?? 0),
                'total' => (float)($this->overrides['disk']['total'] ?? 0),
            ];
        }

        $target = is_dir($this->basePath) ? $this->basePath : '/';
        $free = @disk_free_space($target);
        $total = @disk_total_space($target);
        return [
            'free' => is_numeric($free) ? (float)$free : 0.0,
            'total' => is_numeric($total) ? (float)$total : 0.0,
        ];
    }

    private function getProcessUid(): ?int
    {
        if (array_key_exists('uid', $this->overrides)) {
            return $this->overrides['uid'] === null ? null : (int)$this->overrides['uid'];
        }
        return function_exists('posix_geteuid') ? posix_geteuid() : null;
    }

    private function getProcessUserName(int $uid): string
    {
        if (function_exists('posix_getpwuid')) {
            $info = @posix_getpwuid($uid);
            if (is_array($info) && isset($info['name'])) {
                return (string)$info['name'];
            }
        }
        return 'uid:' . $uid;
    }

    private function readSysctl(string $path): ?string
    {
        if (isset($this->overrides['sysctls']) && array_key_exists($path, $this->overrides['sysctls'])) {
            $v = $this->overrides['sysctls'][$path];
            return $v === null ? null : trim((string)$v);
        }
        if (!@file_exists($path) || !@is_readable($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        return is_string($raw) ? trim($raw) : null;
    }

    private function readSshdConfig(): ?string
    {
        if (array_key_exists('sshd_config', $this->overrides)) {
            return $this->overrides['sshd_config'];
        }
        $path = '/etc/ssh/sshd_config';
        if (!@is_file($path) || !@is_readable($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        return is_string($raw) ? $raw : null;
    }

    private function isValidIpOrCidr(string $entry): bool
    {
        if (filter_var($entry, FILTER_VALIDATE_IP) !== false) {
            return true;
        }
        if (!str_contains($entry, '/')) {
            return false;
        }
        [$ip, $prefix] = explode('/', $entry, 2);
        if (!ctype_digit($prefix)) {
            return false;
        }
        $prefixInt = (int)$prefix;
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $prefixInt >= 0 && $prefixInt <= 32;
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $prefixInt >= 0 && $prefixInt <= 128;
        }
        return false;
    }

    private function formatOctal(int $perms): string
    {
        return '0' . str_pad(decoct($perms & 0777), 3, '0', STR_PAD_LEFT);
    }

    private function formatBytes(int $bytes): string
    {
        if ($bytes <= 0) {
            return '0 B';
        }
        $units = ['B', 'KB', 'MB', 'GB', 'TB'];
        $idx = min(count($units) - 1, (int)floor(log($bytes, 1024)));
        return round($bytes / (1024 ** $idx), 1) . ' ' . $units[$idx];
    }
}

<?php
declare(strict_types=1);

namespace Nexus\Panel\Discovery;

use DateTimeImmutable;
use DateTimeZone;
use MongoDB\Driver\Command as MongoCommand;
use MongoDB\Driver\Manager as MongoManager;
use Nexus\Core\Env;
use Nexus\Database\Database;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\Broker\DiscoveryActionHandler;
use Nexus\Panel\Databases\DatabaseManager;
use Nexus\Panel\DomainRepository;
use Nexus\Panel\PanelDatabase;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use RuntimeException;
use Throwable;

/**
 * Tier 0 Live Host Inventory Discovery Service
 *
 * Read-only, admin-only aggregator that surfaces the live server's active Nginx
 * domains/vhosts, Let's Encrypt TLS certificate expiry metadata (enriched via
 * Tier 2 `discover_host_inventory` when `/etc/letsencrypt/live` is root-only),
 * and active databases (MongoDB Nexus Core & DBPanel + SQLite/MySQL/Postgres).
 *
 * NEVER weakens RESERVED_DOMAINS or RESERVED_NAMES mutation guards; discovered
 * control-plane resources are strictly marked `protected: true`.
 */
class HostInventoryService
{
    /** @var list<string> */
    public const PROTECTED_HOST_DOMAINS = [
        't1md.com',
        'www.t1md.com',
        'brain.t1md.com',
        'mail.t1md.com',
        'localhost',
    ];

    /** @var list<string> */
    public const PROTECTED_DATABASES = [
        'dreambox_nexus',
        'dbpanel',
        'mysql',
        'information_schema',
        'performance_schema',
        'sys',
        'postgres',
        'template0',
        'template1',
        'admin',
        'local',
        'config',
    ];

    private ?PanelDatabase $panelDb;
    private ?Database $coreDb;
    private ?BrokerClient $broker;
    private ?DomainRepository $domainRepo;
    private ?DatabaseManager $dbManager;
    /** @var list<string> */
    private array $nginxDirs;
    /** @var list<string> */
    private array $certDirs;
    /** @var list<string> */
    private array $sqliteScanGlobs;

    /**
     * @param list<string> $nginxDirs
     * @param list<string> $certDirs
     * @param list<string> $sqliteScanGlobs
     */
    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?Database $coreDb = null,
        ?BrokerClient $broker = null,
        ?DomainRepository $domainRepo = null,
        ?DatabaseManager $dbManager = null,
        array $nginxDirs = ['/etc/nginx/sites-enabled', '/etc/nginx/dbpanel-vhosts/enabled'],
        array $certDirs = DiscoveryActionHandler::DEFAULT_CERT_DIRS,
        array $sqliteScanGlobs = DiscoveryActionHandler::DEFAULT_SQLITE_GLOBS
    ) {
        $this->panelDb = $panelDb;
        $this->coreDb = $coreDb;
        $this->broker = $broker;
        $this->domainRepo = $domainRepo;
        $this->dbManager = $dbManager;
        $this->nginxDirs = $nginxDirs;
        $this->certDirs = $certDirs;
        $this->sqliteScanGlobs = $sqliteScanGlobs;
    }

    /**
     * Build a complete read-only snapshot of live host domains, certs, and databases.
     *
     * @param array<string, mixed> $activeContext
     * @return array<string, mixed>
     */
    public function buildInventory(array $activeContext, string $actor = 'system', string $traceId = ''): array
    {
        if (
            strtolower((string)($activeContext['context_role'] ?? '')) !== 'admin'
            || empty($activeContext['can_access_admin_broker'])
        ) {
            throw new RuntimeException('Forbidden: admin context required for live host inventory.');
        }

        $brokerEnriched = false;
        $certificates = [];
        $brokerDbs = [];

        // 1. Prefer Tier 2 `discover_host_inventory` so root-only /etc/letsencrypt/live certs can be inspected
        if ($this->broker !== null) {
            try {
                $rpcRes = $this->broker->call(
                    'discover_host_inventory',
                    ['include_certs' => true, 'include_databases' => true],
                    $actor,
                    $traceId,
                    5
                );
                $rpcPayload = (isset($rpcRes['result']) && is_array($rpcRes['result'])) ? $rpcRes['result'] : $rpcRes;
                if (isset($rpcPayload['certificates']) || isset($rpcPayload['databases'])) {
                    $brokerEnriched = true;
                    $certificates = is_array($rpcPayload['certificates'] ?? null)
                        ? array_values($rpcPayload['certificates'])
                        : [];
                    $brokerDbs = is_array($rpcPayload['databases'] ?? null)
                        ? array_values($rpcPayload['databases'])
                        : [];
                }
            } catch (Throwable) {
                // Gracefully fall back to direct readable-path scan (tests / local dev / offline broker)
            }
        }

        if (!$brokerEnriched) {
            $fallback = (new DiscoveryActionHandler($this->certDirs, $this->sqliteScanGlobs))->discover([
                'include_certs' => true,
                'include_databases' => true,
            ]);
            $certificates = is_array($fallback['certificates'] ?? null) ? $fallback['certificates'] : [];
            $brokerDbs = is_array($fallback['databases'] ?? null) ? $fallback['databases'] : [];
        }

        $domains = $this->discoverNginxDomains($certificates);
        $databases = $this->discoverDatabases($brokerDbs);

        $engines = [];
        foreach ($databases as $dbItem) {
            $eng = strtoupper((string)($dbItem['engine'] ?? ''));
            if ($eng !== '' && !in_array($eng, $engines, true)) {
                $engines[] = $eng;
            }
        }

        return [
            'generated_at' => (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z'),
            'broker_enriched' => $brokerEnriched,
            'domains' => $domains,
            'certificates' => $certificates,
            'databases' => $databases,
            'counts' => [
                'domains' => count($domains),
                'certificates' => count($certificates),
                'databases' => count($databases),
                'protected_domains' => count(array_filter($domains, static fn (array $d): bool => !empty($d['protected']))),
                'engines' => $engines,
            ],
        ];
    }

    /**
     * Parse Nginx vhost configs into merged per-FQDN records enriched with TLS cert info.
     *
     * @param list<array<string, mixed>> $certificates
     * @return list<array<string, mixed>>
     */
    public function discoverNginxDomains(array $certificates = []): array
    {
        $managedFqdns = [];
        if ($this->domainRepo !== null) {
            try {
                foreach ($this->domainRepo->listAll(null) as $dom) {
                    $f = strtolower(trim((string)($dom['fqdn'] ?? '')));
                    if ($f !== '') {
                        $managedFqdns[$f] = true;
                    }
                }
            } catch (Throwable) {
                // Non-fatal
            }
        }

        $protectedSet = array_fill_keys(
            array_unique(array_merge(VhostTemplateEngine::RESERVED_DOMAINS, self::PROTECTED_HOST_DOMAINS)),
            true
        );

        /** @var array<string, array<string, mixed>> $merged */
        $merged = [];

        foreach ($this->nginxDirs as $dir) {
            $dir = rtrim($dir, '/');
            if ($dir === '' || !is_dir($dir)) {
                continue;
            }
            $sourceScope = str_contains($dir, 'dbpanel-vhosts') ? 'dbpanel_vhost' : 'host_nginx';
            $entries = @scandir($dir);
            if (!is_array($entries)) {
                continue;
            }
            sort($entries);
            foreach ($entries as $entry) {
                if ($entry === '.' || $entry === '..' || str_starts_with($entry, '.')) {
                    continue;
                }
                $filePath = $dir . '/' . $entry;
                if (!is_file($filePath) || !is_readable($filePath)) {
                    continue;
                }
                $raw = @file_get_contents($filePath);
                if (!is_string($raw) || $raw === '') {
                    continue;
                }

                $blocks = self::extractServerBlocks($raw);
                foreach ($blocks as $block) {
                    $parsed = self::parseServerBlock($block);
                    if ($parsed['server_names'] === []) {
                        continue;
                    }
                    foreach ($parsed['server_names'] as $fqdn) {
                        if ($fqdn === '_' || $fqdn === 'localhost' || str_contains($fqdn, '$')) {
                            continue;
                        }
                        if (!isset($merged[$fqdn])) {
                            $merged[$fqdn] = [
                                'fqdn' => $fqdn,
                                'source_file' => $entry,
                                'source_path' => $filePath,
                                'source_scope' => $sourceScope,
                                'ports' => [],
                                'docroot' => null,
                                'upstream' => null,
                                'php_socket' => null,
                                'redirect_target' => null,
                                'ssl_cert_path' => null,
                                'has_app_block' => false,
                                'has_acme_only' => false,
                                'has_ssl' => false,
                            ];
                        }

                        $rec = &$merged[$fqdn];
                        foreach ($parsed['ports'] as $p) {
                            if (!in_array($p, $rec['ports'], true)) {
                                $rec['ports'][] = $p;
                            }
                        }
                        if ($parsed['ssl_cert_path'] !== null) {
                            $rec['ssl_cert_path'] = $parsed['ssl_cert_path'];
                            $rec['has_ssl'] = true;
                        }
                        if ($parsed['has_ssl']) {
                            $rec['has_ssl'] = true;
                        }
                        if ($parsed['fastcgi_pass'] !== null) {
                            $rec['php_socket'] = $parsed['fastcgi_pass'];
                            $rec['has_app_block'] = true;
                        }
                        if ($parsed['proxy_pass'] !== null) {
                            $rec['upstream'] = $parsed['proxy_pass'];
                            $rec['has_app_block'] = true;
                        }
                        if ($parsed['root'] !== null) {
                            if ($parsed['root'] === '/var/www/certbot') {
                                $rec['has_acme_only'] = true;
                            } else {
                                $rec['docroot'] = $parsed['root'];
                                $rec['has_app_block'] = true;
                            }
                        }
                        if ($parsed['redirect_target'] !== null && $rec['redirect_target'] === null) {
                            $rec['redirect_target'] = $parsed['redirect_target'];
                        }
                        unset($rec);
                    }
                }
            }
        }

        // Index certs by normalized path and by covered DNS names
        $certByPath = [];
        $certByDomain = [];
        foreach ($certificates as $cert) {
            if (!is_array($cert)) {
                continue;
            }
            $cPath = (string)($cert['cert_path'] ?? '');
            if ($cPath !== '') {
                $certByPath[$cPath] = $cert;
                // Also map sibling fullchain.pem <-> cert.pem
                $dirName = dirname($cPath);
                $certByPath[$dirName . '/cert.pem'] = $cert;
                $certByPath[$dirName . '/fullchain.pem'] = $cert;
            }
            $cDom = strtolower((string)($cert['domain'] ?? ''));
            if ($cDom !== '') {
                $certByDomain[$cDom] = $cert;
            }
            foreach ((array)($cert['san_domains'] ?? []) as $san) {
                $s = strtolower(trim((string)$san));
                if ($s !== '') {
                    $certByDomain[$s] = $cert;
                }
            }
        }

        $out = [];
        ksort($merged);
        foreach ($merged as $fqdn => $rec) {
            sort($rec['ports']);

            // Determine effective serving mode
            if ($rec['php_socket'] !== null) {
                $mode = 'php_fpm';
                $target = $rec['docroot'] !== null
                    ? $rec['docroot'] . ' (' . $rec['php_socket'] . ')'
                    : $rec['php_socket'];
            } elseif ($rec['upstream'] !== null) {
                $mode = 'reverse_proxy';
                $target = $rec['upstream'];
            } elseif ($rec['docroot'] !== null) {
                $mode = 'static';
                $target = $rec['docroot'];
            } elseif ($rec['redirect_target'] !== null) {
                $mode = 'redirect';
                $target = $rec['redirect_target'];
            } elseif ($rec['has_acme_only']) {
                $mode = 'acme';
                $target = '/var/www/certbot';
            } else {
                $mode = 'static';
                $target = '—';
            }

            // Attach TLS certificate metadata
            $cert = null;
            if ($rec['ssl_cert_path'] !== null && isset($certByPath[$rec['ssl_cert_path']])) {
                $cert = $certByPath[$rec['ssl_cert_path']];
            } elseif (isset($certByDomain[$fqdn])) {
                $cert = $certByDomain[$fqdn];
            }

            $isProtected = isset($protectedSet[$fqdn]) || $rec['source_scope'] === 'host_nginx';

            $out[] = [
                'fqdn' => $fqdn,
                'source_file' => $rec['source_file'],
                'source_scope' => $rec['source_scope'],
                'mode' => $mode,
                'ports' => $rec['ports'],
                'docroot' => $rec['docroot'],
                'upstream' => $rec['upstream'],
                'php_socket' => $rec['php_socket'],
                'target' => $target,
                'has_ssl' => $rec['has_ssl'] || $cert !== null,
                'tls' => $cert !== null ? [
                    'issuer' => (string)($cert['issuer'] ?? 'Unknown'),
                    'valid_to' => $cert['valid_to'] ?? null,
                    'days_remaining' => $cert['days_remaining'] ?? null,
                    'expiry_status' => (string)($cert['expiry_status'] ?? 'unknown'),
                    'cert_path' => (string)($cert['cert_path'] ?? ''),
                ] : null,
                'protected' => $isProtected,
                'managed_in_panel' => isset($managedFqdns[$fqdn]),
            ];
        }

        return $out;
    }

    /**
     * Collect live MongoDB databases (Nexus Core & DBPanel) plus broker-discovered DBs.
     *
     * @param list<array<string, mixed>> $brokerDatabases
     * @return list<array<string, mixed>>
     */
    public function discoverDatabases(array $brokerDatabases = []): array
    {
        $out = [];
        $seen = [];

        $addDb = static function (array $row) use (&$out, &$seen): void {
            $engine = strtolower((string)($row['engine'] ?? 'unknown'));
            $name = (string)($row['name'] ?? '');
            if ($name === '') {
                return;
            }
            $key = $engine . ':' . strtolower($name);
            if (isset($seen[$key])) {
                return;
            }
            $seen[$key] = true;
            $sizeBytes = isset($row['size_bytes']) && is_numeric($row['size_bytes']) ? (int)$row['size_bytes'] : 0;
            $row['size_bytes'] = $sizeBytes;
            $row['size_human'] = self::formatBytes($sizeBytes);
            $out[] = $row;
        };

        // 1. Nexus Core MongoDB (`MONGO_*` / $this->coreDb)
        $coreMongo = $this->inspectMongoDatabase(
            (string)Env::get('MONGO_HOST', '127.0.0.1'),
            (int)Env::get('MONGO_PORT', 27017),
            (string)Env::get('MONGO_DATABASE', ''),
            (string)Env::get('MONGO_USERNAME', ''),
            (string)Env::get('MONGO_PASSWORD', ''),
            (string)Env::get('MONGO_AUTH_SOURCE', ''),
            'Nexus Core Application'
        );
        if ($coreMongo !== null) {
            $addDb($coreMongo);
        } elseif ($this->coreDb !== null) {
            $coreCfgName = (string)Env::get('MONGO_DATABASE', '');
            if ($coreCfgName !== '') {
                $addDb([
                    'name' => $coreCfgName,
                    'engine' => 'mongodb',
                    'role' => 'Nexus Core Application',
                    'endpoint' => (string)Env::get('MONGO_HOST', '127.0.0.1') . ':' . (int)Env::get('MONGO_PORT', 27017),
                    'size_bytes' => 0,
                    'collections_or_tables' => null,
                    'objects_count' => null,
                    'status' => $this->coreDb->isAlive() ? 'active' : 'offline',
                    'protected' => true,
                    'source' => 'nexus_core',
                ]);
            }
        }

        // 2. DBPanel Control Plane MongoDB (`DBPANEL_MONGO_*` / $this->panelDb)
        $panelRedacted = $this->panelDb?->getRedactedConfig() ?? [];
        $panelDbName = (string)($panelRedacted['database'] ?? Env::get('DBPANEL_MONGO_DATABASE', 'dbpanel'));
        $panelHost = (string)($panelRedacted['host'] ?? Env::get('DBPANEL_MONGO_HOST', '127.0.0.1'));
        $panelPort = (int)($panelRedacted['port'] ?? Env::get('DBPANEL_MONGO_PORT', 27017));
        $panelUser = (string)($panelRedacted['username'] ?? Env::get('DBPANEL_MONGO_USERNAME', ''));
        $panelPass = (string)Env::get('DBPANEL_MONGO_PASSWORD', '');
        $panelAuthSrc = (string)($panelRedacted['auth_source'] ?? Env::get('DBPANEL_MONGO_AUTH_SOURCE', $panelDbName));

        $panelMongo = $this->inspectMongoDatabase(
            $panelHost,
            $panelPort,
            $panelDbName,
            $panelUser,
            $panelPass,
            $panelAuthSrc,
            'DBPanel Control Plane'
        );
        if ($panelMongo !== null) {
            $addDb($panelMongo);
        } elseif ($this->panelDb !== null) {
            $addDb([
                'name' => $panelDbName,
                'engine' => 'mongodb',
                'role' => 'DBPanel Control Plane',
                'endpoint' => "{$panelHost}:{$panelPort}",
                'size_bytes' => 0,
                'collections_or_tables' => null,
                'objects_count' => null,
                'status' => $this->panelDb->isAlive() ? 'active' : 'offline',
                'protected' => true,
                'source' => 'dbpanel_core',
            ]);
        }

        // 3. Broker-discovered SQLite / MariaDB / PostgreSQL databases
        foreach ($brokerDatabases as $bDb) {
            if (!is_array($bDb)) {
                continue;
            }
            $bName = (string)($bDb['name'] ?? '');
            $isProt = !empty($bDb['protected']) || in_array(strtolower($bName), self::PROTECTED_DATABASES, true);
            $bDb['protected'] = $isProt;
            $addDb($bDb);
        }

        return $out;
    }

    /**
     * Inspect a single MongoDB database read-only (never logs or returns passwords).
     *
     * @return array<string, mixed>|null
     */
    private function inspectMongoDatabase(
        string $host,
        int $port,
        string $dbName,
        string $username,
        string $password,
        string $authSource,
        string $role
    ): ?array {
        $dbName = trim($dbName);
        if ($dbName === '' || !class_exists(MongoManager::class)) {
            return null;
        }
        $host = trim($host) !== '' ? trim($host) : '127.0.0.1';
        $port = $port > 0 ? $port : 27017;
        $authSource = trim($authSource) !== '' ? trim($authSource) : $dbName;

        try {
            $uri = $username !== ''
                ? 'mongodb://' . rawurlencode($username) . ':' . rawurlencode($password) . "@{$host}:{$port}/{$authSource}?authSource=" . rawurlencode($authSource)
                : "mongodb://{$host}:{$port}";

            $mgr = new MongoManager($uri, ['serverSelectionTimeoutMS' => 2000, 'connectTimeoutMS' => 2000]);
            $cols = $mgr->executeCommand($dbName, new MongoCommand(['listCollections' => 1, 'nameOnly' => true]))->toArray();
            $statsArr = $mgr->executeCommand($dbName, new MongoCommand(['dbStats' => 1]))->toArray();
            $stats = $statsArr[0] ?? null;

            $storageSize = isset($stats->storageSize) ? (int)$stats->storageSize : 0;
            $dataSize = isset($stats->dataSize) ? (int)$stats->dataSize : 0;
            $objectsCount = isset($stats->objects) ? (int)$stats->objects : null;

            return [
                'name' => $dbName,
                'engine' => 'mongodb',
                'role' => $role,
                'endpoint' => "{$host}:{$port}",
                'size_bytes' => max($storageSize, $dataSize),
                'data_bytes' => $dataSize,
                'collections_or_tables' => count($cols),
                'objects_count' => $objectsCount,
                'status' => 'active',
                'protected' => true,
                'source' => 'mongodb_live',
            ];
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * Extract top-level `server { ... }` blocks from an Nginx config string.
     *
     * @return list<string>
     */
    public static function extractServerBlocks(string $config): array
    {
        $lines = preg_split('/\r?\n/', $config) ?: [];
        $cleanLines = [];
        foreach ($lines as $line) {
            $trimmed = ltrim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }
            $cleanLines[] = $line;
        }
        $clean = implode("\n", $cleanLines);

        $blocks = [];
        $len = strlen($clean);
        $offset = 0;

        while ($offset < $len) {
            if (preg_match('/\bserver\s*\{/', $clean, $m, PREG_OFFSET_CAPTURE, $offset) !== 1) {
                break;
            }
            $bracePos = strpos($clean, '{', (int)$m[0][1]);
            if ($bracePos === false) {
                break;
            }
            $depth = 0;
            $endPos = null;
            for ($i = $bracePos; $i < $len; $i++) {
                $ch = $clean[$i];
                if ($ch === '{') {
                    $depth++;
                } elseif ($ch === '}') {
                    $depth--;
                    if ($depth === 0) {
                        $endPos = $i;
                        break;
                    }
                }
            }
            if ($endPos === null) {
                break;
            }
            $blocks[] = substr($clean, $bracePos + 1, $endPos - $bracePos - 1);
            $offset = $endPos + 1;
        }

        return $blocks;
    }

    /**
     * Parse key directives out of a single Nginx `server { ... }` block body.
     *
     * @return array{
     *   server_names: list<string>,
     *   ports: list<int>,
     *   root: ?string,
     *   proxy_pass: ?string,
     *   fastcgi_pass: ?string,
     *   ssl_cert_path: ?string,
     *   redirect_target: ?string,
     *   has_ssl: bool
     * }
     */
    public static function parseServerBlock(string $block): array
    {
        $serverNames = [];
        $ports = [];
        $root = null;
        $proxyPass = null;
        $fastcgiPass = null;
        $sslCertPath = null;
        $redirectTarget = null;
        $hasSsl = false;

        if (preg_match_all('/\bserver_name\s+([^;]+);/', $block, $snMatches)) {
            foreach ($snMatches[1] as $rawNames) {
                foreach (preg_split('/\s+/', trim($rawNames)) ?: [] as $name) {
                    $n = strtolower(trim($name, " \t\"'"));
                    if ($n !== '' && !in_array($n, $serverNames, true)) {
                        $serverNames[] = $n;
                    }
                }
            }
        }

        if (preg_match_all('/\blisten\s+([^;]+);/', $block, $lMatches)) {
            foreach ($lMatches[1] as $rawListen) {
                if (stripos($rawListen, 'ssl') !== false) {
                    $hasSsl = true;
                }
                if (preg_match('/(?:^|:|\s)(\d{2,5})\b/', $rawListen, $pm) === 1) {
                    $port = (int)$pm[1];
                    if ($port > 0 && $port <= 65535 && !in_array($port, $ports, true)) {
                        $ports[] = $port;
                    }
                }
            }
        }

        if (preg_match_all('/\broot\s+([^;\s]+)\s*;/', $block, $rMatches)) {
            foreach ($rMatches[1] as $candidate) {
                $c = trim($candidate, "\"'");
                if ($c === '/var/www/certbot') {
                    $root ??= $c;
                } else {
                    $root = $c;
                    break;
                }
            }
        }

        if (preg_match('/\bproxy_pass\s+([^;\s]+)\s*;/', $block, $ppMatch) === 1) {
            $proxyPass = trim($ppMatch[1], "\"'");
        }

        if (preg_match('/\bfastcgi_pass\s+([^;\s]+)\s*;/', $block, $fcMatch) === 1) {
            $fastcgiPass = trim($fcMatch[1], "\"'");
        }

        if (preg_match('/\bssl_certificate\s+([^;\s]+)\s*;/', $block, $scMatch) === 1) {
            $sslCertPath = trim($scMatch[1], "\"'");
            $hasSsl = true;
        }

        if (preg_match('/\breturn\s+(301|302|307|308)\s+([^;\s]+)\s*;/', $block, $retMatch) === 1) {
            $redirectTarget = $retMatch[1] . ' -> ' . trim($retMatch[2], "\"'");
        }

        return [
            'server_names' => $serverNames,
            'ports' => $ports,
            'root' => $root,
            'proxy_pass' => $proxyPass,
            'fastcgi_pass' => $fastcgiPass,
            'ssl_cert_path' => $sslCertPath,
            'redirect_target' => $redirectTarget,
            'has_ssl' => $hasSsl,
        ];
    }

    public static function formatBytes(int $bytes): string
    {
        if ($bytes < 1024) {
            return $bytes . ' B';
        }
        if ($bytes < 1048576) {
            return round($bytes / 1024, 1) . ' KB';
        }
        if ($bytes < 1073741824) {
            return round($bytes / 1048576, 2) . ' MB';
        }
        return round($bytes / 1073741824, 2) . ' GB';
    }
}

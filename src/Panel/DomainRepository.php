<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Panel\WebServer\VhostTemplateEngine;

/**
 * DBPanel Domain Repository (MongoDB `dbpanel.panel_domains` + 0700 JSON fallback)
 *
 * Manages primary domains, addon domains, subdomains, aliases, and HTTP redirects.
 */
class DomainRepository
{
    public const COLLECTION = 'panel_domains';
    public const VALID_TYPES = ['primary', 'addon', 'subdomain', 'alias', 'redirect'];

    private ?PanelDatabase $panelDb;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 2) . '/storage/app/private/panel/domains.json');
    }

    /**
     * Validate and upsert a domain record.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function upsertDomain(array $data, string $actor): array
    {
        $fqdn = strtolower(trim((string)($data['fqdn'] ?? ($data['domain'] ?? ''))));
        if ($fqdn === '' || preg_match(VhostTemplateEngine::FQDN_PATTERN, $fqdn) !== 1) {
            throw new InvalidArgumentException("Invalid domain FQDN '{$fqdn}'.");
        }
        if (in_array($fqdn, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
            throw new InvalidArgumentException("Domain '{$fqdn}' is reserved for the control plane and cannot be managed here.");
        }

        $tenantId = strtolower(trim((string)($data['tenant_id'] ?? ($data['tenant_slug'] ?? ''))));
        if ($tenantId === '' || preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantId) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_id '{$tenantId}'.");
        }

        $type = strtolower(trim((string)($data['type'] ?? 'primary')));
        if (!in_array($type, self::VALID_TYPES, true)) {
            throw new InvalidArgumentException("Invalid domain type '{$type}'. Expected: " . implode(', ', self::VALID_TYPES) . '.');
        }

        $parentDomain = strtolower(trim((string)($data['parent_domain'] ?? '')));
        if ($parentDomain !== '' && preg_match(VhostTemplateEngine::FQDN_PATTERN, $parentDomain) !== 1) {
            throw new InvalidArgumentException("Invalid parent_domain '{$parentDomain}'.");
        }

        $docroot = trim((string)($data['docroot'] ?? ''));
        if ($docroot !== '' && (str_contains($docroot, '..') || preg_match(VhostTemplateEngine::DOCROOT_PATTERN, $docroot) !== 1)) {
            throw new InvalidArgumentException('docroot must be under /srv/tenants/ with no path traversal.');
        }

        $aliases = [];
        $rawAliases = $data['aliases'] ?? [];
        if (is_string($rawAliases)) {
            $rawAliases = array_filter(array_map('trim', explode(',', $rawAliases)));
        }
        if (is_array($rawAliases)) {
            if (count($rawAliases) > 20) {
                throw new InvalidArgumentException('Maximum 20 aliases allowed per domain.');
            }
            foreach ($rawAliases as $alias) {
                $a = strtolower(trim((string)$alias));
                if ($a === '' || $a === $fqdn) {
                    continue;
                }
                if (preg_match(VhostTemplateEngine::FQDN_PATTERN, $a) !== 1 || in_array($a, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
                    throw new InvalidArgumentException("Invalid or reserved alias domain '{$a}'.");
                }
                if (!in_array($a, $aliases, true)) {
                    $aliases[] = $a;
                }
            }
        }

        $redirects = [];
        if (isset($data['redirects']) && is_array($data['redirects'])) {
            if (count($data['redirects']) > 25) {
                throw new InvalidArgumentException('Maximum 25 redirect rules allowed per domain.');
            }
            foreach ($data['redirects'] as $r) {
                if (!is_array($r)) {
                    continue;
                }
                $from = trim((string)($r['from'] ?? ''));
                $to = trim((string)($r['to'] ?? ''));
                $code = (int)($r['code'] ?? 301);
                if ($from === '' || $to === '') {
                    continue;
                }
                if (str_contains($from, '..') || preg_match(VhostTemplateEngine::REDIRECT_FROM_PATTERN, $from) !== 1) {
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

        $status = strtolower(trim((string)($data['status'] ?? 'active')));
        if (!in_array($status, ['active', 'pending', 'suspended'], true)) {
            $status = 'active';
        }

        $existing = $this->findByFqdn($fqdn);
        $now = gmdate('c');
        $stableId = 'dom_' . substr(hash('sha256', $fqdn), 0, 12);

        $record = [
            'id' => $existing['id'] ?? $stableId,
            'fqdn' => $fqdn,
            'tenant_id' => $tenantId,
            'type' => $type,
            'parent_domain' => $parentDomain !== '' ? $parentDomain : null,
            'docroot' => $docroot !== '' ? rtrim($docroot, '/') : null,
            'aliases' => $aliases,
            'redirects' => $redirects,
            'status' => $status,
            'updated_by' => $actor,
            'created_at' => $existing['created_at'] ?? $now,
            'updated_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(
                self::COLLECTION,
                ['fqdn' => $fqdn],
                ['$set' => $record],
                ['upsert' => true]
            );
            return $record;
        }

        $all = $this->readFallbackAll();
        $found = false;
        foreach ($all as &$row) {
            if (($row['fqdn'] ?? '') === $fqdn) {
                $row = $record;
                $found = true;
                break;
            }
        }
        unset($row);
        if (!$found) {
            $all[] = $record;
        }
        $this->writeFallbackAll($all);
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByFqdn(string $fqdn): ?array
    {
        $fqdn = strtolower(trim($fqdn));
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['fqdn' => $fqdn]);
            return $doc !== null ? $this->normalizeDoc($doc) : null;
        }

        foreach ($this->readFallbackAll() as $row) {
            if (($row['fqdn'] ?? '') === $fqdn) {
                return $row;
            }
        }
        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        $id = trim($id);
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            return $doc !== null ? $this->normalizeDoc($doc) : null;
        }

        foreach ($this->readFallbackAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }
        return null;
    }

    public function deleteById(string $id): bool
    {
        $id = trim($id);
        if ($this->useMongo()) {
            $existing = $this->findById($id);
            if ($existing === null) {
                return false;
            }
            $this->panelDb->getConnection()->mongoDelete(self::COLLECTION, ['id' => $id], ['limit' => 1]);
            return true;
        }

        $all = $this->readFallbackAll();
        $filtered = array_values(array_filter($all, static fn (array $r): bool => ($r['id'] ?? '') !== $id));
        if (count($filtered) === count($all)) {
            return false;
        }
        $this->writeFallbackAll($filtered);
        return true;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listAll(?string $tenantId = null): array
    {
        if ($this->useMongo()) {
            $filter = ($tenantId !== null && $tenantId !== '') ? ['tenant_id' => $tenantId] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['fqdn' => 1]]);
            return array_map(fn (array $d): array => $this->normalizeDoc($d), $docs);
        }

        $all = $this->readFallbackAll();
        if ($tenantId !== null && $tenantId !== '') {
            $all = array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_id'] ?? '') === $tenantId));
        }
        usort($all, static fn (array $a, array $b): int => strcmp((string)($a['fqdn'] ?? ''), (string)($b['fqdn'] ?? '')));
        return $all;
    }

    /**
     * @param array<string, mixed> $doc
     * @return array<string, mixed>
     */
    private function normalizeDoc(array $doc): array
    {
        unset($doc['_id']);
        foreach (['aliases', 'redirects'] as $field) {
            if (isset($doc[$field]) && is_object($doc[$field])) {
                $doc[$field] = json_decode((string)json_encode($doc[$field]), true) ?: [];
            }
        }
        return $doc;
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readFallbackAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }
        $raw = @file_get_contents($this->fallbackFile);
        if ($raw === false || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values($decoded) : [];
    }

    /**
     * @param list<array<string, mixed>> $records
     */
    private function writeFallbackAll(array $records): void
    {
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        $encoded = json_encode($records, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        file_put_contents($this->fallbackFile, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($this->fallbackFile, 0600);
    }
}

<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Security\DataMasker;

/**
 * DBPanel Append-Only, Hash-Chained Audit Ledger
 *
 * Strictly append-only (no update/delete APIs exist on this class, and
 * Database::* blocks all mutations on `panel_audit_ledger`).
 * Captures every mandatory Privilege Matrix field:
 *   timestamp, actor, action, target, diff_hash, syntax_check, exit_code, trace_id, tier.
 */
class AuditLedger
{
    public const COLLECTION = 'panel_audit_ledger';
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
    public const VALID_SYNTAX_CHECKS = ['n/a', 'pass', 'fail'];

    private ?PanelDatabase $panelDb;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 2) . '/storage/app/private/panel/audit_ledger.jsonl');
    }

    /**
     * Compute a deterministic SHA-256 hex digest over any canonicalized diff payload.
     */
    public static function computeDiffHash(mixed $diff): string
    {
        if (is_string($diff)) {
            return hash('sha256', $diff);
        }

        $normalized = self::canonicalize($diff);
        $encoded = json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return hash('sha256', $encoded === false ? '' : $encoded);
    }

    /**
     * Compute deterministic chain hash linking this entry to its predecessor.
     *
     * @param array<string, mixed> $entry
     */
    public static function computeEntryHash(array $entry): string
    {
        $parts = [
            (string)($entry['prev_hash'] ?? self::GENESIS_HASH),
            (string)($entry['seq'] ?? 0),
            (string)($entry['timestamp'] ?? ''),
            (string)($entry['actor'] ?? ''),
            (string)($entry['action'] ?? ''),
            (string)($entry['target'] ?? ''),
            (string)($entry['diff_hash'] ?? ''),
            (string)($entry['syntax_check'] ?? 'n/a'),
            (string)($entry['exit_code'] ?? 0),
            (string)($entry['trace_id'] ?? ''),
            (string)($entry['tier'] ?? 0),
        ];

        return hash('sha256', implode('|', $parts));
    }

    /**
     * Append a new immutable audit record.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function record(array $input): array
    {
        $actor = trim((string)($input['actor'] ?? ''));
        $action = trim((string)($input['action'] ?? ''));
        $target = trim((string)($input['target'] ?? ''));

        if ($actor === '' || $action === '' || $target === '') {
            throw new InvalidArgumentException('AuditLedger requires non-empty actor, action, and target.');
        }

        $syntaxCheck = strtolower(trim((string)($input['syntax_check'] ?? 'n/a')));
        if (!in_array($syntaxCheck, self::VALID_SYNTAX_CHECKS, true)) {
            throw new InvalidArgumentException("Invalid syntax_check '{$syntaxCheck}'. Expected one of: n/a, pass, fail.");
        }

        $exitCode = (int)($input['exit_code'] ?? 0);
        $tier = (int)($input['tier'] ?? 0);
        if ($tier < 0 || $tier > 2) {
            throw new InvalidArgumentException("Invalid privilege tier '{$tier}'. Expected 0, 1, or 2.");
        }

        $diffHashInput = isset($input['diff_hash']) ? strtolower(trim((string)$input['diff_hash'])) : '';
        if ($diffHashInput !== '' && preg_match('/^[a-f0-9]{64}$/', $diffHashInput)) {
            $diffHash = $diffHashInput;
        } else {
            $diffHash = self::computeDiffHash($input['diff'] ?? []);
        }

        $traceId = trim((string)($input['trace_id'] ?? ''));
        $timestamp = trim((string)($input['timestamp'] ?? gmdate('c')));
        $metadata = is_array($input['metadata'] ?? null) ? $this->redactMetadata($input['metadata']) : [];

        $latest = $this->getLatestEntry();
        $seq = $latest !== null ? ((int)($latest['seq'] ?? 0) + 1) : 1;
        $prevHash = $latest !== null ? (string)($latest['entry_hash'] ?? self::GENESIS_HASH) : self::GENESIS_HASH;

        $entry = [
            'id' => 'pal_' . bin2hex(random_bytes(10)),
            'seq' => $seq,
            'timestamp' => $timestamp,
            'actor' => $actor,
            'action' => $action,
            'target' => $target,
            'diff_hash' => $diffHash,
            'syntax_check' => $syntaxCheck,
            'exit_code' => $exitCode,
            'trace_id' => $traceId,
            'tier' => $tier,
            'metadata' => $metadata,
            'prev_hash' => $prevHash,
        ];
        $entry['entry_hash'] = self::computeEntryHash($entry);

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoInsert(self::COLLECTION, $entry);
        } else {
            $this->appendFallback($entry);
        }

        return $entry;
    }

    /**
     * Query audit entries with optional exact-match filters.
     *
     * @param array<string, mixed> $filters
     * @return list<array<string, mixed>>
     */
    public function listEntries(array $filters = [], int $limit = 100): array
    {
        $limit = max(1, min(500, $limit));
        $allowedFilters = ['actor', 'action', 'target', 'syntax_check', 'exit_code', 'tier'];

        if ($this->useMongo()) {
            $mongoFilter = [];
            foreach ($allowedFilters as $key) {
                if (!array_key_exists($key, $filters) || $filters[$key] === null || $filters[$key] === '') {
                    continue;
                }
                if ($key === 'exit_code' || $key === 'tier') {
                    $mongoFilter[$key] = (int)$filters[$key];
                } else {
                    $mongoFilter[$key] = (string)$filters[$key];
                }
            }

            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $mongoFilter, [
                'sort' => ['seq' => -1],
                'limit' => $limit,
            ]);

            return array_map([$this, 'normalizeDoc'], $docs);
        }

        $rows = $this->readFallbackAll();
        $filtered = [];
        foreach (array_reverse($rows) as $row) {
            $match = true;
            foreach ($allowedFilters as $key) {
                if (!array_key_exists($key, $filters) || $filters[$key] === null || $filters[$key] === '') {
                    continue;
                }
                if ($key === 'exit_code' || $key === 'tier') {
                    if ((int)($row[$key] ?? -999) !== (int)$filters[$key]) {
                        $match = false;
                        break;
                    }
                } elseif ((string)($row[$key] ?? '') !== (string)$filters[$key]) {
                    $match = false;
                    break;
                }
            }
            if ($match) {
                $filtered[] = $row;
                if (count($filtered) >= $limit) {
                    break;
                }
            }
        }

        return $filtered;
    }

    /**
     * Walk the entire ledger in ascending seq order and verify hash-chain integrity.
     *
     * @return array{valid: bool, checked: int, broken_at_seq: ?int, reason: ?string}
     */
    public function verifyChain(): array
    {
        if ($this->useMongo()) {
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, [], [
                'sort' => ['seq' => 1],
            ]);
            $rows = array_map([$this, 'normalizeDoc'], $docs);
        } else {
            $rows = $this->readFallbackAll();
            usort($rows, static fn (array $a, array $b): int => ((int)($a['seq'] ?? 0)) <=> ((int)($b['seq'] ?? 0)));
        }

        $expectedPrev = self::GENESIS_HASH;
        $expectedSeq = 1;
        $checked = 0;

        foreach ($rows as $row) {
            $seq = (int)($row['seq'] ?? 0);
            if ($seq !== $expectedSeq) {
                return [
                    'valid' => false,
                    'checked' => $checked,
                    'broken_at_seq' => $seq,
                    'reason' => "Sequence gap or duplicate detected: expected seq={$expectedSeq}, got seq={$seq}.",
                ];
            }

            if ((string)($row['prev_hash'] ?? '') !== $expectedPrev) {
                return [
                    'valid' => false,
                    'checked' => $checked,
                    'broken_at_seq' => $seq,
                    'reason' => "Broken prev_hash link at seq={$seq}.",
                ];
            }

            $recomputed = self::computeEntryHash($row);
            if (!hash_equals($recomputed, (string)($row['entry_hash'] ?? ''))) {
                return [
                    'valid' => false,
                    'checked' => $checked,
                    'broken_at_seq' => $seq,
                    'reason' => "Tampered entry_hash mismatch at seq={$seq}.",
                ];
            }

            $expectedPrev = $recomputed;
            $expectedSeq++;
            $checked++;
        }

        return [
            'valid' => true,
            'checked' => $checked,
            'broken_at_seq' => null,
            'reason' => null,
        ];
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /**
     * @return array<string, mixed>|null
     */
    private function getLatestEntry(): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, [], [
                'sort' => ['seq' => -1],
            ]);
            return $doc !== null ? $this->normalizeDoc($doc) : null;
        }

        $rows = $this->readFallbackAll();
        if (empty($rows)) {
            return null;
        }

        $last = end($rows);
        return is_array($last) ? $last : null;
    }

    /**
     * @param array<string, mixed> $entry
     */
    private function appendFallback(array $entry): void
    {
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }

        $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
        $fp = fopen($this->fallbackFile, 'ab');
        if ($fp === false) {
            throw new \RuntimeException("Unable to open audit ledger fallback file: {$this->fallbackFile}");
        }

        try {
            if (!flock($fp, LOCK_EX)) {
                throw new \RuntimeException("Unable to acquire exclusive lock on audit ledger fallback file.");
            }
            fwrite($fp, $line);
            fflush($fp);
            flock($fp, LOCK_UN);
        } finally {
            fclose($fp);
        }
        @chmod($this->fallbackFile, 0600);
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readFallbackAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }

        $lines = file($this->fallbackFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return [];
        }

        $rows = [];
        foreach ($lines as $line) {
            $decoded = json_decode($line, true);
            if (is_array($decoded)) {
                $rows[] = $decoded;
            }
        }
        return $rows;
    }

    /**
     * @param array<string, mixed> $doc
     * @return array<string, mixed>
     */
    private function normalizeDoc(array $doc): array
    {
        unset($doc['_id']);
        if (isset($doc['metadata']) && is_object($doc['metadata'])) {
            $doc['metadata'] = json_decode((string)json_encode($doc['metadata']), true) ?: [];
        }
        return $doc;
    }

    /**
     * @param array<string, mixed> $meta
     * @return array<string, mixed>
     */
    private function redactMetadata(array $meta): array
    {
        $sanitized = [];
        $secretPattern = '/(password|passwd|secret|token|api_?key|authorization|bearer|private_?key|ciphertext)/i';
        foreach ($meta as $key => $val) {
            if (is_string($key) && preg_match($secretPattern, $key)) {
                $sanitized[$key] = '[REDACTED]';
                continue;
            }
            if (is_array($val)) {
                $sanitized[$key] = $this->redactMetadata($val);
            } elseif (is_string($val)) {
                $masked = class_exists(DataMasker::class) ? DataMasker::maskEmailsInText($val) : $val;
                $sanitized[$key] = preg_replace('/(Bearer\s+)[A-Za-z0-9._\-]{8,}/i', '$1[REDACTED]', $masked) ?? $masked;
            } else {
                $sanitized[$key] = $val;
            }
        }
        return $sanitized;
    }

    private static function canonicalize(mixed $value): mixed
    {
        if (is_array($value)) {
            if (!array_is_list($value)) {
                ksort($value);
            }
            foreach ($value as $k => $v) {
                $value[$k] = self::canonicalize($v);
            }
            return $value;
        }
        if (is_object($value)) {
            return self::canonicalize((array)$value);
        }
        return $value;
    }
}

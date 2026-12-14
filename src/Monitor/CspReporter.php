<?php
declare(strict_types=1);

namespace Nexus\Monitor;

use Nexus\Core\Request;
use Nexus\Core\Response;

/**
 * Browser Content-Security-Policy Violation Ingestion Controller
 */
class CspReporter
{
    private string $logPath;

    public function __construct(?string $logPath = null)
    {
        $this->logPath = $logPath ?? dirname(__DIR__, 2) . '/storage/logs/csp_violations.log';
    }

    private const ALLOWED_REPORT_KEYS = [
        'document-uri',
        'referrer',
        'violated-directive',
        'effective-directive',
        'original-policy',
        'disposition',
        'blocked-uri',
        'line-number',
        'column-number',
        'source-file',
        'status-code',
        'script-sample',
    ];

    private const URI_REPORT_KEYS = [
        'document-uri',
        'referrer',
        'blocked-uri',
        'source-file',
    ];

    public function ingest(Request $request): Response
    {
        $contentType = strtolower(trim((string)($request->getHeader('content-type', '') ?? '')));
        $validMime = str_starts_with($contentType, 'application/csp-report')
            || str_starts_with($contentType, 'application/reports+json')
            || str_starts_with($contentType, 'application/json');
        if ($contentType !== '' && !$validMime) {
            return Response::error('Unsupported Media Type.', [], 415, [], $request->getTraceId());
        }

        $raw = substr($request->getRawBody(), 0, 8192);
        if (trim($raw) === '') {
            return Response::noContent();
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return Response::noContent();
        }

        $rawReport = is_array($decoded['csp-report'] ?? null) ? $decoded['csp-report'] : $decoded;
        $sanitizedReport = [];
        foreach (self::ALLOWED_REPORT_KEYS as $key) {
            if (!array_key_exists($key, $rawReport)) {
                continue;
            }
            $val = $rawReport[$key];
            if (is_int($val) || is_float($val)) {
                $sanitizedReport[$key] = $val;
                continue;
            }
            if (!is_string($val)) {
                continue;
            }
            $clean = substr(preg_replace('/[\x00-\x1F\x7F]+/', ' ', $val) ?? $val, 0, 512);
            if (in_array($key, self::URI_REPORT_KEYS, true)) {
                $clean = preg_replace('/[?#].*$/', '', $clean) ?? $clean;
            }
            if (class_exists(\Nexus\Core\ErrorHandler::class)) {
                $clean = \Nexus\Core\ErrorHandler::redactSensitiveData($clean);
            }
            if (class_exists(\Nexus\Security\DataMasker::class)) {
                $clean = \Nexus\Security\DataMasker::maskEmailsInText($clean);
            }
            $sanitizedReport[$key] = $clean;
        }

        if (empty($sanitizedReport)) {
            return Response::noContent();
        }

        $entry = [
            'timestamp' => gmdate('Y-m-d H:i:s'),
            'ip' => $request->getClientIp(),
            'report' => $sanitizedReport,
        ];

        $dir = dirname($this->logPath);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        if (is_link($this->logPath)) {
            return Response::noContent();
        }

        // Rotate/truncate log when exceeding 2 MiB to prevent disk exhaustion
        if (is_file($this->logPath) && @filesize($this->logPath) > 2097152) {
            @rename($this->logPath, $this->logPath . '.1');
        }

        @file_put_contents($this->logPath, json_encode($entry, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
        @chmod($this->logPath, 0600);

        return Response::noContent();
    }
}


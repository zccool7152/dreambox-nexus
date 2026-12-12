<?php
declare(strict_types=1);

namespace Nexus\Core;

/**
 * Zero-Dependency Native OpenAPI 3.0.3 Specification Inspector
 *
 * Extracts structured endpoint operations, HTTP methods, security requirements,
 * status codes, and domain categories directly from docs/openapi.yaml without
 * requiring any external YAML parser packages.
 */
class OpenApiInspector
{
    private const HTTP_METHODS = ['get', 'post', 'put', 'delete', 'patch'];

    private const SAFE_LIVE_ENDPOINTS = [
        'GET /health' => [
            'url' => '/health/?format=json',
            'needs_csrf' => false,
            'sample_body' => null,
        ],
        'GET /health/ready' => [
            'url' => '/health/ready/',
            'needs_csrf' => false,
            'sample_body' => null,
        ],
        'GET /api/v1/security/csrf-token' => [
            'url' => '/api/v1/security/csrf-token',
            'needs_csrf' => false,
            'sample_body' => null,
        ],
        'POST /api/v1/sandbox/inspect' => [
            'url' => '/api/v1/sandbox/inspect/',
            'needs_csrf' => true,
            'sample_body' => [
                'mode' => 'compliance_redaction',
                'payload' => 'Card: 4111222233334444 | SSN: 000-12-3456 | Lead: architect@example.com',
            ],
        ],
    ];

    /**
     * Parse raw OpenAPI 3.0.3 YAML content into structured explorer metadata.
     *
     * @return array{
     *   version: string,
     *   title: string,
     *   size_kb: float,
     *   total_operations: int,
     *   method_counts: array<string, int>,
     *   categories: array<string, int>,
     *   operations: array<int, array<string, mixed>>
     * }
     */
    public static function parse(string $yaml): array
    {
        $lines = preg_split('/\r\n|\r|\n/', $yaml) ?: [];
        $version = '3.0.3';
        $title = 'Dreambox Nexus API Contract';

        $inInfo = false;
        $inPaths = false;
        $currentPath = null;
        $currentOp = null;
        $subSection = null;
        $operations = [];

        $flushOperation = static function () use (&$currentOp, &$operations): void {
            if ($currentOp !== null) {
                $operations[] = self::finalizeOperation($currentOp);
                $currentOp = null;
            }
        };

        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            $indent = strlen($line) - strlen(ltrim($line, ' '));

            if ($indent === 0) {
                $flushOperation();
                $inInfo = false;
                $inPaths = false;
                $currentPath = null;
                $subSection = null;

                if (preg_match('/^openapi:\s*[\'"]?([^\'"]+)[\'"]?$/', $trimmed, $m)) {
                    $version = trim($m[1]);
                } elseif ($trimmed === 'info:') {
                    $inInfo = true;
                } elseif ($trimmed === 'paths:') {
                    $inPaths = true;
                }
                continue;
            }

            if ($inInfo && $indent === 2 && preg_match('/^title:\s*[\'"]?(.+?)[\'"]?$/', $trimmed, $m)) {
                $title = trim($m[1]);
                continue;
            }

            if (!$inPaths) {
                continue;
            }

            // Path declaration at 2-space indent: e.g. "  /api/v1/inquiries:"
            if ($indent === 2 && preg_match('/^(\/[^:]+):\s*$/', $trimmed, $m)) {
                $flushOperation();
                $currentPath = trim($m[1]);
                $subSection = null;
                continue;
            }

            if ($currentPath === null) {
                continue;
            }

            // HTTP method declaration at 4-space indent: e.g. "    post:"
            if ($indent === 4 && preg_match('/^([a-z]+):\s*$/', $trimmed, $m)) {
                $methodLower = strtolower($m[1]);
                $flushOperation();
                $subSection = null;
                if (in_array($methodLower, self::HTTP_METHODS, true)) {
                    $currentOp = [
                        'method' => strtoupper($methodLower),
                        'path' => $currentPath,
                        'summary' => '',
                        'description' => '',
                        'security' => [],
                        'responses' => [],
                        'has_body' => false,
                    ];
                }
                continue;
            }

            if ($currentOp === null) {
                continue;
            }

            if ($indent === 6) {
                $subSection = null;
                if (preg_match('/^summary:\s*(.+)$/', $trimmed, $m)) {
                    $currentOp['summary'] = trim($m[1], " \t\"'");
                } elseif (preg_match('/^description:\s*(.+)$/', $trimmed, $m)) {
                    $currentOp['description'] = trim($m[1], " \t\"'");
                } elseif ($trimmed === 'security:') {
                    $subSection = 'security';
                } elseif ($trimmed === 'responses:') {
                    $subSection = 'responses';
                } elseif (str_starts_with($trimmed, 'requestBody:')) {
                    $currentOp['has_body'] = true;
                }
                continue;
            }

            if ($subSection === 'security' && $indent >= 8) {
                if (preg_match('/^-\s*([A-Za-z0-9_]+)\s*:/', $trimmed, $m)) {
                    $currentOp['security'][] = $m[1];
                } elseif (preg_match('/^([A-Za-z0-9_]+)\s*:\s*\[/', $trimmed, $m)) {
                    $currentOp['security'][] = $m[1];
                }
                continue;
            }

            if ($subSection === 'responses' && $indent === 8) {
                if (preg_match('/^[\'"]?([1-5][0-9]{2})[\'"]?:\s*$/', $trimmed, $m)) {
                    $currentOp['responses'][] = $m[1];
                }
            }
        }

        $flushOperation();

        $methodCounts = ['GET' => 0, 'POST' => 0, 'PUT' => 0, 'DELETE' => 0];
        $categories = [];
        foreach ($operations as $op) {
            $m = (string)$op['method'];
            $methodCounts[$m] = ($methodCounts[$m] ?? 0) + 1;
            $cat = (string)$op['category'];
            $categories[$cat] = ($categories[$cat] ?? 0) + 1;
        }

        return [
            'version' => $version,
            'title' => $title,
            'size_kb' => round(strlen($yaml) / 1024, 1),
            'total_operations' => count($operations),
            'method_counts' => $methodCounts,
            'categories' => $categories,
            'operations' => $operations,
        ];
    }

    /**
     * @param array<string, mixed> $op
     * @return array<string, mixed>
     */
    private static function finalizeOperation(array $op): array
    {
        $path = (string)$op['path'];
        $method = (string)$op['method'];
        $key = $method . ' ' . $path;

        $op['security'] = array_values(array_unique((array)$op['security']));
        $op['responses'] = array_values(array_unique((array)$op['responses']));
        $op['category'] = self::classifyCategory($path);
        $op['id_slug'] = strtolower($method . '-' . preg_replace('/[^a-zA-Z0-9]+/', '-', trim($path, '/')));

        if (isset(self::SAFE_LIVE_ENDPOINTS[$key])) {
            $op['live_try'] = self::SAFE_LIVE_ENDPOINTS[$key];
        } else {
            $op['live_try'] = null;
        }

        return $op;
    }

    private static function classifyCategory(string $path): string
    {
        if (str_starts_with($path, '/health') || $path === '/ui') {
            return 'Health & Gateway';
        }
        if (str_contains($path, '/sandbox') || str_contains($path, '/security/')) {
            return 'Security & Sandbox';
        }
        if (str_contains($path, '/inquiries')) {
            return 'Executive Briefing Vault';
        }
        if (str_contains($path, '/auth/')) {
            return 'CIA Auth & 2FA';
        }
        if (str_contains($path, '/account')) {
            return 'Account & Profile';
        }
        if (str_contains($path, '/gdpr') || $path === '/compliance') {
            return 'Compliance & GDPR';
        }
        if (str_starts_with($path, '/mail') || str_contains($path, '/mail/')) {
            return 'Webmail & Reader Jail';
        }
        if (str_contains($path, '/monitor') || str_contains($path, '/admin')) {
            return 'Admin & SecOps';
        }
        return 'Platform Core';
    }
}

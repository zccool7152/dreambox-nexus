<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use Nexus\Panel\AuditLedger;

/**
 * Allowlisted Typed JSON-RPC 2.0 Action Registry for Tier 2 `panel-agent`
 *
 * Zero raw shell execution; every call (allowed, unknown, or schema-rejected)
 * appends an immutable Tier 2 entry to AuditLedger.
 */
class ActionRegistry
{
    /** @var array<string, array{schema: array<string, array<string, mixed>>, handler: callable, admin_only: bool}> */
    private array $actions = [];
    private ?AuditLedger $audit;

    public function __construct(?AuditLedger $audit = null)
    {
        $this->audit = $audit;
        $this->registerBuiltins();
    }

    /**
     * @param array<string, array<string, mixed>> $schema
     */
    public function register(string $method, array $schema, callable $handler, bool $adminOnly = false): void
    {
        $this->actions[$method] = [
            'schema' => $schema,
            'handler' => $handler,
            'admin_only' => $adminOnly,
        ];
    }

    /**
     * @return list<string>
     */
    public function getActionNames(): array
    {
        return array_keys($this->actions);
    }

    /**
     * Dispatch a validated JSON-RPC 2.0 request with kernel-verified peer credentials.
     *
     * @param array<string, mixed> $rpcRequest
     * @param array{pid: int, uid: int, gid: int} $peerCred
     * @return array<string, mixed>
     */
    public function dispatch(array $rpcRequest, array $peerCred): array
    {
        $id = $rpcRequest['id'] ?? null;
        $meta = is_array($rpcRequest['meta'] ?? null) ? $rpcRequest['meta'] : [];
        $actor = trim((string)($meta['actor'] ?? ('uid:' . $peerCred['uid'])));
        if ($actor === '') {
            $actor = 'uid:' . $peerCred['uid'];
        }
        $traceId = trim((string)($meta['trace_id'] ?? ''));

        if (($rpcRequest['jsonrpc'] ?? '') !== '2.0' || !isset($rpcRequest['method']) || !is_string($rpcRequest['method']) || trim($rpcRequest['method']) === '') {
            return $this->errorResponse($id, -32600, 'Invalid JSON-RPC 2.0 request.');
        }

        $method = trim($rpcRequest['method']);
        $params = $rpcRequest['params'] ?? [];
        if (!is_array($params)) {
            return $this->errorResponse($id, -32602, 'Parameters must be an object/array.');
        }

        if (!isset($this->actions[$method])) {
            $this->recordAudit($actor, 'broker.method_denied', "broker:{$method}", ['method' => $method], 'n/a', -32601, $traceId, $peerCred);
            return $this->errorResponse($id, -32601, "Unknown or disallowed broker method '{$method}'.");
        }

        $def = $this->actions[$method];
        if (!empty($def['admin_only']) && isset($meta['context_role']) && strtolower((string)$meta['context_role']) !== 'admin') {
            $this->recordAudit(
                $actor,
                "broker.{$method}.admin_denied",
                "broker:{$method}",
                ['context_role' => (string)$meta['context_role']],
                'n/a',
                403,
                $traceId,
                $peerCred
            );
            return $this->errorResponse($id, -32003, "Forbidden: admin-only broker action '{$method}' denied.");
        }

        $validation = SchemaValidator::validate($params, $def['schema']);
        if (!$validation['valid']) {
            $this->recordAudit(
                $actor,
                "broker.{$method}.invalid",
                "broker:{$method}",
                ['errors' => $validation['errors']],
                'fail',
                -32602,
                $traceId,
                $peerCred
            );
            return $this->errorResponse($id, -32602, 'Invalid parameters.', ['errors' => $validation['errors']]);
        }

        try {
            $result = ($def['handler'])($validation['sanitized'], $peerCred, $actor, $traceId);
            if (!is_array($result)) {
                $result = ['value' => $result];
            }

            $syntaxCheck = (string)($result['syntax_check'] ?? 'n/a');
            if (!in_array($syntaxCheck, AuditLedger::VALID_SYNTAX_CHECKS, true)) {
                $syntaxCheck = 'n/a';
            }
            $exitCode = (int)($result['exit_code'] ?? 0);
            $target = (string)($result['target'] ?? "broker:{$method}");

            $safeDiff = self::redactAuditParams($validation['sanitized']);
            if (isset($result['diff_hash']) && is_string($result['diff_hash']) && $result['diff_hash'] !== '') {
                $safeDiff['diff_hash'] = $result['diff_hash'];
            }
            $this->recordAudit($actor, "broker.{$method}", $target, $safeDiff, $syntaxCheck, $exitCode, $traceId, $peerCred);

            return [
                'jsonrpc' => '2.0',
                'id' => $id,
                'result' => $result,
            ];
        } catch (\Throwable $e) {
            $safeDiff = self::redactAuditParams($validation['sanitized']);
            $this->recordAudit($actor, "broker.{$method}.error", "broker:{$method}", $safeDiff, 'n/a', -32000, $traceId, $peerCred);
            return $this->errorResponse($id, -32000, $e->getMessage());
        }
    }

    private function registerBuiltins(): void
    {
        $this->register('broker.ping', [], function (): array {
            return [
                'status' => 'ok',
                'daemon' => 'panel-agent',
                'version' => '0.2.0-alpha',
                'pid' => getmypid(),
                'euid' => function_exists('posix_geteuid') ? posix_geteuid() : -1,
                'actions' => $this->getActionNames(),
            ];
        }, false);

        $this->register('broker.list_actions', [], function (): array {
            $list = [];
            foreach ($this->actions as $name => $def) {
                $list[] = [
                    'method' => $name,
                    'admin_only' => $def['admin_only'],
                    'params' => array_keys($def['schema']),
                ];
            }
            return ['actions' => $list];
        }, false);
    }

    /**
     * Recursively redact sensitive parameters (private keys, tokens, passwords) before audit logging.
     *
     * @param array<mixed> $params
     * @return array<mixed>
     */
    private static function redactAuditParams(array $params): array
    {
        $out = [];
        foreach ($params as $k => $v) {
            if (is_string($k) && preg_match('/(key_pem|private_key|password|secret|token|mail_spec_b64)/i', $k) === 1) {
                $out[$k] = '[REDACTED]';
            } elseif (is_array($v)) {
                $out[$k] = self::redactAuditParams($v);
            } else {
                $out[$k] = $v;
            }
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $diff
     * @param array{pid: int, uid: int, gid: int} $peerCred
     */
    private function recordAudit(
        string $actor,
        string $action,
        string $target,
        array $diff,
        string $syntaxCheck,
        int $exitCode,
        string $traceId,
        array $peerCred
    ): void {
        if ($this->audit === null) {
            return;
        }
        try {
            $meta = [
                'peer_uid' => $peerCred['uid'],
                'peer_gid' => $peerCred['gid'],
                'peer_pid' => $peerCred['pid'],
            ];
            if (isset($diff['diff_hash']) && is_string($diff['diff_hash']) && $diff['diff_hash'] !== '') {
                $meta['config_diff_hash'] = $diff['diff_hash'];
            }
            $this->audit->record([
                'actor' => $actor,
                'action' => $action,
                'target' => $target,
                'diff' => $diff,
                'syntax_check' => $syntaxCheck,
                'exit_code' => $exitCode,
                'trace_id' => $traceId,
                'tier' => 2,
                'metadata' => $meta,
            ]);
        } catch (\Throwable) {
            // Do not crash broker daemon on transient audit sink issues
        }
    }

    /**
     * @param array<string, mixed>|null $data
     * @return array<string, mixed>
     */
    private function errorResponse(mixed $id, int $code, string $message, ?array $data = null): array
    {
        $err = ['code' => $code, 'message' => $message];
        if ($data !== null) {
            $err['data'] = $data;
        }
        return [
            'jsonrpc' => '2.0',
            'id' => $id,
            'error' => $err,
        ];
    }
}

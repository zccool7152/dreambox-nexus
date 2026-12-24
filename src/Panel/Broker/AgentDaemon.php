<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use Nexus\Panel\AuditLedger;
use RuntimeException;

/**
 * Tier 2 `panel-agent` Unix Socket JSON-RPC 2.0 Daemon
 *
 * Binds exclusively to an AF_UNIX stream socket (0660 root:panel-sys), verifies
 * kernel SCM_CREDENTIALS on every connection, rejects oversized or malformed
 * frames, and dispatches strictly through ActionRegistry.
 */
class AgentDaemon
{
    public const MAX_FRAME_BYTES = 65536;

    private string $socketPath;
    private PeerVerifier $verifier;
    private ActionRegistry $registry;
    private ?AuditLedger $audit;
    private ?string $socketGroup;
    private mixed $serverSocket = null;
    private bool $stopping = false;

    public function __construct(
        string $socketPath,
        PeerVerifier $verifier,
        ActionRegistry $registry,
        ?AuditLedger $audit = null,
        ?string $socketGroup = 'panel-sys'
    ) {
        $this->socketPath = $socketPath;
        $this->verifier = $verifier;
        $this->registry = $registry;
        $this->audit = $audit;
        $this->socketGroup = $socketGroup;
    }

    public function getSocketPath(): string
    {
        return $this->socketPath;
    }

    public function bind(): void
    {
        if (!extension_loaded('sockets')) {
            throw new RuntimeException('PHP ext-sockets extension is required for panel-agent.');
        }

        $dir = dirname($this->socketPath);
        if (!is_dir($dir)) {
            if (!@mkdir($dir, 0750, true) && !is_dir($dir)) {
                throw new RuntimeException("Failed to create socket runtime directory: {$dir}");
            }
            @chmod($dir, 0750);
            if ($this->socketGroup !== null && $this->isRoot()) {
                @chgrp($dir, $this->socketGroup);
            }
        }

        if (file_exists($this->socketPath)) {
            if (@filetype($this->socketPath) !== 'socket') {
                throw new RuntimeException("Refusing to overwrite non-socket file at {$this->socketPath}.");
            }
            @unlink($this->socketPath);
        }

        $sock = @socket_create(AF_UNIX, SOCK_STREAM, 0);
        if ($sock === false) {
            throw new RuntimeException('socket_create(AF_UNIX) failed: ' . socket_strerror(socket_last_error()));
        }

        $oldUmask = umask(0007);
        try {
            $bound = @socket_bind($sock, $this->socketPath);
        } finally {
            umask($oldUmask);
        }

        if ($bound === false) {
            $err = socket_strerror(socket_last_error($sock));
            socket_close($sock);
            throw new RuntimeException("socket_bind({$this->socketPath}) failed: {$err}");
        }

        @chmod($this->socketPath, 0660);
        if ($this->socketGroup !== null && $this->isRoot()) {
            @chgrp($this->socketPath, $this->socketGroup);
        }

        if (@socket_listen($sock, 32) === false) {
            $err = socket_strerror(socket_last_error($sock));
            socket_close($sock);
            @unlink($this->socketPath);
            throw new RuntimeException("socket_listen failed: {$err}");
        }

        $this->serverSocket = $sock;
    }

    /**
     * Accept and process a single JSON-RPC 2.0 connection.
     *
     * @return bool True if a connection was handled, false on select timeout.
     */
    public function handleOneConnection(int $acceptTimeoutSec = 5): bool
    {
        if ($this->serverSocket === null) {
            throw new RuntimeException('AgentDaemon socket is not bound.');
        }

        $read = [$this->serverSocket];
        $write = null;
        $except = null;
        $ready = @socket_select($read, $write, $except, $acceptTimeoutSec);
        if ($ready === false || $ready === 0) {
            return false;
        }

        $client = @socket_accept($this->serverSocket);
        if ($client === false) {
            return false;
        }

        try {
            $solSocket = defined('SOL_SOCKET') ? SOL_SOCKET : 1;
            $soPasscred = defined('SO_PASSCRED') ? SO_PASSCRED : 16;
            $scmCreds = defined('SCM_CREDENTIALS') ? SCM_CREDENTIALS : 2;

            @socket_set_option($client, $solSocket, $soPasscred, 1);
            @socket_set_option($client, $solSocket, SO_RCVTIMEO, ['sec' => 5, 'usec' => 0]);
            @socket_set_option($client, $solSocket, SO_SNDTIMEO, ['sec' => 5, 'usec' => 0]);

            $msg = [
                'name' => [],
                'buffer_size' => 4096,
                'controllen' => socket_cmsg_space($solSocket, $scmCreds, 1),
            ];
            $bytes = @socket_recvmsg($client, $msg, 0);
            if ($bytes === false || $bytes === 0) {
                return true;
            }

            $peerCred = $this->verifier->extractCredentials(is_array($msg['control'] ?? null) ? $msg['control'] : []);
            $auth = $this->verifier->verify($peerCred);
            if (!$auth['authorized']) {
                $this->recordPeerDenied($auth);
                $this->writeJson($client, [
                    'jsonrpc' => '2.0',
                    'id' => null,
                    'error' => ['code' => -32001, 'message' => 'Unauthorized peer: ' . $auth['reason']],
                ]);
                return true;
            }

            $buffer = (string)($msg['iov'][0] ?? '');
            while (!str_contains($buffer, "\n") && strlen($buffer) <= self::MAX_FRAME_BYTES) {
                $chunk = @socket_read($client, 4096, PHP_BINARY_READ);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $buffer .= $chunk;
            }

            if (strlen($buffer) > self::MAX_FRAME_BYTES) {
                $this->writeJson($client, [
                    'jsonrpc' => '2.0',
                    'id' => null,
                    'error' => ['code' => -32600, 'message' => 'Request frame exceeds 64 KiB limit.'],
                ]);
                return true;
            }

            $line = trim((string)strtok($buffer, "\n"));
            $decoded = json_decode($line, true);
            if (!is_array($decoded)) {
                $this->writeJson($client, [
                    'jsonrpc' => '2.0',
                    'id' => null,
                    'error' => ['code' => -32700, 'message' => 'Parse error: invalid JSON payload.'],
                ]);
                return true;
            }

            $response = $this->registry->dispatch($decoded, [
                'pid' => (int)$auth['pid'],
                'uid' => (int)$auth['uid'],
                'gid' => (int)$auth['gid'],
            ]);
            $this->writeJson($client, $response);
            return true;
        } finally {
            @socket_close($client);
        }
    }

    public function serveForever(): void
    {
        if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            $stopHandler = function (): void {
                $this->stopping = true;
            };
            pcntl_signal(SIGTERM, $stopHandler);
            pcntl_signal(SIGINT, $stopHandler);
        }

        $this->bind();
        try {
            while (!$this->stopping) {
                $this->handleOneConnection(1);
            }
        } finally {
            $this->close();
        }
    }

    public function close(): void
    {
        if ($this->serverSocket !== null) {
            @socket_close($this->serverSocket);
            $this->serverSocket = null;
        }
        if (file_exists($this->socketPath) && @filetype($this->socketPath) === 'socket') {
            @unlink($this->socketPath);
        }
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function writeJson(mixed $client, array $payload): void
    {
        $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
        @socket_write($client, $encoded, strlen($encoded));
    }

    /**
     * @param array{authorized: bool, uid: ?int, gid: ?int, pid: ?int, reason: string} $auth
     */
    private function recordPeerDenied(array $auth): void
    {
        if ($this->audit === null) {
            return;
        }
        try {
            $this->audit->record([
                'actor' => $auth['uid'] !== null ? ('uid:' . $auth['uid']) : 'uid:unknown',
                'action' => 'broker.peer.denied',
                'target' => $this->socketPath,
                'diff' => ['reason' => $auth['reason']],
                'syntax_check' => 'n/a',
                'exit_code' => 403,
                'tier' => 2,
                'metadata' => [
                    'peer_uid' => $auth['uid'],
                    'peer_gid' => $auth['gid'],
                    'peer_pid' => $auth['pid'],
                ],
            ]);
        } catch (\Throwable) {
            // Preserve daemon liveness
        }
    }

    private function isRoot(): bool
    {
        return function_exists('posix_geteuid') && posix_geteuid() === 0;
    }
}

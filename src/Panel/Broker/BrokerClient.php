<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use RuntimeException;

/**
 * Tier 0 -> Tier 2 Unix Socket JSON-RPC 2.0 Broker Client
 */
class BrokerClient
{
    public const MAX_RESPONSE_BYTES = 65536;

    private string $socketPath;

    public function __construct(string $socketPath = '/run/panel/agent.sock')
    {
        $this->socketPath = $socketPath;
    }

    public function getSocketPath(): string
    {
        return $this->socketPath;
    }

    /**
     * Send a single typed JSON-RPC 2.0 call to `panel-agent`.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function call(
        string $method,
        array $params = [],
        string $actor = 'panel-web',
        string $traceId = '',
        int $timeoutSec = 5
    ): array {
        if (!extension_loaded('sockets')) {
            throw new RuntimeException('PHP ext-sockets extension is required for BrokerClient.');
        }

        if (!file_exists($this->socketPath)) {
            throw new RuntimeException("Broker socket not found: {$this->socketPath}");
        }

        $sock = @socket_create(AF_UNIX, SOCK_STREAM, 0);
        if ($sock === false) {
            throw new RuntimeException('socket_create(AF_UNIX) failed: ' . socket_strerror(socket_last_error()));
        }

        try {
            $solSocket = defined('SOL_SOCKET') ? SOL_SOCKET : 1;
            @socket_set_option($sock, $solSocket, SO_RCVTIMEO, ['sec' => $timeoutSec, 'usec' => 0]);
            @socket_set_option($sock, $solSocket, SO_SNDTIMEO, ['sec' => $timeoutSec, 'usec' => 0]);

            if (@socket_connect($sock, $this->socketPath) === false) {
                throw new RuntimeException('Failed to connect to broker socket: ' . socket_strerror(socket_last_error($sock)));
            }

            $reqId = 'rpc_' . bin2hex(random_bytes(6));
            $payload = json_encode([
                'jsonrpc' => '2.0',
                'id' => $reqId,
                'method' => $method,
                'params' => (object)$params,
                'meta' => [
                    'actor' => $actor,
                    'trace_id' => $traceId,
                ],
            ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";

            $written = @socket_write($sock, $payload, strlen($payload));
            if ($written === false) {
                throw new RuntimeException('Failed writing request to broker socket.');
            }

            $response = '';
            while (!str_contains($response, "\n") && strlen($response) <= self::MAX_RESPONSE_BYTES) {
                $chunk = @socket_read($sock, 4096, PHP_BINARY_READ);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $response .= $chunk;
            }

            $decoded = json_decode(trim($response), true);
            if (!is_array($decoded)) {
                throw new RuntimeException('Invalid JSON-RPC response from broker daemon.');
            }

            if (isset($decoded['error']) && is_array($decoded['error'])) {
                $errCode = (int)($decoded['error']['code'] ?? -32000);
                $errMsg = (string)($decoded['error']['message'] ?? 'Broker error');
                throw new RuntimeException($errMsg, $errCode);
            }

            return is_array($decoded['result'] ?? null) ? $decoded['result'] : [];
        } finally {
            @socket_close($sock);
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function ping(string $actor = 'panel-web', string $traceId = ''): array
    {
        return $this->call('broker.ping', [], $actor, $traceId, 2);
    }
}

<?php
declare(strict_types=1);

namespace Nexus\Mail\Protocol;

use RuntimeException;
use InvalidArgumentException;

/**
 * Lightweight Pure-PHP POP3 Socket Client
 *
 * Implements stream socket connections over SSL or STARTTLS, command handshakes (+OK / -ERR),
 * STAT / LIST / RETR, and RFC 2822 email parsing without external packages.
 */
class Pop3Client
{
    private string $host;
    private int $port;
    private string $encryption;
    private string $username;
    private string $password;
    private float $timeout;
    private bool $allowSelfSigned;
    private ?string $pinnedIp;
    private mixed $socket = null;

    public function __construct(
        string $host,
        int $port = 995,
        string $encryption = 'ssl',
        string $username = '',
        string $password = '',
        float $timeout = 4.0,
        bool $allowSelfSigned = false,
        ?string $pinnedIp = null
    ) {
        $this->host = trim($host);
        $this->port = $port > 0 ? $port : 995;
        $this->encryption = strtolower(trim($encryption));
        $this->username = $username;
        $this->password = $password;
        $this->timeout = $timeout > 0 ? $timeout : 4.0;
        $this->allowSelfSigned = $allowSelfSigned;
        $this->pinnedIp = ($pinnedIp !== null && trim($pinnedIp) !== '') ? trim($pinnedIp, '[] ') : null;
    }

    public function __destruct()
    {
        $this->disconnect();
    }

    public function connect(): void
    {
        if (is_resource($this->socket)) {
            return;
        }

        if ($this->host === '') {
            throw new InvalidArgumentException('POP3 host cannot be empty.');
        }

        $rawTarget = trim($this->pinnedIp ?? $this->host, '[]');
        $connectTarget = str_contains($rawTarget, ':') ? "[{$rawTarget}]" : $rawTarget;
        $remote = ($this->encryption === 'ssl' ? 'ssl://' : 'tcp://') . $connectTarget . ':' . $this->port;
        $context = stream_context_create([
            'ssl' => [
                'verify_peer' => !$this->allowSelfSigned,
                'verify_peer_name' => !$this->allowSelfSigned,
                'allow_self_signed' => $this->allowSelfSigned,
                'peer_name' => trim($this->host, '[]'),
                'SNI_enabled' => true,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client($remote, $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $context);
        if ($sock === false) {
            $this->socket = null;
            throw new RuntimeException('Failed to connect to POP3 server.');
        }
        $this->socket = $sock;

        stream_set_timeout($this->socket, (int)$this->timeout, (int)(($this->timeout - (int)$this->timeout) * 1000000));

        $greeting = $this->readLine();
        if (!str_starts_with($greeting, '+OK')) {
            $this->disconnect();
            throw new RuntimeException('Invalid POP3 server greeting.');
        }

        if (in_array($this->encryption, ['tls', 'starttls'], true)) {
            $this->sendLine('STLS');
            $stlsResp = $this->readLine();
            if (!str_starts_with($stlsResp, '+OK')) {
                $this->disconnect();
                throw new RuntimeException('POP3 STLS command failed: ' . trim($stlsResp));
            }
            $crypto = @stream_socket_enable_crypto(
                $this->socket,
                true,
                STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT
            );
            if (!$crypto) {
                $this->disconnect();
                throw new RuntimeException('POP3 TLS handshake failed after STLS.');
            }
        }

        if ($this->username !== '') {
            $safeUser = str_replace(["\r", "\n", "\0"], '', $this->username);
            $safePass = str_replace(["\r", "\n", "\0"], '', $this->password);
            $this->sendLine("USER {$safeUser}");
            $uResp = $this->readLine();
            if (!str_starts_with($uResp, '+OK')) {
                $this->disconnect();
                throw new RuntimeException('POP3 USER rejected: ' . trim($uResp));
            }

            $this->sendLine("PASS {$safePass}");
            $pResp = $this->readLine();
            if (!str_starts_with($pResp, '+OK')) {
                $this->disconnect();
                throw new RuntimeException('POP3 PASS rejected: ' . trim($pResp));
            }
        }
    }

    public function testConnection(): array
    {
        try {
            $this->connect();
            $this->getStats();
            $this->disconnect();
            return ['success' => true, 'message' => 'POP3 connection and authentication successful.'];
        } catch (\Throwable) {
            $this->disconnect();
            return ['success' => false, 'message' => 'POP3 connection or authentication failed.'];
        }
    }

    public function getStats(): array
    {
        $this->ensureConnected();
        $this->sendLine('STAT');
        $resp = $this->readLine();
        if (!str_starts_with($resp, '+OK')) {
            throw new RuntimeException('POP3 STAT failed: ' . trim($resp));
        }
        $parts = explode(' ', trim($resp));
        return [
            'count' => isset($parts[1]) ? (int)$parts[1] : 0,
            'octets' => isset($parts[2]) ? (int)$parts[2] : 0,
        ];
    }

    /**
     * List message numbers and their octet sizes.
     *
     * @return list<int>
     */
    public function listMessages(): array
    {
        $this->ensureConnected();
        $this->sendLine('LIST');
        $resp = $this->readLine();
        if (!str_starts_with($resp, '+OK')) {
            return [];
        }

        $ids = [];
        while ($this->socket && !feof($this->socket)) {
            $line = trim($this->readLine());
            if ($line === '.') {
                break;
            }
            if ($line !== '') {
                $parts = explode(' ', $line);
                if (isset($parts[0]) && ctype_digit($parts[0])) {
                    $ids[] = (int)$parts[0];
                }
            }
        }

        return $ids;
    }

    /**
     * Retrieve and parse message content by message number.
     */
    public function retrieveMessage(int $msgNum): ?array
    {
        $this->ensureConnected();
        $this->sendLine("RETR {$msgNum}");
        $resp = $this->readLine();
        if (!str_starts_with($resp, '+OK')) {
            return null;
        }

        $lines = [];
        while ($this->socket && !feof($this->socket)) {
            $line = $this->readLine();
            if ($line === false) {
                break;
            }
            $trimmed = rtrim($line, "\r\n");
            if ($trimmed === '.') {
                break;
            }
            // Byte-un하고 un-stuff leading dot
            if (str_starts_with($trimmed, '..')) {
                $trimmed = substr($trimmed, 1);
            }
            $lines[] = $trimmed;
        }

        $rawMime = implode("\r\n", $lines);
        $imapHelper = new ImapClient($this->host);
        return $imapHelper->parseMimeMessage($rawMime, $msgNum);
    }

    public function disconnect(): void
    {
        if (is_resource($this->socket)) {
            try {
                $this->sendLine('QUIT');
            } catch (\Throwable) {}
            @fclose($this->socket);
        }
        $this->socket = null;
    }

    private function ensureConnected(): void
    {
        if ($this->socket === null) {
            $this->connect();
        }
    }

    private function sendLine(string $cmd): void
    {
        if ($this->socket === null) {
            throw new RuntimeException('Socket is not connected.');
        }
        $written = @fwrite($this->socket, $cmd . "\r\n");
        if ($written === false) {
            throw new RuntimeException('Failed to write command to POP3 stream.');
        }
    }

    private function readLine(): string
    {
        if ($this->socket === null) {
            return '';
        }
        $line = fgets($this->socket, 4096);
        return $line !== false ? $line : '';
    }
}

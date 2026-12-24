<?php
declare(strict_types=1);

namespace Nexus\Mail;

use RuntimeException;
use InvalidArgumentException;

/**
 * Hardened Transactional SMTP Mailer
 *
 * Pure-PHP SMTP socket client supporting TLS/STARTTLS, AUTH LOGIN,
 * RFC 5321 dot-stuffing, and strict CRLF header injection defense.
 */
class Mailer
{
    private string $host;
    private int $port;
    private ?string $username;
    private ?string $password;
    private ?string $encryption;
    private string $fromAddress;
    private string $fromName;
    private bool $allowSelfSigned;
    private ?string $pinnedIp;

    public function __construct(
        string $host = '127.0.0.1',
        int $port = 1025,
        ?string $username = null,
        ?string $password = null,
        ?string $encryption = null,
        string $fromAddress = 'nexus@nexus.local',
        string $fromName = 'Dreambox Nexus',
        bool $allowSelfSigned = false,
        ?string $pinnedIp = null
    ) {
        $this->host = $host;
        $this->port = $port;
        $this->username = $username;
        $this->password = $password;
        $this->encryption = $encryption;
        $this->fromAddress = $this->sanitizeHeader($fromAddress);
        if (!$this->isStrictEmail($this->fromAddress)) {
            throw new InvalidArgumentException("Invalid sender email address: '{$this->fromAddress}'");
        }
        $this->fromName = $this->sanitizeDisplayName($fromName);
        $this->allowSelfSigned = $allowSelfSigned;
        $this->pinnedIp = ($pinnedIp !== null && trim($pinnedIp) !== '') ? trim($pinnedIp, '[] ') : null;
    }

    public function send(string $to, string $subject, string $htmlBody, string $textBody = ''): bool
    {
        $safeTo = $this->sanitizeHeader($to);
        $safeSubject = $this->sanitizeHeader($subject);
        $safeHtmlBody = str_replace("\0", '', $htmlBody);
        $safeTextBody = str_replace("\0", '', $textBody);

        if (!$this->isStrictEmail($safeTo)) {
            throw new InvalidArgumentException("Invalid recipient email address: '{$safeTo}'");
        }

        if ($this->host === '' || $this->port <= 0) {
            throw new RuntimeException('SMTP host and port must be configured.');
        }

        $msgDomain = str_contains($this->fromAddress, '@')
            ? substr((string)strrchr($this->fromAddress, '@'), 1)
            : 'nexus.local';
        $encodedFromName = '=?UTF-8?B?' . base64_encode($this->fromName) . '?=';
        $headers = [
            'Date: ' . gmdate('r'),
            'Message-ID: <' . bin2hex(random_bytes(16)) . '@' . $msgDomain . '>',
            'MIME-Version: 1.0',
            "From: {$encodedFromName} <{$this->fromAddress}>",
            "Reply-To: {$this->fromAddress}",
            'X-Mailer: Dreambox Nexus Core',
        ];

        if ($safeTextBody !== '') {
            $boundary = 'nexus_' . bin2hex(random_bytes(12));
            $headers[] = "Content-Type: multipart/alternative; boundary=\"{$boundary}\"";
            $mimeBody = "--{$boundary}\r\n"
                . "Content-Type: text/plain; charset=UTF-8\r\n"
                . "Content-Transfer-Encoding: 8bit\r\n\r\n"
                . $safeTextBody . "\r\n\r\n"
                . "--{$boundary}\r\n"
                . "Content-Type: text/html; charset=UTF-8\r\n"
                . "Content-Transfer-Encoding: 8bit\r\n\r\n"
                . $safeHtmlBody . "\r\n\r\n"
                . "--{$boundary}--";
        } else {
            $headers[] = 'Content-Type: text/html; charset=UTF-8';
            $mimeBody = $safeHtmlBody;
        }

        return $this->sendSmtp($safeTo, $safeSubject, $mimeBody, $headers);
    }

    /**
     * Transmit mail over raw TCP/SMTP with STARTTLS (TLS 1.2/1.3) and AUTH LOGIN support.
     */
    private function sendSmtp(string $to, string $subject, string $htmlBody, array $headers): bool
    {
        $connectTarget = self::formatSocketHost($this->pinnedIp ?? $this->host);
        $remote = ($this->encryption === 'ssl' ? 'ssl://' : 'tcp://') . $connectTarget . ':' . $this->port;
        $sslContext = [
            'verify_peer' => true,
            'verify_peer_name' => true,
            'allow_self_signed' => false,
            'peer_name' => trim($this->host, '[]'),
            'SNI_enabled' => true,
        ];
        if ($this->allowSelfSigned) {
            $sslContext['verify_peer'] = false;
            $sslContext['verify_peer_name'] = false;
            $sslContext['allow_self_signed'] = true;
        }
        $context = stream_context_create(['ssl' => $sslContext]);
        $socket = @stream_socket_client($remote, $errno, $errstr, 4, STREAM_CLIENT_CONNECT, $context);
        if ($socket === false) {
            return false;
        }

        stream_set_timeout($socket, 4);

        try {
            if (!$this->expectSmtpCode($socket, 220)) {
                return false;
            }

            if (!$this->smtpCommand($socket, 'EHLO localhost', 250)) {
                return false;
            }

            $enc = strtolower((string)($this->encryption ?? ''));
            if (in_array($enc, ['tls', 'starttls'], true)) {
                if (!$this->smtpCommand($socket, 'STARTTLS', 220)) {
                    return false;
                }
                $cryptoMethod = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
                if (!@stream_socket_enable_crypto($socket, true, $cryptoMethod)) {
                    return false;
                }
                if (!$this->smtpCommand($socket, 'EHLO localhost', 250)) {
                    return false;
                }
            }

            if ($this->username !== null && $this->username !== '' && strtolower($this->username) !== 'null') {
                if (!in_array($enc, ['ssl', 'tls', 'starttls'], true)) {
                    throw new RuntimeException('SMTP authentication requires TLS or STARTTLS encryption.');
                }
                if ($this->smtpCommand($socket, 'AUTH LOGIN', 334)) {
                    if (!$this->smtpCommand($socket, base64_encode($this->username), 334)) {
                        return false;
                    }
                    if (!$this->smtpCommand($socket, base64_encode((string)$this->password), 235)) {
                        return false;
                    }
                } else {
                    $plainPayload = base64_encode("\0" . $this->username . "\0" . (string)$this->password);
                    if (!$this->smtpCommand($socket, "AUTH PLAIN {$plainPayload}", 235)) {
                        return false;
                    }
                }
            }

            if (!$this->smtpCommand($socket, "MAIL FROM:<{$this->fromAddress}>", 250)) {
                return false;
            }
            if (!$this->smtpCommand($socket, "RCPT TO:<{$to}>", 250)) {
                return false;
            }
            if (!$this->smtpCommand($socket, 'DATA', 354)) {
                return false;
            }

            $allHeaders = array_merge([
                "To: <{$to}>",
                "Subject: {$subject}",
            ], $headers);

            // Dot-stuff body lines per RFC 5321 Section 4.5.2
            $normalizedBody = str_replace(["\r\n", "\r"], "\n", $htmlBody);
            $dotStuffed = preg_replace('/^\./m', '..', $normalizedBody) ?? $normalizedBody;
            $wireBody = str_replace("\n", "\r\n", $dotStuffed);

            $message = implode("\r\n", $allHeaders) . "\r\n\r\n" . $wireBody . "\r\n.";
            if (!$this->smtpCommand($socket, $message, 250)) {
                return false;
            }

            $this->smtpCommand($socket, 'QUIT', 221);
            return true;
        } finally {
            @fclose($socket);
        }
    }

    private function smtpCommand(mixed $socket, string $command, int $expectedCode): bool
    {
        fwrite($socket, $command . "\r\n");
        return $this->expectSmtpCode($socket, $expectedCode);
    }

    private function expectSmtpCode(mixed $socket, int $expectedCode): bool
    {
        $lastLine = '';
        while (($line = fgets($socket, 515)) !== false) {
            $lastLine = $line;
            if (strlen($line) < 4 || $line[3] === ' ') {
                break;
            }
        }
        if ($lastLine === '') {
            return false;
        }
        return (int)substr($lastLine, 0, 3) === $expectedCode;
    }

    /**
     * Send email using a configured external mail account's SMTP credentials.
     *
     * @param array<string, mixed> $account
     * @param string $to
     * @param string $subject
     * @param string $htmlBody
     * @param string $textBody
     * @return bool
     */
    public static function sendViaAccount(
        array $account,
        string $to,
        string $subject,
        string $htmlBody,
        string $textBody = ''
    ): bool {
        $host = (string)($account['smtp_host'] ?? '');
        $port = (int)($account['smtp_port'] ?? 587);
        $enc = (string)($account['smtp_encryption'] ?? 'tls');
        $user = (string)($account['smtp_username'] ?? '');
        $pass = (string)($account['smtp_password'] ?? '');
        $fromEmail = (string)($account['email_address'] ?? '');
        $fromName = (string)($account['from_name'] ?? ($account['name'] ?? 'Dreambox Nexus'));
        $allowSelfSigned = !empty($account['allow_self_signed']);
        $pinnedIp = isset($account['smtp_resolved_ip']) && is_string($account['smtp_resolved_ip'])
            ? $account['smtp_resolved_ip']
            : null;

        $customMailer = new self(
            $host,
            $port,
            $user !== '' ? $user : null,
            $pass !== '' ? $pass : null,
            $enc,
            $fromEmail,
            $fromName,
            $allowSelfSigned,
            $pinnedIp
        );

        return $customMailer->send($to, $subject, $htmlBody, $textBody);
    }

    /**
     * Test SMTP socket connection and authentication handshake for an external account.
     *
     * @param array<string, mixed> $account
     * @return array{success: bool, message: string}
     */
    public static function testSmtpConnection(array $account): array
    {
        $host = (string)($account['smtp_host'] ?? '');
        $port = (int)($account['smtp_port'] ?? 587);
        $enc = strtolower((string)($account['smtp_encryption'] ?? 'tls'));
        $user = (string)($account['smtp_username'] ?? '');
        $pass = (string)($account['smtp_password'] ?? '');
        $allowSelfSigned = !empty($account['allow_self_signed']);

        if ($host === '' || $port <= 0) {
            return ['success' => false, 'message' => 'SMTP host and port must be specified.'];
        }

        if ($user !== '' && !in_array($enc, ['ssl', 'tls', 'starttls'], true)) {
            return ['success' => false, 'message' => 'SMTP authentication requires TLS (STARTTLS) or SSL encryption.'];
        }

        $pinnedIp = isset($account['smtp_resolved_ip']) && is_string($account['smtp_resolved_ip']) && trim($account['smtp_resolved_ip']) !== ''
            ? trim($account['smtp_resolved_ip'], '[] ')
            : null;
        $connectTarget = self::formatSocketHost($pinnedIp ?? $host);
        $remote = ($enc === 'ssl' ? 'ssl://' : 'tcp://') . $connectTarget . ':' . $port;
        $context = stream_context_create([
            'ssl' => [
                'verify_peer' => !$allowSelfSigned,
                'verify_peer_name' => !$allowSelfSigned,
                'allow_self_signed' => $allowSelfSigned,
                'peer_name' => trim($host, '[]'),
                'SNI_enabled' => true,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client($remote, $errno, $errstr, 4, STREAM_CLIENT_CONNECT, $context);
        if ($socket === false) {
            return ['success' => false, 'message' => 'SMTP connection failed.'];
        }

        stream_set_timeout($socket, 4);

        try {
            $lastLine = '';
            while (($line = fgets($socket, 515)) !== false) {
                $lastLine = $line;
                if (strlen($line) < 4 || $line[3] === ' ') {
                    break;
                }
            }
            if ((int)substr($lastLine, 0, 3) !== 220) {
                return ['success' => false, 'message' => 'SMTP server greeting was not accepted.'];
            }

            fwrite($socket, "EHLO localhost\r\n");
            $ehloResp = '';
            while (($line = fgets($socket, 515)) !== false) {
                $ehloResp = $line;
                if (strlen($line) < 4 || $line[3] === ' ') {
                    break;
                }
            }
            if ((int)substr($ehloResp, 0, 3) !== 250) {
                return ['success' => false, 'message' => 'SMTP EHLO handshake failed.'];
            }

            if (in_array($enc, ['tls', 'starttls'], true)) {
                fwrite($socket, "STARTTLS\r\n");
                $stlsResp = fgets($socket, 515);
                if ((int)substr((string)$stlsResp, 0, 3) !== 220) {
                    return ['success' => false, 'message' => 'SMTP STARTTLS negotiation failed.'];
                }
                $crypto = @stream_socket_enable_crypto(
                    $socket,
                    true,
                    STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT
                );
                if (!$crypto) {
                    return ['success' => false, 'message' => 'TLS crypto handshake failed after STARTTLS.'];
                }
                fwrite($socket, "EHLO localhost\r\n");
                while (($line = fgets($socket, 515)) !== false) {
                    if (strlen($line) < 4 || $line[3] === ' ') {
                        break;
                    }
                }
            }

            if ($user !== '') {
                fwrite($socket, "AUTH LOGIN\r\n");
                $authPrompt = fgets($socket, 515);
                if ((int)substr((string)$authPrompt, 0, 3) === 334) {
                    fwrite($socket, base64_encode($user) . "\r\n");
                    $userPrompt = fgets($socket, 515);
                    if ((int)substr((string)$userPrompt, 0, 3) !== 334) {
                        return ['success' => false, 'message' => 'SMTP authentication failed.'];
                    }
                    fwrite($socket, base64_encode($pass) . "\r\n");
                    $passPrompt = fgets($socket, 515);
                    if ((int)substr((string)$passPrompt, 0, 3) !== 235) {
                        return ['success' => false, 'message' => 'SMTP authentication failed.'];
                    }
                } else {
                    $plainPayload = base64_encode("\0" . $user . "\0" . $pass);
                    fwrite($socket, "AUTH PLAIN {$plainPayload}\r\n");
                    $plainPrompt = fgets($socket, 515);
                    if ((int)substr((string)$plainPrompt, 0, 3) !== 235) {
                        return ['success' => false, 'message' => 'SMTP authentication failed.'];
                    }
                }
            }

            fwrite($socket, "QUIT\r\n");
            return ['success' => true, 'message' => 'SMTP connection and authentication successful.'];
        } catch (\Throwable) {
            return ['success' => false, 'message' => 'SMTP connection test failed.'];
        } finally {
            @fclose($socket);
        }
    }

    private static function formatSocketHost(string $host): string
    {
        $clean = trim($host, '[] ');
        return str_contains($clean, ':') ? "[{$clean}]" : $clean;
    }

    private function isStrictEmail(string $email): bool
    {
        if (preg_match('/[<>"\\\\,\s]/', $email)) {
            return false;
        }
        return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
    }

    private function sanitizeDisplayName(string $name): string
    {
        $clean = str_replace(['<', '>', '"', '\\', ',', ';'], '', $this->sanitizeHeader($name));
        return $clean !== '' ? $clean : 'Dreambox Nexus';
    }

    private function sanitizeHeader(string $value): string
    {
        // Strip NUL bytes, encoded CRLF sequences, and all ASCII control characters
        $clean = str_ireplace(['%0a', '%0d', '%00'], '', $value);
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', '', $clean) ?? $clean;
        return trim($clean);
    }
}


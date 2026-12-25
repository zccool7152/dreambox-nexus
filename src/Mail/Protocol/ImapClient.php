<?php
declare(strict_types=1);

namespace Nexus\Mail\Protocol;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Mail\MailScanner;
use RuntimeException;

/**
 * Lightweight Pure-PHP IMAP4rev1 Socket Client
 *
 * Implements stream socket connections over SSL or STARTTLS, command tagging,
 * SEARCH UNSEEN / FETCH BODY.PEEK[], and recursive RFC 2822 multipart MIME parsing
 * without requiring the native ext-imap extension.
 */
class ImapClient
{
    private const MAX_LITERAL_BYTES = 15728640; // 15 MiB

    private string $host;
    private int $port;
    private string $encryption;
    private string $username;
    private string $password;
    private float $timeout;
    private bool $allowSelfSigned;
    private ?string $pinnedIp;
    private mixed $socket = null;
    private int $tagCounter = 0;

    public function __construct(
        string $host,
        int $port = 993,
        string $encryption = 'ssl',
        string $username = '',
        string $password = '',
        float $timeout = 4.0,
        bool $allowSelfSigned = false,
        ?string $pinnedIp = null
    ) {
        $this->host = trim($host);
        $this->port = $port > 0 ? $port : 993;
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

    /**
     * Connect to IMAP server, negotiate TLS if required, and authenticate.
     */
    public function connect(): void
    {
        if (is_resource($this->socket)) {
            return;
        }

        if ($this->host === '') {
            throw new InvalidArgumentException('IMAP host cannot be empty.');
        }

        $sslOptions = [
            'verify_peer' => !$this->allowSelfSigned,
            'verify_peer_name' => !$this->allowSelfSigned,
            'allow_self_signed' => $this->allowSelfSigned,
            'peer_name' => trim($this->host, '[]'),
            'SNI_enabled' => true,
        ];

        $rawTarget = trim($this->pinnedIp ?? $this->host, '[]');
        $connectTarget = str_contains($rawTarget, ':') ? "[{$rawTarget}]" : $rawTarget;
        $remote = ($this->encryption === 'ssl' ? 'ssl://' : 'tcp://') . $connectTarget . ':' . $this->port;
        $context = stream_context_create(['ssl' => $sslOptions]);

        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client($remote, $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $context);
        if ($sock === false) {
            $this->socket = null;
            throw new RuntimeException('Failed to connect to IMAP server.');
        }
        $this->socket = $sock;

        stream_set_timeout($this->socket, (int)$this->timeout, (int)(($this->timeout - (int)$this->timeout) * 1000000));

        $greeting = $this->readLine();
        $isPreauth = (bool)preg_match('/^\*\s+PREAUTH\b/i', $greeting);
        if (!preg_match('/^\*\s+(OK|PREAUTH)\b/i', $greeting)) {
            $this->disconnect();
            throw new RuntimeException('Invalid IMAP server greeting.');
        }

        if (in_array($this->encryption, ['tls', 'starttls'], true)) {
            $tag = $this->nextTag();
            $this->sendLine("{$tag} STARTTLS");
            $resp = $this->readUntilTagged($tag);
            if (!self::isOkStatus($resp['status'])) {
                $this->disconnect();
                throw new RuntimeException('IMAP STARTTLS negotiation failed: ' . $resp['status']);
            }
            $crypto = @stream_socket_enable_crypto(
                $this->socket,
                true,
                STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT
            );
            if (!$crypto) {
                $this->disconnect();
                throw new RuntimeException('IMAP TLS handshake failed after STARTTLS.');
            }
        }

        if (!$isPreauth && $this->username !== '') {
            $tag = $this->nextTag();
            $safeUser = $this->escapeImapString($this->username);
            $safePass = $this->escapeImapString($this->password);
            $this->sendLine("{$tag} LOGIN {$safeUser} {$safePass}");
            $loginResp = $this->readUntilTagged($tag);
            if (!self::isOkStatus($loginResp['status'])) {
                $this->disconnect();
                throw new RuntimeException('IMAP authentication failed: ' . trim($loginResp['status']));
            }
        }
    }

    /**
     * Test connection and credentials without retrieving messages.
     *
     * @return array{success: bool, message: string}
     */
    public function testConnection(): array
    {
        try {
            $this->connect();
            $this->selectMailbox('INBOX');
            $this->disconnect();
            return ['success' => true, 'message' => 'IMAP connection and authentication successful.'];
        } catch (\Throwable) {
            $this->disconnect();
            return ['success' => false, 'message' => 'IMAP connection or authentication failed.'];
        }
    }

    /**
     * Select a mailbox (e.g. INBOX).
     */
    public function selectMailbox(string $mailbox = 'INBOX'): array
    {
        $this->ensureConnected();
        $tag = $this->nextTag();
        $this->sendLine("{$tag} SELECT {$this->escapeImapString($mailbox)}");
        $res = $this->readUntilTagged($tag);
        if (!self::isOkStatus($res['status'])) {
            throw new RuntimeException("IMAP SELECT {$mailbox} failed: " . $res['status']);
        }
        return $res;
    }

    /**
     * Search for message sequence numbers.
     *
     * @param string $criteria E.g. 'UNSEEN' or 'ALL'
     * @return list<int>
     */
    public function search(string $criteria = 'UNSEEN'): array
    {
        $this->ensureConnected();
        $cleanCriteria = preg_replace('/[\r\n\0]+/', '', trim($criteria)) ?: 'UNSEEN';
        $tag = $this->nextTag();
        $this->sendLine("{$tag} SEARCH {$cleanCriteria}");
        $res = $this->readUntilTagged($tag);
        if (!self::isOkStatus($res['status'])) {
            return [];
        }

        $ids = [];
        foreach ($res['lines'] as $line) {
            if (preg_match('/^\*\s+SEARCH(?:\s+(.*))?$/i', $line, $m)) {
                $parts = preg_split('/\s+/', trim((string)($m[1] ?? ''))) ?: [];
                foreach ($parts as $p) {
                    if ($p !== '' && ctype_digit($p)) {
                        $ids[] = (int)$p;
                    }
                }
            }
        }

        return $ids;
    }

    /**
     * Fetch message by sequence number and parse into structured representation.
     *
     * @param int $msgNum
     * @return array<string, mixed>|null
     */
    public function fetchMessage(int $msgNum): ?array
    {
        $this->ensureConnected();
        $tag = $this->nextTag();
        $this->sendLine("{$tag} FETCH {$msgNum} (BODY.PEEK[])");

        $rawMime = '';
        while (is_resource($this->socket) && !feof($this->socket)) {
            $line = fgets($this->socket, 4096);
            if ($line === false) {
                break;
            }

            if ($rawMime === '' && preg_match('/\{(\d+)\}\r?\n?$/', $line, $matches)) {
                $bytesRemaining = (int)$matches[1];
                if ($bytesRemaining > self::MAX_LITERAL_BYTES) {
                    throw new RuntimeException('IMAP message exceeds maximum literal size.');
                }
                while ($bytesRemaining > 0 && is_resource($this->socket) && !feof($this->socket)) {
                    $chunk = fread($this->socket, min(8192, $bytesRemaining));
                    if ($chunk === false || $chunk === '') {
                        $meta = stream_get_meta_data($this->socket);
                        if (!empty($meta['timed_out'])) {
                            throw new RuntimeException('IMAP socket timed out while reading message body.');
                        }
                        break;
                    }
                    $rawMime .= $chunk;
                    $bytesRemaining -= strlen($chunk);
                }
                continue;
            }

            if (str_starts_with($line, $tag . ' ')) {
                break;
            }
        }

        if (trim($rawMime) === '') {
            return null;
        }

        return $this->parseMimeMessage($rawMime, $msgNum);
    }

    /**
     * Fetch FLAGS and Message-ID headers for a batch of sequence numbers without downloading bodies.
     *
     * @param list<int> $seqNums
     * @return array<int, array{is_seen: bool, is_flagged: bool, message_id: string}>
     */
    public function fetchMessageMetadataBatch(array $seqNums): array
    {
        $clean = [];
        foreach ($seqNums as $n) {
            $i = (int)$n;
            if ($i > 0) {
                $clean[$i] = $i;
            }
        }
        if ($clean === []) {
            return [];
        }
        ksort($clean, SORT_NUMERIC);

        $this->ensureConnected();
        $result = [];
        $maxHeaderLiteralBytes = 131072; // 128 KiB safety cap

        foreach (array_chunk(array_values($clean), 50) as $chunk) {
            $tag = $this->nextTag();
            $seqSet = implode(',', $chunk);
            $this->sendLine("{$tag} FETCH {$seqSet} (FLAGS BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])");

            $currentSeq = 0;
            $currentFlags = '';
            $currentHeaders = '';

            while (is_resource($this->socket) && !feof($this->socket)) {
                $line = fgets($this->socket, 4096);
                if ($line === false) {
                    $meta = is_resource($this->socket) ? stream_get_meta_data($this->socket) : [];
                    if (!empty($meta['timed_out'])) {
                        throw new RuntimeException('IMAP socket timed out while fetching metadata batch.');
                    }
                    break;
                }

                if (str_starts_with($line, $tag . ' ')) {
                    if ($currentSeq > 0) {
                        $flags = self::parseFlagsString($currentFlags);
                        $result[$currentSeq] = [
                            'is_seen' => $flags['is_seen'],
                            'is_flagged' => $flags['is_flagged'],
                            'message_id' => self::extractMessageIdFromHeaderBlock($currentHeaders),
                        ];
                    }
                    break;
                }

                if (preg_match('/^\*\s+(\d+)\s+FETCH\s*\((.*)$/i', $line, $m)) {
                    if ($currentSeq > 0) {
                        $flags = self::parseFlagsString($currentFlags);
                        $result[$currentSeq] = [
                            'is_seen' => $flags['is_seen'],
                            'is_flagged' => $flags['is_flagged'],
                            'message_id' => self::extractMessageIdFromHeaderBlock($currentHeaders),
                        ];
                    }
                    $currentSeq = (int)$m[1];
                    $currentFlags = '';
                    $currentHeaders = '';
                    if (preg_match('/FLAGS\s*\(([^)]*)\)/i', $m[2], $fm)) {
                        $currentFlags = $fm[1];
                    }
                } elseif ($currentSeq > 0 && preg_match('/FLAGS\s*\(([^)]*)\)/i', $line, $fm)) {
                    $currentFlags = $fm[1];
                }

                if ($currentSeq > 0 && preg_match('/\{(\d+)\}\r?\n?$/', $line, $lm)) {
                    $bytesRemaining = (int)$lm[1];
                    $headerBuf = '';
                    while ($bytesRemaining > 0 && is_resource($this->socket) && !feof($this->socket)) {
                        $chunkData = fread($this->socket, min(8192, $bytesRemaining));
                        if ($chunkData === false || $chunkData === '') {
                            $meta = stream_get_meta_data($this->socket);
                            if (!empty($meta['timed_out'])) {
                                throw new RuntimeException('IMAP socket timed out while reading header literal.');
                            }
                            break;
                        }
                        if (strlen($headerBuf) < $maxHeaderLiteralBytes) {
                            $remainingCap = $maxHeaderLiteralBytes - strlen($headerBuf);
                            $headerBuf .= substr($chunkData, 0, $remainingCap);
                        }
                        $bytesRemaining -= strlen($chunkData);
                    }
                    $currentHeaders .= $headerBuf;
                }
            }
        }

        return $result;
    }

    /**
     * Extract Message-ID value from a raw RFC 2822 header block (supports folded lines).
     */
    public static function extractMessageIdFromHeaderBlock(string $rawHeaders): string
    {
        $normalized = str_replace(["\r\n", "\r"], "\n", $rawHeaders);
        $headers = self::parseHeaderBlock($normalized);
        return trim((string)($headers['message-id'] ?? ''));
    }

    /**
     * Parse an IMAP FLAGS(...) inner string into normalized boolean flags.
     *
     * @return array{is_seen: bool, is_flagged: bool}
     */
    public static function parseFlagsString(string $flags): array
    {
        return [
            'is_seen' => (bool)preg_match('/\\\\Seen\b/i', $flags),
            'is_flagged' => (bool)preg_match('/\\\\Flagged\b/i', $flags),
        ];
    }

    /**
     * Parse raw RFC 2822 / MIME text into normalized email fields.
     */
    public function parseMimeMessage(string $rawMime, int $msgNum = 0): array
    {
        $rawMime = str_replace(["\r\n", "\r"], "\n", $rawMime);
        $headerBodySplit = explode("\n\n", $rawMime, 2);
        $rawHeaders = $headerBodySplit[0] ?? '';
        $rawBody = $headerBodySplit[1] ?? '';

        $headers = self::parseHeaderBlock($rawHeaders);

        $subject = isset($headers['subject']) ? $this->decodeMimeHeader($headers['subject']) : '(No Subject)';
        $fromRaw = isset($headers['from']) ? $this->decodeMimeHeader($headers['from']) : '';
        $toRaw = isset($headers['to']) ? $this->decodeMimeHeader($headers['to']) : '';
        $messageIdHeader = trim((string)($headers['message-id'] ?? ''));
        $dateRaw = $headers['date'] ?? gmdate('Y-m-d H:i:s');

        [$fromName, $fromAddress] = $this->parseAddressHeader($fromRaw);
        [, $toAddress] = $this->parseAddressHeader($toRaw);

        $contentType = $headers['content-type'] ?? 'text/plain';
        $transferEncoding = strtolower(trim($headers['content-transfer-encoding'] ?? ''));

        $bodyText = '';
        $bodyHtml = '';
        $attachments = [];
        $inlineImages = [];
        $inlineMeta = [];
        $contentIdHeader = trim((string)($headers['content-id'] ?? ''), "<> \t\r\n");

        $this->extractMimeParts($contentType, $transferEncoding, '', $contentIdHeader, $rawBody, $bodyText, $bodyHtml, $attachments, $inlineImages, $inlineMeta);

        $usedCids = [];
        if ($bodyHtml !== '' && !empty($inlineImages)) {
            $bodyHtml = preg_replace_callback('/\bcid:([^"\'\s>]+)/i', static function (array $m) use ($inlineImages, &$usedCids): string {
                $cid = strtolower(trim($m[1], "<> \t\r\n"));
                if (isset($inlineImages[$cid])) {
                    $usedCids[$cid] = true;
                    return $inlineImages[$cid];
                }
                return $m[0];
            }, $bodyHtml) ?? $bodyHtml;
        }

        // Promote unreferenced Content-ID inline images into attachments so Gmail attachments are never dropped
        $prevCount = 0;
        $prevBytes = 0;
        foreach ($attachments as $pa) {
            if (!empty($pa['preview_data_uri'])) {
                $prevCount++;
                $prevBytes += strlen((string)$pa['preview_data_uri']);
            }
        }
        foreach ($inlineMeta as $cid => $meta) {
            if (!empty($usedCids[$cid])) {
                continue;
            }
            $uLen = strlen((string)($meta['preview_data_uri'] ?? ''));
            if ($uLen > 0 && ($prevCount >= 6 || ($prevBytes + $uLen) > 8388608)) {
                unset($meta['preview_data_uri']);
            } elseif ($uLen > 0) {
                $prevCount++;
                $prevBytes += $uLen;
            }
            $attachments[] = $meta;
        }

        if ($bodyHtml === '' && $bodyText !== '') {
            $bodyHtml = nl2br(htmlspecialchars($bodyText, ENT_QUOTES, 'UTF-8'));
        }
        if ($bodyText === '' && $bodyHtml !== '') {
            $bodyText = trim(strip_tags($bodyHtml));
        }

        // Only trust topmost Authentication-Results (never untrusted ARC-Authentication-Results)
        $authHeader = (string)($headers['authentication-results'] ?? '');
        $receivedSpfHeader = (string)($headers['received-spf'] ?? '');
        $authResults = self::parseAuthenticationResults($authHeader, $receivedSpfHeader, $fromAddress);

        $createdAt = gmdate('Y-m-d H:i:s', strtotime($dateRaw) ?: time());
        $dedupSeed = $messageIdHeader !== '' ? $messageIdHeader : ($fromAddress . '|' . $subject . '|' . $createdAt . '|' . $msgNum);

        return [
            'id' => 'msg_ext_' . md5($dedupSeed),
            'message_id' => $messageIdHeader,
            'subject' => $subject,
            'from_name' => $fromName !== '' ? $fromName : $fromAddress,
            'from_address' => $fromAddress,
            'to_address' => $toAddress,
            'body_text' => $bodyText,
            'body_html' => $bodyHtml,
            'attachments' => $attachments,
            'auth_results' => $authResults,
            'created_at' => $createdAt,
            'raw_sequence' => $msgNum,
        ];
    }

    public function disconnect(): void
    {
        if (is_resource($this->socket)) {
            try {
                $tag = $this->nextTag();
                $this->sendLine("{$tag} LOGOUT");
            } catch (\Throwable) {}
            @fclose($this->socket);
        }
        $this->socket = null;
    }

    private function extractMimeParts(
        string $contentType,
        string $transferEncoding,
        string $contentDisposition,
        string $contentId,
        string $body,
        string &$bodyText,
        string &$bodyHtml,
        array &$attachments,
        array &$inlineImages,
        array &$inlineMeta,
        int $depth = 0
    ): void {
        if ($depth > 10) {
            return;
        }

        if (str_contains(strtolower($contentType), 'multipart/')) {
            if (!preg_match('/boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i', $contentType, $m)) {
                return;
            }
            $boundary = trim($m[1] !== '' ? $m[1] : ($m[2] ?? ''));
            if ($boundary === '') {
                return;
            }

            $parts = explode('--' . $boundary, $body);
            foreach ($parts as $part) {
                $cleanPart = ltrim($part, "\n");
                if ($cleanPart === '' || str_starts_with(trim($cleanPart), '--')) {
                    continue;
                }
                $cleanPart = preg_replace('/\n--$/', '', rtrim($cleanPart)) ?? $cleanPart;

                $partSplit = explode("\n\n", $cleanPart, 2);
                $partHead = $partSplit[0] ?? '';
                $partBody = $partSplit[1] ?? '';
                $pHeaders = self::parseHeaderBlock($partHead);

                $pType = $pHeaders['content-type'] ?? 'text/plain';
                $pEnc = strtolower(trim($pHeaders['content-transfer-encoding'] ?? ''));
                $pDisp = $pHeaders['content-disposition'] ?? '';
                $pCid = trim((string)($pHeaders['content-id'] ?? ''), "<> \t\r\n");

                $this->extractMimeParts($pType, $pEnc, $pDisp, $pCid, $partBody, $bodyText, $bodyHtml, $attachments, $inlineImages, $inlineMeta, $depth + 1);
            }
            return;
        }

        $decodedPart = $this->decodeBodyContent($body, $transferEncoding);
        $mimeType = strtolower(trim(explode(';', $contentType)[0]));

        $hasFilename = (bool)preg_match('/(?:filename|name)\s*=\s*(?:"([^"]+)"|([^;\s]+))/i', $contentDisposition . ';' . $contentType, $fm);
        $rawNameEarly = ($fm[1] ?? '') !== '' ? $fm[1] : ($fm[2] ?? '');
        $isExplicitAttachment = str_contains(strtolower($contentDisposition), 'attachment');

        if ($contentId !== '' && str_starts_with($mimeType, 'image/') && !$isExplicitAttachment) {
            if (str_contains($decodedPart, MailScanner::EICAR_SIGNATURE)) {
                $attachments[] = [
                    'name' => $rawNameEarly !== '' ? $this->decodeMimeHeader(trim($rawNameEarly)) : ('cid_' . preg_replace('/[^a-zA-Z0-9._-]/', '_', $contentId) . '.bin'),
                    'size' => strlen($decodedPart),
                    'content_type' => $mimeType,
                    'content' => $decodedPart,
                ];
                return;
            }
            $verifiedRaster = MailScanner::verifyRasterImage($decodedPart, 4194304);
            if ($verifiedRaster !== null) {
                $dataUri = 'data:' . $verifiedRaster['mime'] . ';base64,' . base64_encode($verifiedRaster['bytes']);
                $cidKey = strtolower($contentId);
                $inlineImages[$cidKey] = $dataUri;
                $inlineMeta[$cidKey] = [
                    'name' => $rawNameEarly !== '' ? $this->decodeMimeHeader(trim($rawNameEarly)) : ('image_' . preg_replace('/[^a-zA-Z0-9._-]/', '_', $contentId)),
                    'size' => strlen($decodedPart),
                    'content_type' => $verifiedRaster['mime'],
                    'content' => $decodedPart,
                    'preview_data_uri' => $dataUri,
                ];
                return;
            }
            if ($mimeType === 'image/svg+xml') {
                $attachments[] = [
                    'name' => $rawNameEarly !== '' ? $this->decodeMimeHeader(trim($rawNameEarly)) : 'inline_blocked.svg',
                    'size' => strlen($decodedPart),
                    'content_type' => $mimeType,
                ];
            }
            return;
        }

        $isAttachment = $isExplicitAttachment || $hasFilename;

        if ($isAttachment) {
            $rawName = $rawNameEarly;
            $attName = $rawName !== '' ? $this->decodeMimeHeader(trim($rawName)) : 'attachment_' . bin2hex(random_bytes(3));
            $attRecord = [
                'name' => $attName,
                'size' => strlen($decodedPart),
                'content_type' => $mimeType,
                'content' => $decodedPart,
            ];
            if (
                str_starts_with($mimeType, 'image/')
                && $mimeType !== 'image/svg+xml'
                && !str_contains($decodedPart, MailScanner::EICAR_SIGNATURE)
            ) {
                $existingPreviews = 0;
                $existingPreviewBytes = 0;
                foreach ($attachments as $prevAtt) {
                    if (!empty($prevAtt['preview_data_uri'])) {
                        $existingPreviews++;
                        $existingPreviewBytes += strlen((string)$prevAtt['preview_data_uri']);
                    }
                }
                if ($existingPreviews < 6 && $existingPreviewBytes < 8388608) {
                    $verifiedRaster = MailScanner::verifyRasterImage($decodedPart, 4194304);
                    if ($verifiedRaster !== null) {
                        $uri = 'data:' . $verifiedRaster['mime'] . ';base64,' . base64_encode($verifiedRaster['bytes']);
                        if (($existingPreviewBytes + strlen($uri)) <= 8388608) {
                            $attRecord['preview_data_uri'] = $uri;
                        }
                    }
                }
            }
            $attachments[] = $attRecord;
            return;
        }

        $charset = '';
        if (preg_match('/charset\s*=\s*(?:"([^"]+)"|([^;\s]+))/i', $contentType, $cm)) {
            $charset = trim($cm[1] !== '' ? $cm[1] : ($cm[2] ?? ''));
        }
        $utf8Body = $this->normalizeToUtf8($decodedPart, $charset);

        if (str_contains($mimeType, 'text/html') && $bodyHtml === '') {
            $bodyHtml = $utf8Body;
        } elseif (str_contains($mimeType, 'text/plain') && $bodyText === '') {
            $bodyText = $utf8Body;
        }
    }

    private function normalizeToUtf8(string $text, string $declaredCharset = ''): string
    {
        if ($text === '') {
            return '';
        }
        $charset = strtolower(trim($declaredCharset));
        if ($charset === 'us-ascii' || $charset === 'ascii' || $charset === 'iso-8859-1' || $charset === 'latin1' || $charset === 'latin-1') {
            $charset = 'Windows-1252';
        }
        if ($charset !== '' && $charset !== 'utf-8' && $charset !== 'utf8') {
            $converted = @mb_convert_encoding($text, 'UTF-8', $charset);
            if (is_string($converted) && $converted !== '') {
                return $converted;
            }
            if (function_exists('iconv')) {
                $ic = @iconv($charset, 'UTF-8//IGNORE', $text);
                if (is_string($ic) && $ic !== '') {
                    return $ic;
                }
            }
        }
        if (!mb_check_encoding($text, 'UTF-8')) {
            $converted = @mb_convert_encoding($text, 'UTF-8', 'Windows-1252');
            if (is_string($converted)) {
                return $converted;
            }
        }
        return $text;
    }

    private static function parseHeaderBlock(string $rawHeaders): array
    {
        $unfoldedHeaders = preg_replace('/\n[ \t]+/', ' ', $rawHeaders) ?? $rawHeaders;
        $headers = [];
        foreach (explode("\n", $unfoldedHeaders) as $line) {
            if (str_contains($line, ':')) {
                [$key, $val] = explode(':', $line, 2);
                $lower = strtolower(trim($key));
                // Preserve only the topmost Authentication-Results / Received-SPF added by the receiving MTA
                // so lower forged headers from untrusted senders cannot overwrite verification verdicts.
                if (in_array($lower, ['authentication-results', 'received-spf'], true)) {
                    if (!isset($headers[$lower])) {
                        $headers[$lower] = trim($val);
                    }
                    continue;
                }
                $headers[$lower] = trim($val);
            }
        }
        return $headers;
    }

    /**
     * Extract SPF, DKIM, and DMARC verdicts from an RFC 8601 Authentication-Results header
     * (with authserv-id validation and From-domain alignment enforcement).
     *
     * Never marks sender_verified=true on dmarc=fail or unaligned SPF+DKIM.
     *
     * @return array{spf: string, dkim: string, dmarc: string, authserv_id: string, dkim_aligned: bool, spf_aligned: bool, sender_verified: bool}
     */
    public static function parseAuthenticationResults(
        string $headerVal,
        string $receivedSpfHeader = '',
        string $fromAddress = ''
    ): array {
        $clean = strtolower(trim($headerVal));
        $spf = 'none';
        $dkim = 'none';
        $dmarc = 'none';
        $authservId = '';
        $dkimAligned = false;
        $spfAligned = false;

        $fromDomain = self::extractDomainFromAddress($fromAddress);

        if ($clean !== '') {
            // RFC 8601 requires a valid authserv-id token before the first semicolon
            if (preg_match('/^\s*([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)\s*;(.*)$/s', $clean, $hdrMatch)) {
                $candidateAuthserv = $hdrMatch[1];
                $rest = $hdrMatch[2];

                $trustedListRaw = trim((string)Env::get('MAIL_TRUSTED_AUTHSERV_IDS', ''));
                $authservTrusted = true;
                if ($trustedListRaw !== '') {
                    $allowedIds = array_values(array_filter(array_map(
                        static fn(string $s): string => strtolower(trim($s)),
                        explode(',', $trustedListRaw)
                    )));
                    $authservTrusted = in_array($candidateAuthserv, $allowedIds, true);
                }

                if ($authservTrusted) {
                    $authservId = $candidateAuthserv;
                    if (preg_match('/(?:^|[;\s])spf\s*=\s*([a-z0-9_-]+)/', $rest, $m)) {
                        $spf = $m[1];
                    }
                    if (preg_match_all('/(?:^|[;\s])dkim\s*=\s*([a-z0-9_-]+)/', $rest, $dm)) {
                        if (in_array('pass', $dm[1], true)) {
                            $dkim = 'pass';
                        } elseif (!empty($dm[1][0])) {
                            $dkim = $dm[1][0];
                        }
                    }
                    if (preg_match('/(?:^|[;\s])dmarc\s*=\s*([a-z0-9_-]+)/', $rest, $m)) {
                        $dmarc = $m[1];
                    }

                    // Extract DKIM signing domain (header.d= or header.i=@domain) and check alignment with From:
                    if ($dkim === 'pass' && $fromDomain !== '') {
                        if (preg_match_all('/\bheader\.(?:d|i)\s*=\s*@?([^\s;()]+)/', $rest, $dkimDomMatches)) {
                            foreach ($dkimDomMatches[1] as $rawDom) {
                                $candDom = str_contains($rawDom, '@')
                                    ? self::extractDomainFromAddress($rawDom)
                                    : ltrim(trim($rawDom, '"\'<> '), '@.');
                                if ($candDom !== '' && self::domainsAlign($candDom, $fromDomain)) {
                                    $dkimAligned = true;
                                    break;
                                }
                            }
                        }
                    }

                    // Extract SPF smtp.mailfrom domain and check alignment with From:
                    if ($spf === 'pass' && $fromDomain !== '') {
                        if (preg_match('/\bsmtp\.mailfrom\s*=\s*([^\s;()]+)/', $rest, $spfDomMatch)) {
                            $rawSpf = trim($spfDomMatch[1], '"\'<> ');
                            $candSpfDom = str_contains($rawSpf, '@')
                                ? self::extractDomainFromAddress($rawSpf)
                                : ltrim($rawSpf, '@.');
                            if ($candSpfDom !== '' && self::domainsAlign($candSpfDom, $fromDomain)) {
                                $spfAligned = true;
                            }
                        }
                    }
                }
            }
        }

        if ($spf === 'none' && trim($receivedSpfHeader) !== '') {
            if (preg_match('/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i', $receivedSpfHeader, $sm)) {
                $spf = strtolower($sm[1]);
            }
        }

        // Strict verification: require dmarc=pass, OR (dmarc absent/none AND both SPF+DKIM pass AND align with From:)
        // Never allow verification when dmarc=fail or when SPF/DKIM are unaligned.
        $verified = ($dmarc === 'pass')
            || ($dmarc === 'none' && $spf === 'pass' && $dkim === 'pass' && $dkimAligned && $spfAligned);

        return [
            'spf' => $spf,
            'dkim' => $dkim,
            'dmarc' => $dmarc,
            'authserv_id' => $authservId,
            'dkim_aligned' => $dkimAligned,
            'spf_aligned' => $spfAligned,
            'sender_verified' => $verified,
        ];
    }

    private static function extractDomainFromAddress(string $address): string
    {
        $clean = strtolower(trim($address));
        if (preg_match('/<([^>]+)>/', $clean, $m)) {
            $clean = trim($m[1]);
        }
        $atPos = strrpos($clean, '@');
        return $atPos !== false ? trim(substr($clean, $atPos + 1), " \t\r\n.>") : '';
    }

    private static function domainsAlign(string $candidateDomain, string $fromDomain): bool
    {
        $c = strtolower(trim($candidateDomain, '.'));
        $f = strtolower(trim($fromDomain, '.'));
        if ($c === '' || $f === '') {
            return false;
        }
        return $c === $f || str_ends_with($c, '.' . $f);
    }

    private static function isOkStatus(string $status): bool
    {
        return (bool)preg_match('/^OK\b/i', trim($status));
    }

    private function ensureConnected(): void
    {
        if (!is_resource($this->socket)) {
            $this->connect();
        }
    }

    private function nextTag(): string
    {
        $this->tagCounter++;
        return sprintf('NX%04d', $this->tagCounter);
    }

    private function sendLine(string $cmd): void
    {
        if (!is_resource($this->socket)) {
            throw new RuntimeException('Socket is not connected.');
        }
        $written = @fwrite($this->socket, $cmd . "\r\n");
        if ($written === false) {
            throw new RuntimeException('Failed to write command to IMAP stream.');
        }
    }

    private function readLine(): string
    {
        if (!is_resource($this->socket)) {
            return '';
        }
        $line = fgets($this->socket, 4096);
        if ($line === false) {
            $meta = stream_get_meta_data($this->socket);
            if (!empty($meta['timed_out'])) {
                throw new RuntimeException('IMAP socket read timed out.');
            }
            return '';
        }
        return $line;
    }

    private function readUntilTagged(string $tag): array
    {
        $lines = [];
        $status = '';
        while (is_resource($this->socket) && !feof($this->socket)) {
            $line = $this->readLine();
            if ($line === '') {
                break;
            }
            $lines[] = trim($line);
            if (str_starts_with($line, $tag . ' ')) {
                $status = substr(trim($line), strlen($tag) + 1);
                break;
            }
        }
        return ['status' => $status, 'lines' => $lines];
    }

    private function escapeImapString(string $val): string
    {
        $clean = str_replace(["\r", "\n", "\0"], '', $val);
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $clean) . '"';
    }

    private function decodeMimeHeader(string $header): string
    {
        if (function_exists('mb_decode_mimeheader')) {
            return mb_decode_mimeheader($header);
        }
        if (function_exists('iconv_mime_decode')) {
            return (string)iconv_mime_decode($header, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8');
        }
        return $header;
    }

    private function parseAddressHeader(string $raw): array
    {
        $raw = trim($raw);
        if (preg_match('/^(.*?)\s*<([^>]+)>$/', $raw, $m)) {
            $name = trim(trim($m[1]), '"\'');
            $address = trim($m[2]);
            return [$name, $address];
        }
        return ['', trim($raw, '<>')];
    }

    private function decodeBodyContent(string $body, string $encoding): string
    {
        return match (strtolower(trim($encoding))) {
            'base64' => (string)base64_decode(str_replace(["\r", "\n", ' '], '', $body), true) ?: base64_decode(str_replace(["\r", "\n"], '', $body)),
            'quoted-printable' => quoted_printable_decode($body),
            default => $body,
        };
    }
}

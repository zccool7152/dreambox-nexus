<?php
declare(strict_types=1);

namespace Nexus\Mail;

/**
 * Inbound RFC 5322 Email Parser & Dual-Domain Delivery Pipeline
 *
 * Resolves recipients across:
 *   1. Primary / internal (@nexus.local) / public domain (@example.com) mailboxes
 *   2. Active user aliases (mail_aliases)
 *   3. Domain catch-all routing (mail_domain_settings)
 * Scans payloads via ClamAV/Rspamd/Heuristics and executes user email filters.
 */
class MailIngestService
{
    private MailRepository $mailRepo;
    private MailWorkspaceRepository $workspaceRepo;
    private MailScanner $scanner;

    public function __construct(
        MailRepository $mailRepo,
        MailWorkspaceRepository $workspaceRepo,
        ?MailScanner $scanner = null
    ) {
        $this->mailRepo = $mailRepo;
        $this->workspaceRepo = $workspaceRepo;
        $this->scanner = $scanner ?? new MailScanner();
    }

    /**
     * Resolve recipient email address to a target mailbox using direct match → alias → catch-all.
     *
     * @return array{mailbox: array, matched_by: string, alias: ?array}|null
     */
    public function resolveRecipient(string $recipientAddress): ?array
    {
        $addr = strtolower(trim($recipientAddress));
        if (preg_match('/<([^>]+)>/', $addr, $m)) {
            $addr = strtolower(trim($m[1]));
        }
        if ($addr === '' || !str_contains($addr, '@')) {
            return null;
        }

        // 1. Direct mailbox match (address / internal_address / domain_address)
        $direct = $this->mailRepo->getMailboxByAnyAddress($addr);
        if ($direct !== null) {
            return ['mailbox' => $direct, 'matched_by' => 'direct', 'alias' => null];
        }

        // 2. Active alias match
        $alias = $this->workspaceRepo->findAliasByAddress($addr, true);
        if ($alias !== null) {
            $mb = $this->mailRepo->getMailboxForUser($alias['user_id']);
            if ($mb !== null) {
                return ['mailbox' => $mb, 'matched_by' => 'alias', 'alias' => $alias];
            }
        }

        // 3. Domain catch-all match
        $domain = substr(strrchr($addr, '@') ?: '', 1);
        if ($domain !== '') {
            $ds = $this->workspaceRepo->getDomainSettings($domain);
            if (!empty($ds['catchall_enabled']) && !empty($ds['catchall_user_id'])) {
                $mb = $this->mailRepo->getMailboxForUser((string)$ds['catchall_user_id']);
                if ($mb !== null) {
                    return ['mailbox' => $mb, 'matched_by' => 'catchall', 'alias' => null];
                }
            }
        }

        return null;
    }

    /**
     * Parse raw RFC 5322 email, resolve recipient, scan, evaluate filters, and persist.
     *
     * @return array{delivered: bool, matched_by: ?string, recipient: string, message: ?array, reason: string}
     */
    public function ingestRawMessage(string $rawRfc822, string $envelopeRecipient = ''): array
    {
        $parsed = self::parseRawMessage($rawRfc822);
        $targetAddr = strtolower(trim($envelopeRecipient !== '' ? $envelopeRecipient : $parsed['to_address']));

        $resolved = $this->resolveRecipient($targetAddr);
        if ($resolved === null) {
            return [
                'delivered' => false,
                'matched_by' => null,
                'recipient' => $targetAddr,
                'message' => null,
                'reason' => "No mailbox, alias, or catch-all configured for '{$targetAddr}'.",
            ];
        }

        $mailbox = $resolved['mailbox'];
        $ownerId = (string)$mailbox['user_id'];
        $parsedAttachments = is_array($parsed['attachments'] ?? null) ? $parsed['attachments'] : [];
        $scan = $this->scanner->scan($parsed['subject'], $parsed['body_text'], $parsed['body_html'], $parsedAttachments);
        $isInfected = ($scan['status'] ?? 'clean') === 'infected';

        $safeAttachments = [];
        foreach ($parsedAttachments as $att) {
            if (!is_array($att)) {
                continue;
            }
            unset($att['content']);
            if ($isInfected) {
                unset($att['preview_data_uri']);
            }
            $safeAttachments[] = $att;
        }

        $candidate = [
            'owner_user_id' => $ownerId,
            'mailbox_address' => $mailbox['address'],
            'folder' => $isInfected ? 'trash' : 'inbox',
            'from_name' => $parsed['from_name'],
            'from_address' => $parsed['from_address'],
            'to_address' => $targetAddr !== '' ? $targetAddr : $mailbox['address'],
            'subject' => $parsed['subject'],
            'body_text' => $parsed['body_text'],
            'body_html' => $scan['sanitized_html'],
            'attachments' => $safeAttachments,
            'is_read' => false,
            'is_starred' => false,
            'tags' => [],
            'archived_at' => null,
            'is_external' => true,
            'ext_v' => 4,
            'auth_results' => $parsed['auth_results'],
            'created_at' => $parsed['created_at'],
        ];

        $fx = $this->workspaceRepo->evaluateFilters($ownerId, $candidate);
        if ($fx['folder'] !== null && ($scan['status'] ?? 'clean') !== 'infected') {
            $candidate['folder'] = $fx['folder'];
        }
        if ($fx['archived_at'] !== null) {
            $candidate['archived_at'] = $fx['archived_at'];
        }
        if ($fx['is_read'] !== null) {
            $candidate['is_read'] = $fx['is_read'];
        }
        if ($fx['is_starred'] !== null) {
            $candidate['is_starred'] = $fx['is_starred'];
        }
        if (!empty($fx['tags'])) {
            $candidate['tags'] = array_values(array_unique($fx['tags']));
        }

        $saved = $this->mailRepo->saveMessage($candidate, $scan);

        return [
            'delivered' => true,
            'matched_by' => $resolved['matched_by'],
            'recipient' => $targetAddr,
            'message' => $saved,
            'reason' => "Delivered via {$resolved['matched_by']} to {$mailbox['address']}.",
        ];
    }

    /**
     * Zero-dependency recursive RFC 5322 / MIME parser.
     * Supports nested multipart/mixed -> multipart/related -> multipart/alternative,
     * inline CID images, RFC 2231 filenames, charset normalization, and verified raster previews.
     *
     * @return array<string, mixed>
     */
    public static function parseRawMessage(string $raw): array
    {
        $normalized = str_replace(["\r\n", "\r"], "\n", $raw);
        $parts = explode("\n\n", $normalized, 2);
        $headerBlock = $parts[0] ?? '';
        $bodyRaw = $parts[1] ?? '';

        $headers = self::parseHeaderBlock($headerBlock);

        [$fromName, $fromAddr] = self::splitAddress($headers['from'] ?? 'unknown@sender.invalid');
        [, $toAddr] = self::splitAddress($headers['to'] ?? '');
        $subject = self::decodeMimeHeader($headers['subject'] ?? '(No Subject)');
        $dateRaw = trim($headers['date'] ?? '');
        $ts = $dateRaw !== '' ? strtotime($dateRaw) : false;
        $createdAt = $ts !== false ? gmdate('Y-m-d H:i:s', $ts) : gmdate('Y-m-d H:i:s');

        $contentType = $headers['content-type'] ?? 'text/plain';
        $encoding = strtolower(trim($headers['content-transfer-encoding'] ?? ''));
        $disposition = $headers['content-disposition'] ?? '';
        $contentId = trim((string)($headers['content-id'] ?? ''), "<> \t\r\n");

        $bodyText = '';
        $bodyHtml = '';
        $attachments = [];
        $inlineImages = [];
        $inlineMeta = [];
        $previewCount = 0;
        $previewBytes = 0;

        self::extractMimeParts(
            $contentType,
            $encoding,
            $disposition,
            $contentId,
            $bodyRaw,
            $bodyText,
            $bodyHtml,
            $attachments,
            $inlineImages,
            $inlineMeta,
            $previewCount,
            $previewBytes,
            0
        );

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

        // Promote any Content-ID inline image not referenced in HTML into attachments so nothing is dropped
        foreach ($inlineMeta as $cid => $meta) {
            if (!empty($usedCids[$cid])) {
                continue;
            }
            $uriLen = strlen((string)($meta['preview_data_uri'] ?? ''));
            if ($uriLen > 0 && ($previewCount >= 6 || ($previewBytes + $uriLen) > 8388608)) {
                unset($meta['preview_data_uri']);
            } elseif ($uriLen > 0) {
                $previewCount++;
                $previewBytes += $uriLen;
            }
            $attachments[] = $meta;
        }

        if ($bodyText === '' && $bodyHtml !== '') {
            $bodyText = trim(html_entity_decode(strip_tags($bodyHtml), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
        }

        $authResults = [];
        $authHeaderList = is_array($headers['authentication-results-list'] ?? null)
            ? $headers['authentication-results-list']
            : (isset($headers['authentication-results']) ? [(string)$headers['authentication-results']] : []);
        foreach ($authHeaderList as $authLine) {
            $authLower = strtolower($authLine);
            foreach (['spf', 'dkim', 'dmarc'] as $proto) {
                if (!isset($authResults[$proto]) && preg_match('/\b' . $proto . '=([a-z]+)/', $authLower, $am)) {
                    $authResults[$proto] = $am[1];
                }
            }
        }

        return [
            'from_name' => $fromName,
            'from_address' => strtolower($fromAddr),
            'to_address' => strtolower($toAddr),
            'subject' => $subject,
            'body_text' => $bodyText,
            'body_html' => $bodyHtml,
            'attachments' => $attachments,
            'auth_results' => $authResults,
            'created_at' => $createdAt,
        ];
    }

    private static function parseHeaderBlock(string $rawHeaders): array
    {
        $unfolded = preg_replace('/\n[ \t]+/', ' ', $rawHeaders) ?? $rawHeaders;
        $headers = [];
        $authList = [];
        foreach (explode("\n", $unfolded) as $line) {
            $colon = strpos($line, ':');
            if ($colon === false) continue;
            $key = strtolower(trim(substr($line, 0, $colon)));
            $val = trim(substr($line, $colon + 1));
            if ($key === 'authentication-results') {
                $authList[] = $val;
                if (!isset($headers[$key])) {
                    $headers[$key] = $val;
                }
                continue;
            }
            $headers[$key] = isset($headers[$key]) ? ($headers[$key] . ', ' . $val) : $val;
        }
        $headers['authentication-results-list'] = $authList;
        return $headers;
    }

    private static function extractMimeParts(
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
        int &$previewCount,
        int &$previewBytes,
        int $depth = 0
    ): void {
        if ($depth > 10) {
            return;
        }

        if (stripos($contentType, 'multipart/') !== false && preg_match('/boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i', $contentType, $bm)) {
            $boundary = $bm[1] !== '' ? $bm[1] : ($bm[2] ?? '');
            if ($boundary !== '') {
                $segments = explode('--' . $boundary, $body);
                array_shift($segments); // preamble
                foreach ($segments as $seg) {
                    $seg = ltrim($seg, "\r\n");
                    if ($seg === '' || str_starts_with($seg, '--')) {
                        continue;
                    }
                    $sub = explode("\n\n", $seg, 2);
                    if (count($sub) < 2) {
                        continue;
                    }
                    $pHeaders = self::parseHeaderBlock($sub[0]);
                    $pBody = rtrim($sub[1], "\r\n");
                    $pType = $pHeaders['content-type'] ?? 'text/plain';
                    $pEnc = strtolower(trim($pHeaders['content-transfer-encoding'] ?? ''));
                    $pDisp = $pHeaders['content-disposition'] ?? '';
                    $pCid = trim((string)($pHeaders['content-id'] ?? ''), "<> \t\r\n");

                    self::extractMimeParts(
                        $pType,
                        $pEnc,
                        $pDisp,
                        $pCid,
                        $pBody,
                        $bodyText,
                        $bodyHtml,
                        $attachments,
                        $inlineImages,
                        $inlineMeta,
                        $previewCount,
                        $previewBytes,
                        $depth + 1
                    );
                }
                return;
            }
        }

        $decoded = self::decodeTransfer($body, $transferEncoding);
        $mimeType = strtolower(trim(explode(';', $contentType)[0]));

        // Extract filename early (RFC 2231 filename*= or standard filename=/name=)
        $rawName = '';
        $combinedMeta = $contentDisposition . ';' . $contentType;
        if (preg_match('/(?:filename|name)\*\s*=\s*([^;\s]+)/i', $combinedMeta, $rm)) {
            $rfcVal = trim($rm[1], "\"' ");
            if (preg_match("/^[^']*'[^']*'(.*)$/", $rfcVal, $r2)) {
                $rawName = rawurldecode($r2[1]);
            } else {
                $rawName = rawurldecode($rfcVal);
            }
        } elseif (preg_match('/(?:filename|name)\s*=\s*(?:"([^"]+)"|([^;\s]+))/i', $combinedMeta, $fm)) {
            $rawName = ($fm[1] ?? '') !== '' ? $fm[1] : ($fm[2] ?? '');
        }
        $isExplicitAttachment = str_contains(strtolower($contentDisposition), 'attachment');

        // Inline CID image (only when NOT explicitly marked Content-Disposition: attachment — Gmail attaches Content-ID even on file attachments)
        if ($contentId !== '' && str_starts_with($mimeType, 'image/') && !$isExplicitAttachment) {
            if (str_contains($decoded, MailScanner::EICAR_SIGNATURE)) {
                $attachments[] = [
                    'name' => $rawName !== '' ? self::decodeMimeHeader(trim($rawName)) : ('cid_' . preg_replace('/[^a-zA-Z0-9._-]/', '_', $contentId) . '.bin'),
                    'size' => strlen($decoded),
                    'content_type' => $mimeType,
                    'content' => $decoded,
                ];
                return;
            }
            if ($mimeType === 'image/svg+xml') {
                $attachments[] = [
                    'name' => $rawName !== '' ? self::decodeMimeHeader(trim($rawName)) : 'inline_blocked.svg',
                    'size' => strlen($decoded),
                    'content_type' => $mimeType,
                ];
                return;
            }
            $verified = MailScanner::verifyRasterImage($decoded, 4194304);
            if ($verified !== null) {
                $dataUri = 'data:' . $verified['mime'] . ';base64,' . base64_encode($verified['bytes']);
                $cidKey = strtolower($contentId);
                $inlineImages[$cidKey] = $dataUri;
                $inlineMeta[$cidKey] = [
                    'name' => $rawName !== '' ? self::decodeMimeHeader(trim($rawName)) : ('image_' . preg_replace('/[^a-zA-Z0-9._-]/', '_', $contentId)),
                    'size' => strlen($decoded),
                    'content_type' => $verified['mime'],
                    'content' => $decoded,
                    'preview_data_uri' => $dataUri,
                ];
                return;
            }
            return;
        }

        $isAttachment = $isExplicitAttachment || $rawName !== '';

        if ($isAttachment) {
            $attName = $rawName !== '' ? self::decodeMimeHeader(trim($rawName)) : 'attachment_' . bin2hex(random_bytes(3));
            $attRecord = [
                'name' => $attName,
                'size' => strlen($decoded),
                'content_type' => $mimeType !== '' ? $mimeType : 'application/octet-stream',
                'content' => $decoded,
            ];
            if (
                str_starts_with($mimeType, 'image/')
                && $mimeType !== 'image/svg+xml'
                && !str_contains($decoded, MailScanner::EICAR_SIGNATURE)
                && $previewCount < 6
                && $previewBytes < 8388608
            ) {
                $verified = MailScanner::verifyRasterImage($decoded, 4194304);
                if ($verified !== null) {
                    $uri = 'data:' . $verified['mime'] . ';base64,' . base64_encode($verified['bytes']);
                    if (($previewBytes + strlen($uri)) <= 8388608) {
                        $attRecord['preview_data_uri'] = $uri;
                        $previewCount++;
                        $previewBytes += strlen($uri);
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
        $utf8 = self::normalizeToUtf8($decoded, $charset);

        if (str_contains($mimeType, 'text/html') && $bodyHtml === '') {
            $bodyHtml = trim($utf8);
        } elseif (str_contains($mimeType, 'text/plain') && $bodyText === '') {
            $bodyText = trim($utf8);
        }
    }

    private static function normalizeToUtf8(string $text, string $declaredCharset = ''): string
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

    private static function splitAddress(string $raw): array
    {
        $raw = trim($raw);
        if (preg_match('/^"?([^"<]*)"?\s*<([^>]+)>/', $raw, $m)) {
            return [trim(self::decodeMimeHeader($m[1])), trim($m[2])];
        }
        return ['', trim($raw, "<> \t")];
    }

    private static function decodeMimeHeader(string $val): string
    {
        if (function_exists('mb_decode_mimeheader') && str_contains($val, '=?')) {
            return (string)mb_decode_mimeheader($val);
        }
        return $val;
    }

    private static function decodeTransfer(string $body, string $encoding): string
    {
        return match ($encoding) {
            'base64' => (string)(base64_decode(preg_replace('/\s+/', '', $body) ?? '', true) ?: $body),
            'quoted-printable' => quoted_printable_decode($body),
            default => $body,
        };
    }
}

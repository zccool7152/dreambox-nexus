<?php
declare(strict_types=1);

namespace Nexus\Mail;

/**
 * Inbound RFC 5322 Email Parser & Dual-Domain Delivery Pipeline
 *
 * Resolves recipients across:
 *   1. Primary / internal (@nexus.local) / public domain (@t1md.com) mailboxes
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
        $scan = $this->scanner->scan($parsed['subject'], $parsed['body_text'], $parsed['body_html'], []);

        $candidate = [
            'owner_user_id' => $ownerId,
            'mailbox_address' => $mailbox['address'],
            'folder' => ($scan['status'] ?? 'clean') === 'infected' ? 'trash' : 'inbox',
            'from_name' => $parsed['from_name'],
            'from_address' => $parsed['from_address'],
            'to_address' => $targetAddr !== '' ? $targetAddr : $mailbox['address'],
            'subject' => $parsed['subject'],
            'body_text' => $parsed['body_text'],
            'body_html' => $scan['sanitized_html'],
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
     * Minimal zero-dependency RFC 5322 parser (handles single-part and multipart MIME).
     *
     * @return array<string, mixed>
     */
    public static function parseRawMessage(string $raw): array
    {
        $normalized = str_replace(["\r\n", "\r"], "\n", $raw);
        $parts = explode("\n\n", $normalized, 2);
        $headerBlock = $parts[0] ?? '';
        $bodyRaw = $parts[1] ?? '';

        // Unfold folded headers
        $headerBlock = preg_replace('/\n[ \t]+/', ' ', $headerBlock) ?? $headerBlock;
        $headers = [];
        foreach (explode("\n", $headerBlock) as $line) {
            $colon = strpos($line, ':');
            if ($colon === false) continue;
            $key = strtolower(trim(substr($line, 0, $colon)));
            $val = trim(substr($line, $colon + 1));
            $headers[$key] = isset($headers[$key]) ? ($headers[$key] . ', ' . $val) : $val;
        }

        [$fromName, $fromAddr] = self::splitAddress($headers['from'] ?? 'unknown@sender.invalid');
        [, $toAddr] = self::splitAddress($headers['to'] ?? '');
        $subject = self::decodeMimeHeader($headers['subject'] ?? '(No Subject)');
        $dateRaw = trim($headers['date'] ?? '');
        $ts = $dateRaw !== '' ? strtotime($dateRaw) : false;
        $createdAt = $ts !== false ? gmdate('Y-m-d H:i:s', $ts) : gmdate('Y-m-d H:i:s');

        $contentType = $headers['content-type'] ?? 'text/plain';
        $encoding = strtolower(trim($headers['content-transfer-encoding'] ?? ''));

        $bodyText = '';
        $bodyHtml = '';

        if (preg_match('/boundary="?([^";]+)"?/i', $contentType, $bm)) {
            $boundary = '--' . $bm[1];
            foreach (explode($boundary, $bodyRaw) as $chunk) {
                $chunk = ltrim($chunk, "\n");
                if ($chunk === '' || str_starts_with($chunk, '--')) continue;
                $sub = explode("\n\n", $chunk, 2);
                if (count($sub) < 2) continue;
                $subHdr = strtolower($sub[0]);
                $subBody = $sub[1];
                $subEnc = '';
                if (preg_match('/content-transfer-encoding:\s*([^\s;\n]+)/i', $subHdr, $em)) {
                    $subEnc = strtolower($em[1]);
                }
                $decoded = self::decodeTransfer($subBody, $subEnc);
                if (str_contains($subHdr, 'text/plain') && $bodyText === '') {
                    $bodyText = trim($decoded);
                } elseif (str_contains($subHdr, 'text/html') && $bodyHtml === '') {
                    $bodyHtml = trim($decoded);
                }
            }
        } else {
            $decoded = self::decodeTransfer($bodyRaw, $encoding);
            if (stripos($contentType, 'text/html') !== false) {
                $bodyHtml = trim($decoded);
                $bodyText = trim(strip_tags($decoded));
            } else {
                $bodyText = trim($decoded);
            }
        }

        if ($bodyText === '' && $bodyHtml !== '') {
            $bodyText = trim(strip_tags($bodyHtml));
        }

        $authResults = [];
        $authHeader = strtolower($headers['authentication-results'] ?? '');
        foreach (['spf', 'dkim', 'dmarc'] as $proto) {
            if (preg_match('/\b' . $proto . '=([a-z]+)/', $authHeader, $am)) {
                $authResults[$proto] = $am[1];
            }
        }

        return [
            'from_name' => $fromName,
            'from_address' => strtolower($fromAddr),
            'to_address' => strtolower($toAddr),
            'subject' => $subject,
            'body_text' => $bodyText,
            'body_html' => $bodyHtml,
            'auth_results' => $authResults,
            'created_at' => $createdAt,
        ];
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

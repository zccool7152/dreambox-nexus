<?php
declare(strict_types=1);

namespace Nexus\Mail;

use Nexus\Core\Env;

/**
 * Nexus Antivirus, Anti-Spam & Heuristic Threat Scanner
 *
 * Combines ClamAV (clamd zINSTREAM socket + clamscan CLI fallback),
 * Rspamd (HTTP /checkv2 + rspamc CLI + heuristic symbol scoring fallback),
 * and strict DOMDocument HTML allowlist sanitization before rendering inside
 * the isolated Ephemeral Reader Jail.
 */
class MailScanner
{
    public const EICAR_SIGNATURE = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

    public const MAX_IMAGE_BYTES = 5242880; // 5 MiB per image
    public const MAX_IMAGE_DIMENSION = 4096;
    public const ALLOWED_RASTER_MIMES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
    public const SAFE_PLACEHOLDER_PNG_DATA_URI = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';

    private const DANGEROUS_EXTENSIONS = [
        'exe', 'bat', 'cmd', 'scr', 'ps1', 'vbs', 'vbe',
        'hta', 'js', 'jse', 'jar', 'msi', 'dll', 'pif', 'lnk', 'com',
        'svg', 'html', 'htm', 'wsf', 'chm', 'docm', 'xlsm', 'iso',
    ];

    private const ALLOWED_HTML_ELEMENTS = [
        'html', 'body', 'div', 'p', 'br', 'hr', 'span', 'strong', 'b', 'em', 'i', 'u',
        'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'center', 'small', 'sub', 'sup', 's', 'del', 'ins',
        'ul', 'ol', 'li', 'blockquote', 'pre', 'code', 'font', 'header', 'footer', 'section',
        'article', 'main', 'figure', 'figcaption', 'table', 'thead', 'tbody', 'tfoot', 'caption',
        'colgroup', 'col', 'tr', 'th', 'td', 'a', 'img', 'style',
    ];

    private const ALLOWED_ATTRIBUTES = [
        'id', 'role', 'href', 'title', 'alt', 'class', 'style', 'src', 'width', 'height',
        'align', 'valign', 'bgcolor', 'color', 'border', 'cellpadding', 'cellspacing',
        'colspan', 'rowspan', 'dir', 'lang',
        'data-blocked-src', 'data-blocked-inline', 'data-nx-remote-img', 'data-nx-asset-id', 'data-nx-alt', 'data-nx-w', 'data-nx-h',
    ];

    private const ALLOWED_CSS_PROPERTIES = [
        'color', 'background', 'background-color', 'background-position', 'background-repeat', 'background-size',
        'font', 'font-family', 'font-size', 'font-weight', 'font-style', 'font-variant',
        'text-align', 'text-decoration', 'text-transform', 'text-indent', 'vertical-align',
        'line-height', 'letter-spacing', 'word-spacing', 'white-space', 'word-break', 'overflow-wrap',
        'margin', 'margin-top', 'margin-right', 'margin-bottom', 'margin-left',
        'padding', 'padding-top', 'padding-right', 'padding-bottom', 'padding-left',
        'border', 'border-top', 'border-right', 'border-bottom', 'border-left',
        'border-color', 'border-top-color', 'border-right-color', 'border-bottom-color', 'border-left-color',
        'border-style', 'border-top-style', 'border-right-style', 'border-bottom-style', 'border-left-style',
        'border-width', 'border-top-width', 'border-right-width', 'border-bottom-width', 'border-left-width',
        'border-radius', 'border-top-left-radius', 'border-top-right-radius', 'border-bottom-left-radius', 'border-bottom-right-radius',
        'border-collapse', 'border-spacing', 'width', 'max-width', 'min-width', 'height', 'max-height', 'min-height',
        'display', 'float', 'clear', 'overflow', 'overflow-x', 'overflow-y',
        'flex', 'flex-direction', 'flex-wrap', 'justify-content', 'align-items', 'gap',
        'list-style', 'list-style-type', 'table-layout', 'box-sizing', 'box-shadow', 'outline', 'opacity', 'visibility',
    ];

    private string $clamHost;
    private int $clamPort;
    private string $clamSocket;
    private string $rspamdHost;
    private int $rspamdPort;
    private ?string $rspamdPassword;
    private float $spamThreshold;
    private float $rejectThreshold;
    private float $socketTimeout;

    public function __construct(
        ?string $clamHost = null,
        ?int $clamPort = null,
        ?string $clamSocket = null,
        ?string $rspamdHost = null,
        ?int $rspamdPort = null,
        ?string $rspamdPassword = null,
        ?float $spamThreshold = null,
        ?float $rejectThreshold = null,
        ?float $socketTimeout = null
    ) {
        $this->clamHost = trim((string)($clamHost ?? Env::get('CLAMAV_HOST', '127.0.0.1')));
        $this->clamPort = $clamPort ?? (int)Env::get('CLAMAV_PORT', 3310);
        $this->clamSocket = trim((string)($clamSocket ?? Env::get('CLAMAV_SOCKET', '/var/run/clamav/clamd.ctl')));
        $this->rspamdHost = trim((string)($rspamdHost ?? Env::get('RSPAMD_HOST', '127.0.0.1')));
        $this->rspamdPort = $rspamdPort ?? (int)Env::get('RSPAMD_PORT', 11333);

        $rawPassword = $rspamdPassword ?? Env::get('RSPAMD_PASSWORD', null);
        $this->rspamdPassword = is_string($rawPassword) && trim($rawPassword) !== '' ? trim($rawPassword) : null;

        $this->spamThreshold = $spamThreshold ?? (float)Env::get('RSPAMD_SPAM_THRESHOLD', 6.0);
        $this->rejectThreshold = $rejectThreshold ?? (float)Env::get('RSPAMD_REJECT_THRESHOLD', 12.0);

        $hasExplicitEndpoint = ($clamHost !== null || $clamPort !== null || $rspamdHost !== null || $rspamdPort !== null);
        $this->socketTimeout = $socketTimeout ?? ($hasExplicitEndpoint ? 1.5 : 0.35);
    }

    /**
     * Scan email content and attachments via ClamAV, Rspamd, and HTML sanitization heuristics.
     */
    public function scan(
        string $subject,
        string $textBody,
        string $htmlBody = '',
        mixed $attachments = [],
        bool $allowRemoteImages = false,
        array $resolvedAssets = [],
        bool $allowInlineImages = true
    ): array {
        $threats = [];
        $severity = 0; // 0 = clean, 1 = suspicious, 2 = infected
        $normalizedAttachments = self::normalizeAttachments($attachments);

        $combined = $subject . "\n" . $textBody . "\n" . $htmlBody;
        $signals = [
            'eicar' => false,
            'clam_virus' => false,
            'script_tag' => false,
            'active_container' => false,
            'event_handler' => false,
            'malicious_uri' => false,
            'dropper_cmd' => false,
            'dangerous_attachment' => false,
        ];

        // 1. Built-in EICAR Malware Signature Check
        if (str_contains($combined, self::EICAR_SIGNATURE)) {
            $threats[] = 'Malware Signature Detected: EICAR-Standard-Antivirus-Test-File';
            $severity = 2;
            $signals['eicar'] = true;
        }

        // 2. Active Script / Payload Injection Signatures
        if (preg_match('/<script\b/i', $combined)) {
            $threats[] = 'Executable HTML <script> Payload Stripped';
            $severity = max($severity, 2);
            $signals['script_tag'] = true;
        }

        if (preg_match('/<\s*(iframe|frame|frameset|object|embed|applet|base|meta|link)\b/i', $combined)) {
            $threats[] = 'Embedded Active Container Tag Blocked';
            $severity = max($severity, 1);
            $signals['active_container'] = true;
        }

        if (preg_match('/\bon[a-z]+\s*=/i', $combined)) {
            $threats[] = 'Inline DOM Event Handler (onload/onerror/onclick) Stripped';
            $severity = max($severity, 1);
            $signals['event_handler'] = true;
        }

        $decodedForUriCheck = $this->decodeEntitiesIteratively($combined);
        $strippedForUriCheck = preg_replace('/[\x00-\x20]+/', '', $decodedForUriCheck) ?? $decodedForUriCheck;
        if (
            preg_match('/(?:javascript|vbscript)\s*:|data\s*:\s*(?:text\/html|image\/svg\+xml)/i', $decodedForUriCheck)
            || preg_match('/(?:javascript|vbscript):|data:(?:text\/html|image\/svg\+xml)/i', $strippedForUriCheck)
        ) {
            $threats[] = 'Malicious Script/HTML Data URI Neutralized';
            $severity = max($severity, 2);
            $signals['malicious_uri'] = true;
        }

        if (preg_match('/(?:eval\s*\(\s*base64_decode|powershell\s+-e(?:nc|ncodedcommand)?|WScript\.Shell|cmd\.exe\s+\/c)/i', $combined)) {
            $threats[] = 'Obfuscated Shell/Dropper Command Indicator';
            $severity = max($severity, 2);
            $signals['dropper_cmd'] = true;
        }

        // 3. Attachment Extension & Subject Double-Extension Inspection (stdClass-safe)
        foreach ($normalizedAttachments as $att) {
            if (is_object($att)) {
                $att = (array)$att;
            }
            $name = is_array($att) ? (string)($att['name'] ?? '') : (is_scalar($att) ? (string)$att : '');
            $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
            if ($ext !== '' && in_array($ext, self::DANGEROUS_EXTENSIONS, true)) {
                $threats[] = "Hazardous Executable/Script Attachment: {$name}";
                $severity = max($severity, 2);
                $signals['dangerous_attachment'] = true;
            }
        }

        if (preg_match('/\b[a-z0-9._-]+\.(?:exe|scr|bat|ps1|vbs|hta)\b/i', $subject, $subjMatch)) {
            $threats[] = "Suspicious Executable Filename Referenced: {$subjMatch[0]}";
            $severity = max($severity, 1);
        }

        // 4. ClamAV Scan (clamd zINSTREAM socket -> clamdscan/clamscan CLI -> builtin signatures)
        $parts = [];
        foreach ([$textBody, $htmlBody, $combined] as $candidatePart) {
            if ($candidatePart !== '' && !in_array($candidatePart, $parts, true)) {
                $parts[] = $candidatePart;
            }
        }
        if ($htmlBody !== '' && preg_match_all('/data:image\/([a-z0-9.+-]+);base64,([A-Za-z0-9+\/=]+)/i', $htmlBody, $cidMatches, PREG_SET_ORDER)) {
            $inlineIdx = 0;
            foreach ($cidMatches as $cm) {
                if ($inlineIdx >= 25) {
                    break;
                }
                $inlineIdx++;
                if (strtolower($cm[1]) === 'svg+xml') {
                    $threats[] = 'Embedded SVG image blocked from email body';
                    $severity = max($severity, 1);
                    continue;
                }
                $decodedInline = base64_decode($cm[2], true);
                if (!is_string($decodedInline) || $decodedInline === '') {
                    continue;
                }
                if (str_contains($decodedInline, self::EICAR_SIGNATURE)) {
                    $threats[] = 'Malware Signature Detected in Inline Image: EICAR-Standard-Antivirus-Test-File';
                    $severity = 2;
                    $signals['eicar'] = true;
                } elseif (self::verifyRasterImage($decodedInline) === null) {
                    $threats[] = 'Unverified or Oversized Inline Image Neutralized';
                    $severity = max($severity, 1);
                }
                $parts[] = $decodedInline;
            }
        }
        if ($parts === []) {
            $parts = [$combined];
        }

        $clamResult = $this->scanWithClamAv($parts, $normalizedAttachments, $signals['eicar']);
        if (!empty($clamResult['infected'])) {
            $sig = (string)($clamResult['signature'] ?? 'Malware.Generic');
            $threats[] = "ClamAV Signature Match: {$sig}";
            $severity = 2;
            $signals['clam_virus'] = true;
        }

        // 5. Rspamd Anti-Spam / Phishing Scan (/checkv2 HTTP -> rspamc CLI -> heuristic scoring fallback)
        $rspamdResult = $this->scanWithRspamd($subject, $textBody, $htmlBody, $signals);
        $spamScore = (float)($rspamdResult['score'] ?? 0.0);
        $spamAction = strtolower((string)($rspamdResult['action'] ?? 'no action'));

        if ($spamAction === 'reject' || $spamScore >= $this->rejectThreshold) {
            $threats[] = sprintf('Rspamd Rejected Message (Score: %.1f, Action: %s)', $spamScore, $spamAction);
            $severity = max($severity, 2);
        } elseif (
            in_array($spamAction, ['add header', 'rewrite subject', 'greylist', 'soft reject'], true)
            || $spamScore >= $this->spamThreshold
        ) {
            $threats[] = sprintf('Rspamd Spam/Phishing Alert (Score: %.1f, Action: %s)', $spamScore, $spamAction);
            $severity = max($severity, 1);
        }

        $status = match ($severity) {
            2 => 'infected',
            1 => 'suspicious',
            default => 'clean',
        };

        $sourceHtml = trim($htmlBody) !== ''
            ? $htmlBody
            : '<p>' . nl2br(htmlspecialchars($textBody, ENT_QUOTES | ENT_HTML5, 'UTF-8')) . '</p>';

        return [
            'status' => $status,
            'threats' => array_values(array_unique($threats)),
            'scanner' => 'ClamAV + Rspamd + Nexus Heuristic Engine',
            'scanned_at' => gmdate('Y-m-d H:i:s') . ' UTC',
            'sanitized_html' => $this->sanitizeHtml($sourceHtml, $allowRemoteImages, $resolvedAssets, $allowInlineImages),
            'clamav' => $clamResult,
            'rspamd' => $rspamdResult,
            'spam_score' => $spamScore,
            'spam_action' => $spamAction,
        ];
    }

    /**
     * Scan raw message body parts individually (byte-0 aligned) and attachment files
     * through ClamAV clamd zINSTREAM, falling back to clamdscan/clamscan CLI or built-in signatures.
     */
    private function scanWithClamAv(array $parts, array $attachments, bool $hasEicarSignature): array
    {
        $daemonResponded = false;
        foreach ($parts as $part) {
            $instreamResult = $this->clamdInstreamScan((string)$part);
            if ($instreamResult === null) {
                continue;
            }
            $daemonResponded = true;
            if (!empty($instreamResult['infected'])) {
                return $instreamResult;
            }
        }

        if ($daemonResponded) {
            foreach ($attachments as $att) {
                if (!is_array($att)) {
                    continue;
                }
                $attBytes = null;
                if (!empty($att['tmp_path']) && is_string($att['tmp_path']) && is_file($att['tmp_path'])) {
                    $attBytes = @file_get_contents($att['tmp_path']);
                } elseif (isset($att['content']) && is_string($att['content']) && $att['content'] !== '') {
                    $attBytes = $att['content'];
                }
                if (is_string($attBytes) && $attBytes !== '') {
                    $attRes = $this->clamdInstreamScan($attBytes);
                    if ($attRes !== null && !empty($attRes['infected'])) {
                        return $attRes;
                    }
                }
            }

            return [
                'engine' => 'ClamAV',
                'driver' => 'clamd_instream',
                'infected' => false,
                'signature' => null,
                'daemon_offline' => false,
            ];
        }

        if ($hasEicarSignature) {
            return [
                'engine' => 'ClamAV',
                'driver' => 'builtin_signatures',
                'infected' => true,
                'signature' => 'Win.Test.EICAR_HDB-1',
                'daemon_offline' => true,
            ];
        }

        foreach ($this->findClamScanBinaries() as $binary) {
            $tmpFiles = [];
            try {
                foreach ($parts as $part) {
                    $tmpFile = tempnam(sys_get_temp_dir(), 'nxav_');
                    if ($tmpFile === false) {
                        continue;
                    }
                    file_put_contents($tmpFile, (string)$part);
                    $tmpFiles[] = $tmpFile;
                }

                $scanTargets = $tmpFiles;
                foreach ($attachments as $att) {
                    if (is_array($att) && !empty($att['tmp_path']) && is_string($att['tmp_path']) && is_file($att['tmp_path'])) {
                        $scanTargets[] = $att['tmp_path'];
                    }
                }

                if ($scanTargets === []) {
                    continue;
                }

                $cliRes = $this->runClamScanFiles($scanTargets, $binary);
                if ($cliRes === null) {
                    continue;
                }

                return [
                    'engine' => 'ClamAV',
                    'driver' => 'clamscan_cli',
                    'infected' => !empty($cliRes['infected']),
                    'signature' => $cliRes['signature'],
                ];
            } finally {
                foreach ($tmpFiles as $tf) {
                    @unlink($tf);
                }
            }
        }

        return [
            'engine' => 'ClamAV',
            'driver' => 'builtin_signatures',
            'infected' => $hasEicarSignature,
            'signature' => $hasEicarSignature ? 'Win.Test.EICAR_HDB-1' : null,
            'daemon_offline' => true,
        ];
    }

    /**
     * Connect to clamd UNIX/TCP socket using the zINSTREAM length-prefixed framing protocol.
     */
    private function clamdInstreamScan(string $payload): ?array
    {
        $targets = [];
        if ($this->clamSocket !== '' && @file_exists($this->clamSocket)) {
            $targets[] = 'unix://' . $this->clamSocket;
        }
        if ($this->clamHost !== '' && $this->clamPort > 0) {
            $targets[] = 'tcp://' . $this->clamHost . ':' . $this->clamPort;
        }

        foreach ($targets as $target) {
            $errno = 0;
            $errstr = '';
            $sock = @stream_socket_client($target, $errno, $errstr, $this->socketTimeout);
            if (!is_resource($sock)) {
                continue;
            }

            try {
                stream_set_timeout($sock, max(1, (int)ceil($this->socketTimeout * 4)));
                if (!$this->streamWriteAll($sock, "zINSTREAM\0")) {
                    continue;
                }

                $len = strlen($payload);
                $offset = 0;
                $chunkSize = 65536;
                while ($offset < $len) {
                    $chunk = substr($payload, $offset, $chunkSize);
                    $packet = pack('N', strlen($chunk)) . $chunk;
                    if (!$this->streamWriteAll($sock, $packet)) {
                        continue 2;
                    }
                    $offset += strlen($chunk);
                }

                if (!$this->streamWriteAll($sock, pack('N', 0))) {
                    continue;
                }

                $response = '';
                while (!feof($sock)) {
                    $buf = @fread($sock, 4096);
                    if ($buf === false || $buf === '') {
                        break;
                    }
                    $response .= $buf;
                    if (str_contains($buf, "\0")) {
                        break;
                    }
                }

                $cleanResp = trim(str_replace("\0", '', $response));
                if ($cleanResp === '') {
                    continue;
                }

                if (preg_match('/^stream:\s*(.+?)\s+FOUND$/i', $cleanResp, $m)) {
                    return [
                        'engine' => 'ClamAV',
                        'driver' => 'clamd_instream',
                        'infected' => true,
                        'signature' => trim($m[1]),
                    ];
                }

                if (preg_match('/^stream:\s*OK$/i', $cleanResp)) {
                    return [
                        'engine' => 'ClamAV',
                        'driver' => 'clamd_instream',
                        'infected' => false,
                        'signature' => null,
                    ];
                }
            } finally {
                @fclose($sock);
            }
        }

        return null;
    }

    /**
     * Evaluate spam and phishing indicators via Rspamd /checkv2 HTTP API, rspamc CLI,
     * or the deterministic Rspamd-compatible heuristic symbol engine when daemon is offline.
     */
    private function scanWithRspamd(string $subject, string $textBody, string $htmlBody, array $signals): array
    {
        $rawMessage = $this->buildRfc5322Payload($subject, $textBody, $htmlBody);

        $httpResult = $this->rspamdHttpScan($rawMessage);
        if ($httpResult !== null) {
            return $httpResult;
        }

        $cliResult = $this->rspamcCliScan($rawMessage);
        if ($cliResult !== null) {
            return $cliResult;
        }

        return $this->rspamdHeuristicFallback($subject, $textBody, $htmlBody, $signals);
    }

    private function rspamdHttpScan(string $rawMessage): ?array
    {
        if ($this->rspamdHost === '' || $this->rspamdPort <= 0) {
            return null;
        }

        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client(
            'tcp://' . $this->rspamdHost . ':' . $this->rspamdPort,
            $errno,
            $errstr,
            $this->socketTimeout
        );
        if (!is_resource($sock)) {
            return null;
        }

        try {
            stream_set_timeout($sock, max(1, (int)ceil($this->socketTimeout * 4)));

            $headers = [
                'POST /checkv2 HTTP/1.1',
                'Host: ' . $this->rspamdHost . ':' . $this->rspamdPort,
                'Content-Type: text/plain; charset=utf-8',
                'Content-Length: ' . strlen($rawMessage),
                'Connection: close',
            ];
            if ($this->rspamdPassword !== null) {
                $headers[] = 'Password: ' . $this->rspamdPassword;
            }

            $httpRequest = implode("\r\n", $headers) . "\r\n\r\n" . $rawMessage;
            if (!$this->streamWriteAll($sock, $httpRequest)) {
                return null;
            }

            $rawResponse = '';
            while (!feof($sock)) {
                $buf = @fread($sock, 8192);
                if ($buf === false || $buf === '') {
                    break;
                }
                $rawResponse .= $buf;
            }

            $parts = preg_split('/\r?\n\r?\n/', $rawResponse, 2);
            if (!is_array($parts) || count($parts) < 2) {
                return null;
            }

            [$head, $body] = $parts;
            if (!preg_match('/^HTTP\/1\.[01]\s+2\d\d\b/i', $head)) {
                return null;
            }

            if (preg_match('/^Transfer-Encoding:\s*chunked\b/im', $head)) {
                $body = $this->decodeChunkedHttpBody($body);
            }

            $decoded = json_decode(trim($body), true);
            if (!is_array($decoded)) {
                return null;
            }

            return [
                'engine' => 'Rspamd',
                'driver' => 'rspamd_http',
                'score' => round((float)($decoded['score'] ?? 0.0), 2),
                'required_score' => round((float)($decoded['required_score'] ?? $this->spamThreshold), 2),
                'action' => strtolower((string)($decoded['action'] ?? 'no action')),
                'symbols' => is_array($decoded['symbols'] ?? null) ? $decoded['symbols'] : [],
            ];
        } finally {
            @fclose($sock);
        }
    }

    private function rspamcCliScan(string $rawMessage): ?array
    {
        if (!function_exists('proc_open')) {
            return null;
        }

        $binary = null;
        foreach (['/usr/bin/rspamc', '/usr/local/bin/rspamc'] as $path) {
            if (is_file($path) && is_executable($path)) {
                $binary = $path;
                break;
            }
        }
        if ($binary === null) {
            return null;
        }

        $proc = @proc_open(
            [$binary, '--json'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proc)) {
            return null;
        }

        @fwrite($pipes[0], $rawMessage);
        @fclose($pipes[0]);
        $stdout = (string)stream_get_contents($pipes[1]);
        @fclose($pipes[1]);
        @fclose($pipes[2]);
        $code = proc_close($proc);

        if ($code !== 0 || trim($stdout) === '') {
            return null;
        }

        $decoded = json_decode(trim($stdout), true);
        if (!is_array($decoded)) {
            return null;
        }

        return [
            'engine' => 'Rspamd',
            'driver' => 'rspamc_cli',
            'score' => round((float)($decoded['score'] ?? 0.0), 2),
            'required_score' => round((float)($decoded['required_score'] ?? $this->spamThreshold), 2),
            'action' => strtolower((string)($decoded['action'] ?? 'no action')),
            'symbols' => is_array($decoded['symbols'] ?? null) ? $decoded['symbols'] : [],
        ];
    }

    private function rspamdHeuristicFallback(string $subject, string $textBody, string $htmlBody, array $signals): array
    {
        $symbols = [];
        $addSymbol = static function (string $name, float $score, string $description) use (&$symbols): void {
            $symbols[$name] = [
                'name' => $name,
                'score' => $score,
                'description' => $description,
            ];
        };

        if (!empty($signals['eicar']) || !empty($signals['clam_virus'])) {
            $addSymbol('MALWARE_EICAR', 15.0, 'Antivirus malware signature detected');
        }
        if (!empty($signals['dangerous_attachment'])) {
            $addSymbol('EXECUTABLE_ATTACHMENT', 10.0, 'Hazardous executable attachment detected');
        }
        if (!empty($signals['dropper_cmd'])) {
            $addSymbol('DROPPER_SHELL_COMMAND', 10.0, 'Obfuscated shell/dropper indicator detected');
        }
        if (!empty($signals['script_tag'])) {
            $addSymbol('HTML_SCRIPT_TAG', 8.0, 'Active HTML script tag detected');
        }
        if (!empty($signals['malicious_uri'])) {
            $addSymbol('MALICIOUS_URI_SCHEME', 8.0, 'Dangerous javascript/vbscript/data URI detected');
        }
        if (!empty($signals['event_handler'])) {
            $addSymbol('HTML_EVENT_HANDLER', 6.5, 'Inline HTML event handler detected');
        }
        if (!empty($signals['active_container'])) {
            $addSymbol('HTML_ACTIVE_CONTAINER', 4.0, 'Active iframe/object/embed container tag');
        }

        $combinedText = $subject . "\n" . $textBody . "\n" . strip_tags($htmlBody);
        if (preg_match('/\b(?:urgent|immediately|account suspended|verify your account|confirm your password|reset your password|wire transfer|unusual sign-in|click below to avoid suspension)\b/i', $combinedText)) {
            $addSymbol('PHISHING_URGENT_CREDENTIAL', 4.5, 'Urgent credential or financial lure pattern');
        }

        if ($htmlBody !== '' && $this->hasMismatchedAnchorDomains($htmlBody)) {
            $addSymbol('SUSPICIOUS_LINK_MISMATCH', 4.0, 'Link display domain mismatches href target domain');
        }

        $alphaSubject = preg_replace('/[^A-Za-z]/', '', $subject) ?? '';
        if (strlen($alphaSubject) >= 12) {
            $upperCount = strlen(preg_replace('/[^A-Z]/', '', $alphaSubject) ?? '');
            if (($upperCount / strlen($alphaSubject)) > 0.8) {
                $addSymbol('UPPERCASE_SUBJECT', 2.0, 'Subject consists predominantly of uppercase letters');
            }
        }

        $score = 0.0;
        foreach ($symbols as $sym) {
            $score += (float)$sym['score'];
        }
        $score = round($score, 2);

        $action = 'no action';
        if ($score >= $this->rejectThreshold) {
            $action = 'reject';
        } elseif ($score >= $this->spamThreshold) {
            $action = 'add header';
        }

        return [
            'engine' => 'Rspamd',
            'driver' => 'heuristic_fallback',
            'score' => $score,
            'required_score' => round($this->spamThreshold, 2),
            'action' => $action,
            'symbols' => $symbols,
        ];
    }

    private function hasMismatchedAnchorDomains(string $html): bool
    {
        if (!preg_match_all('/<a\b[^>]*\bhref\s*=\s*(?:["\']([^"\']+)["\']|([^\s>]+))[^>]*>(.*?)<\/a>/is', $html, $matches, PREG_SET_ORDER)) {
            return false;
        }

        foreach ($matches as $m) {
            $href = trim((string)($m[1] !== '' ? $m[1] : ($m[2] ?? '')));
            $hrefHost = strtolower((string)(parse_url($href, PHP_URL_HOST) ?? ''));
            if ($hrefHost === '') {
                continue;
            }
            $labelText = trim(strip_tags((string)($m[3] ?? '')));
            if (preg_match('/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/i', $labelText, $labelMatch)) {
                $labelHost = strtolower($labelMatch[1]);
                if ($labelHost !== '' && $labelHost !== $hrefHost && !str_ends_with($hrefHost, '.' . $labelHost)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function buildRfc5322Payload(string $subject, string $textBody, string $htmlBody = ''): string
    {
        $cleanSubject = trim((string)(preg_replace('/[\x00-\x1F\x7F]+/', ' ', $subject) ?? $subject));
        $boundary = 'nx_scan_' . bin2hex(random_bytes(8));

        $raw = "From: mailer@nexus.local\r\n"
            . "To: recipient@nexus.local\r\n"
            . "Subject: {$cleanSubject}\r\n"
            . "Date: " . gmdate('r') . "\r\n"
            . "Message-ID: <scan-" . bin2hex(random_bytes(8)) . "@nexus.local>\r\n"
            . "MIME-Version: 1.0\r\n";

        if (trim($htmlBody) !== '') {
            $raw .= "Content-Type: multipart/alternative; boundary=\"{$boundary}\"\r\n\r\n"
                . "--{$boundary}\r\n"
                . "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
                . $textBody . "\r\n"
                . "--{$boundary}\r\n"
                . "Content-Type: text/html; charset=UTF-8\r\n\r\n"
                . $htmlBody . "\r\n"
                . "--{$boundary}--\r\n";
            return $raw;
        }

        return $raw . "Content-Type: text/plain; charset=UTF-8\r\n\r\n" . $textBody . "\r\n";
    }

    private function streamWriteAll($sock, string $data): bool
    {
        $total = strlen($data);
        $written = 0;
        while ($written < $total) {
            $bytes = @fwrite($sock, substr($data, $written));
            if ($bytes === false || $bytes === 0) {
                return false;
            }
            $written += $bytes;
        }
        return true;
    }

    private function decodeChunkedHttpBody(string $body): string
    {
        $decoded = '';
        $pos = 0;
        $len = strlen($body);
        while ($pos < $len) {
            $lineEnd = strpos($body, "\n", $pos);
            if ($lineEnd === false) {
                break;
            }
            $hexLen = trim(explode(';', substr($body, $pos, $lineEnd - $pos), 2)[0]);
            $chunkLen = hexdec($hexLen);
            if ($chunkLen <= 0) {
                break;
            }
            $pos = $lineEnd + 1;
            $decoded .= substr($body, $pos, $chunkLen);
            $pos += $chunkLen + 2;
        }
        return $decoded !== '' ? $decoded : $body;
    }

    /**
     * Recursively normalize MongoDB BSON / stdClass structures into plain PHP arrays.
     */
    public static function normalizeAttachments(mixed $attachments): array
    {
        if (is_object($attachments)) {
            $attachments = $attachments instanceof \Traversable
                ? iterator_to_array($attachments)
                : (array)$attachments;
        }
        if (!is_array($attachments)) {
            return [];
        }

        $normalized = [];
        foreach ($attachments as $item) {
            if (is_object($item)) {
                $item = $item instanceof \Traversable
                    ? iterator_to_array($item)
                    : (array)$item;
            }
            if (is_array($item)) {
                $normalized[] = self::normalizeValueRecursive($item);
            } elseif (is_scalar($item)) {
                $normalized[] = (string)$item;
            }
        }

        return $normalized;
    }

    private static function normalizeValueRecursive(mixed $value): mixed
    {
        if (is_object($value)) {
            $value = $value instanceof \Traversable
                ? iterator_to_array($value)
                : (array)$value;
        }
        if (!is_array($value)) {
            return $value;
        }
        foreach ($value as $k => $v) {
            $value[$k] = self::normalizeValueRecursive($v);
        }
        return $value;
    }

    private function decodeEntitiesIteratively(string $value): string
    {
        $decoded = $value;
        for ($i = 0; $i < 3; $i++) {
            $next = html_entity_decode($decoded, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            if ($next === $decoded) {
                break;
            }
            $decoded = $next;
        }
        return $decoded;
    }

    /**
     * Validate and optionally re-encode a binary buffer as a safe raster image (PNG/JPEG/GIF/WebP).
     * Rejects SVGs, HTML/script polyglots, decompression bombs (>4096x4096), and payloads > $maxBytes.
     *
     * @return array{bytes: string, mime: string, ext: string, width: int, height: int, size: int}|null
     */
    public static function verifyRasterImage(
        string $bytes,
        int $maxBytes = self::MAX_IMAGE_BYTES,
        int $maxDim = self::MAX_IMAGE_DIMENSION
    ): ?array {
        $len = strlen($bytes);
        if ($len === 0 || $len > $maxBytes) {
            return null;
        }

        $detectedMime = '';
        if (function_exists('finfo_open')) {
            $finfo = @finfo_open(FILEINFO_MIME_TYPE);
            if ($finfo !== false) {
                $res = @finfo_buffer($finfo, $bytes);
                @finfo_close($finfo);
                if (is_string($res)) {
                    $detectedMime = strtolower(trim(explode(';', $res)[0]));
                }
            }
        }

        if ($detectedMime === 'image/jpg') {
            $detectedMime = 'image/jpeg';
        }
        if ($detectedMime !== '' && !in_array($detectedMime, self::ALLOWED_RASTER_MIMES, true)) {
            return null;
        }

        $info = @getimagesizefromstring($bytes);
        if (!is_array($info)) {
            return null;
        }
        $w = (int)($info[0] ?? 0);
        $h = (int)($info[1] ?? 0);
        $imageType = (int)($info[2] ?? 0);
        $infoMime = strtolower((string)($info['mime'] ?? ''));
        if ($infoMime === 'image/jpg') {
            $infoMime = 'image/jpeg';
        }

        $allowedTypes = [IMAGETYPE_PNG, IMAGETYPE_JPEG, IMAGETYPE_GIF, IMAGETYPE_WEBP];
        if (!in_array($imageType, $allowedTypes, true) || !in_array($infoMime, self::ALLOWED_RASTER_MIMES, true)) {
            return null;
        }
        if ($w < 1 || $h < 1 || $w > $maxDim || $h > $maxDim) {
            return null;
        }
        if ($detectedMime !== '' && $detectedMime !== $infoMime) {
            return null;
        }

        $finalBytes = $bytes;
        if (extension_loaded('gd') && function_exists('imagecreatefromstring') && $imageType !== IMAGETYPE_GIF) {
            $img = @imagecreatefromstring($bytes);
            if ($img === false) {
                return null;
            }
            ob_start();
            $reencoded = match ($imageType) {
                IMAGETYPE_PNG => (function () use ($img): bool {
                    @imagesavealpha($img, true);
                    return @imagepng($img);
                })(),
                IMAGETYPE_JPEG => @imagejpeg($img, null, 92),
                IMAGETYPE_WEBP => function_exists('imagewebp') ? @imagewebp($img, null, 90) : false,
                default => false,
            };
            $candidate = ob_get_clean();
            if (is_object($img) || is_resource($img)) {
                @imagedestroy($img);
            }
            if ($reencoded && is_string($candidate) && $candidate !== '') {
                $finalBytes = $candidate;
            }
        }

        $ext = match ($infoMime) {
            'image/png' => 'png',
            'image/jpeg' => 'jpg',
            'image/gif' => 'gif',
            'image/webp' => 'webp',
            default => 'bin',
        };

        return [
            'bytes' => $finalBytes,
            'mime' => $infoMime,
            'ext' => $ext,
            'width' => $w,
            'height' => $h,
            'size' => strlen($finalBytes),
        ];
    }

    /**
     * Batch-scan downloaded raw binary assets via ClamAV (zINSTREAM -> clamscan CLI -> EICAR fallback).
     *
     * @param array<string, string> $assetMap Map of assetKey => raw binary bytes
     * @return array{results: array<string, array{clean: bool, signature: ?string}>, infected_count: int, threats: list<string>, driver: string}
     */
    public function scanBinaryAssets(array $assetMap): array
    {
        $results = [];
        $threats = [];
        $infectedCount = 0;
        $driver = 'builtin_signatures';

        if ($assetMap === []) {
            return ['results' => [], 'infected_count' => 0, 'threats' => [], 'driver' => $driver];
        }

        $pendingForCli = [];
        $daemonResponded = false;

        foreach ($assetMap as $key => $bytes) {
            $k = (string)$key;
            $raw = (string)$bytes;
            if (str_contains($raw, self::EICAR_SIGNATURE)) {
                $sig = 'Win.Test.EICAR_HDB-1';
                $results[$k] = ['clean' => false, 'signature' => $sig];
                $threats[] = "Remote Image Malware Signature Detected: {$sig}";
                $infectedCount++;
                continue;
            }

            $instream = $this->clamdInstreamScan($raw);
            if ($instream !== null) {
                $daemonResponded = true;
                $driver = 'clamd_instream';
                if (!empty($instream['infected'])) {
                    $sig = (string)($instream['signature'] ?? 'Malware.Generic');
                    $results[$k] = ['clean' => false, 'signature' => $sig];
                    $threats[] = "ClamAV Signature Match in Remote Image: {$sig}";
                    $infectedCount++;
                } else {
                    $results[$k] = ['clean' => true, 'signature' => null];
                }
                continue;
            }

            $pendingForCli[$k] = $raw;
        }

        if ($pendingForCli !== [] && !$daemonResponded) {
            foreach ($this->findClamScanBinaries() as $binary) {
                $tmpFiles = [];
                $pathToKey = [];
                try {
                    foreach ($pendingForCli as $k => $raw) {
                        $tmp = tempnam(sys_get_temp_dir(), 'nximg_');
                        if ($tmp === false) {
                            continue;
                        }
                        file_put_contents($tmp, $raw);
                        @chmod($tmp, 0600);
                        $tmpFiles[] = $tmp;
                        $realTmp = realpath($tmp) ?: $tmp;
                        $pathToKey[$tmp] = $k;
                        $pathToKey[$realTmp] = $k;
                    }
                    if ($tmpFiles === []) {
                        break;
                    }
                    $cliRes = $this->runClamScanFiles($tmpFiles, $binary);
                    if ($cliRes === null) {
                        continue;
                    }
                    $driver = 'clamscan_cli';
                    $infectedFiles = (array)($cliRes['infected_files'] ?? []);
                    foreach ($tmpFiles as $tmpPath) {
                        $realTmp = realpath($tmpPath) ?: $tmpPath;
                        $k = $pathToKey[$tmpPath];
                        $matchedSig = $infectedFiles[$tmpPath] ?? $infectedFiles[$realTmp] ?? null;
                        if ($matchedSig === null && !empty($cliRes['infected']) && $infectedFiles === []) {
                            $matchedSig = (string)($cliRes['signature'] ?? 'Malware.Generic');
                        }
                        if ($matchedSig !== null) {
                            $results[$k] = ['clean' => false, 'signature' => $matchedSig];
                            $threats[] = "ClamAV Signature Match in Remote Image: {$matchedSig}";
                            $infectedCount++;
                        } else {
                            $results[$k] = ['clean' => true, 'signature' => null];
                        }
                    }
                    $pendingForCli = [];
                    break;
                } finally {
                    foreach ($tmpFiles as $tf) {
                        @unlink($tf);
                    }
                }
            }
        }

        foreach (array_keys($pendingForCli) as $k) {
            $results[$k] = ['clean' => true, 'signature' => null];
        }

        return [
            'results' => $results,
            'infected_count' => $infectedCount,
            'threats' => array_values(array_unique($threats)),
            'driver' => $driver,
        ];
    }

    /**
     * Strictly sanitize email HTML via DOMDocument allowlist so no script or active tag survives,
     * while preserving safe inline/scoped CSS styling, UTF-8 text, and opt-in/jailed remote image placeholders.
     *
     * @param array<string, string|array{src: string, asset_id?: string}> $resolvedAssets
     */
    public function sanitizeHtml(
        string $html,
        bool $allowRemoteImages = false,
        array $resolvedAssets = [],
        bool $allowInlineImages = true
    ): string {
        if (trim($html) === '') {
            return '';
        }

        $utf8Input = $html;
        if (!mb_check_encoding($utf8Input, 'UTF-8')) {
            $converted = @mb_convert_encoding($utf8Input, 'UTF-8', 'Windows-1252');
            if (is_string($converted)) {
                $utf8Input = $converted;
            }
        }

        // Strip caller-supplied DOCTYPE/ENTITY/meta declarations and outer html/head/body wrappers
        // so embedded <style> blocks inside <head> stay contained inside #nx-mail-root.
        $cleanInput = preg_replace('/<!(?:DOCTYPE|ENTITY)[^>]*>/i', '', $utf8Input) ?? $utf8Input;
        $cleanInput = preg_replace('/<meta\b[^>]*>/i', '', $cleanInput) ?? $cleanInput;
        $cleanInput = preg_replace('/<\/?(?:html|head|body)\b[^>]*>/i', '', $cleanInput) ?? $cleanInput;

        // Encode non-ASCII UTF-8 bytes to numeric entities so libxml2 HTML parser never mangles multi-byte sequences
        $entitySafeInput = mb_encode_numericentity($cleanInput, [0x80, 0x10FFFF, 0, ~0], 'UTF-8');

        $dom = new \DOMDocument('1.0', 'UTF-8');
        $prevUseErrors = libxml_use_internal_errors(true);

        $wrapped = '<!DOCTYPE html><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8"></head><body><div id="nx-mail-root">'
            . $entitySafeInput
            . '</div></body></html>';

        $dom->loadHTML($wrapped, LIBXML_NONET | LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD);
        libxml_clear_errors();
        libxml_use_internal_errors($prevUseErrors);

        $root = $dom->getElementById('nx-mail-root');
        if ($root === null) {
            return '<p>' . htmlspecialchars(strip_tags($cleanInput), ENT_QUOTES | ENT_HTML5, 'UTF-8') . '</p>';
        }

        $this->sanitizeNodeRecursive($root, $allowRemoteImages, $resolvedAssets, $allowInlineImages);

        $output = '';
        foreach ($root->childNodes as $child) {
            $output .= $dom->saveHTML($child);
        }

        return $output !== '' ? $output : '<p>(Empty message body)</p>';
    }

    /**
     * @param array<string, string|array{src: string, asset_id?: string}> $resolvedAssets
     */
    private function sanitizeNodeRecursive(
        \DOMNode $node,
        bool $allowRemoteImages = false,
        array $resolvedAssets = [],
        bool $allowInlineImages = true
    ): void {
        $children = [];
        foreach ($node->childNodes as $child) {
            $children[] = $child;
        }

        $dropElements = [
            'script', 'iframe', 'frame', 'frameset', 'object', 'embed',
            'applet', 'form', 'input', 'button', 'textarea', 'select', 'svg',
            'math', 'base', 'meta', 'link', 'noscript', 'template', 'audio',
            'video', 'source', 'track', 'canvas', 'xmp', 'noembed', 'noframes',
            'plaintext', 'title',
        ];

        foreach ($children as $child) {
            if (
                $child instanceof \DOMComment
                || $child instanceof \DOMDocumentType
                || $child instanceof \DOMProcessingInstruction
                || $child instanceof \DOMCdataSection
            ) {
                $node->removeChild($child);
                continue;
            }

            if ($child instanceof \DOMElement) {
                $tag = strtolower($child->tagName);
                if (!in_array($tag, self::ALLOWED_HTML_ELEMENTS, true)) {
                    if (in_array($tag, $dropElements, true)) {
                        $node->removeChild($child);
                        continue;
                    }
                    $this->sanitizeNodeRecursive($child, $allowRemoteImages, $resolvedAssets, $allowInlineImages);
                    while ($child->firstChild !== null) {
                        $node->insertBefore($child->firstChild, $child);
                    }
                    $node->removeChild($child);
                    continue;
                }

                if ($tag === 'style') {
                    $safeCss = $this->sanitizeCssBlock($child->textContent);
                    if ($safeCss === '') {
                        $node->removeChild($child);
                    } else {
                        while ($child->firstChild !== null) {
                            $child->removeChild($child->firstChild);
                        }
                        $child->appendChild($node->ownerDocument->createTextNode($safeCss));
                    }
                    continue;
                }

                // Restore legacy or previously-held <span> remote image placeholders when resolved in jail
                if ($tag === 'span' && ($child->hasAttribute('data-nx-remote-img') || $child->hasAttribute('data-blocked-src'))) {
                    $rawHeld = $child->getAttribute('data-blocked-src') ?: $child->getAttribute('data-nx-remote-img');
                    $heldUrl = $this->validateImageSrc($rawHeld);
                    if ($heldUrl !== null && isset($resolvedAssets[$heldUrl])) {
                        $resolvedEntry = $resolvedAssets[$heldUrl];
                        $resolvedSrc = is_array($resolvedEntry) ? (string)($resolvedEntry['src'] ?? '') : (string)$resolvedEntry;
                        if ($resolvedSrc !== '') {
                            $imgEl = $node->ownerDocument->createElement('img');
                            $imgEl->setAttribute('src', $resolvedSrc);
                            if (is_array($resolvedEntry) && !empty($resolvedEntry['asset_id'])) {
                                $imgEl->setAttribute('data-nx-asset-id', (string)$resolvedEntry['asset_id']);
                            }
                            if ($child->hasAttribute('data-nx-alt')) {
                                $imgEl->setAttribute('alt', $child->getAttribute('data-nx-alt'));
                            }
                            if ($child->hasAttribute('data-nx-w')) {
                                $imgEl->setAttribute('width', $child->getAttribute('data-nx-w'));
                            }
                            if ($child->hasAttribute('data-nx-h')) {
                                $imgEl->setAttribute('height', $child->getAttribute('data-nx-h'));
                            }
                            if ($child->hasAttribute('style')) {
                                $safeInline = $this->sanitizeCssDeclarations($child->getAttribute('style'));
                                if ($safeInline !== '') {
                                    $imgEl->setAttribute('style', $safeInline);
                                }
                            }
                            $node->replaceChild($imgEl, $child);
                            continue;
                        }
                    }
                }

                $attrs = [];
                foreach ($child->attributes as $attr) {
                    $attrs[] = $attr->name;
                }
                foreach ($attrs as $attrName) {
                    $lower = strtolower($attrName);
                    if (!in_array($lower, self::ALLOWED_ATTRIBUTES, true)) {
                        $child->removeAttribute($attrName);
                        continue;
                    }

                    $attrVal = $child->getAttribute($attrName);

                    if ($lower === 'id') {
                        if (!preg_match('/^(?!nx-)[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', trim($attrVal))) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'role') {
                        if (!preg_match('/^[a-zA-Z_-]{1,32}$/', trim($attrVal))) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'data-nx-asset-id') {
                        if (!preg_match('/^[a-f0-9]{16,64}$/', trim($attrVal))) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'colspan' || $lower === 'rowspan') {
                        $spanVal = trim($attrVal);
                        if (!ctype_digit($spanVal) || (int)$spanVal < 1 || (int)$spanVal > 20) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'style') {
                        $cleanCss = $this->sanitizeCssDeclarations($attrVal);
                        if ($cleanCss === '') {
                            $child->removeAttribute($attrName);
                        } else {
                            $child->setAttribute($attrName, $cleanCss);
                        }
                        continue;
                    }

                    if ($lower === 'class') {
                        $cleanClass = preg_replace('/[^a-zA-Z0-9_\-\s]/', '', $attrVal) ?? '';
                        $cleanClass = trim((string)(preg_replace('/\s+/', ' ', $cleanClass) ?? $cleanClass));
                        if ($cleanClass === '') {
                            $child->removeAttribute($attrName);
                        } else {
                            $child->setAttribute($attrName, $cleanClass);
                        }
                        continue;
                    }

                    if ($lower === 'color' || $lower === 'bgcolor') {
                        $cleanColor = trim($attrVal);
                        if (!preg_match('/^(?:#[0-9a-f]{3,8}|[a-z]{3,20}|rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}(?:\s*,\s*[01](?:\.\d+)?)?\s*\))$/i', $cleanColor)) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'align') {
                        if (!in_array(strtolower(trim($attrVal)), ['left', 'center', 'right', 'justify'], true)) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'valign') {
                        if (!in_array(strtolower(trim($attrVal)), ['top', 'middle', 'bottom', 'baseline'], true)) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'dir') {
                        if (!in_array(strtolower(trim($attrVal)), ['ltr', 'rtl', 'auto'], true)) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if (in_array($lower, ['width', 'height', 'border', 'cellpadding', 'cellspacing', 'data-nx-w', 'data-nx-h'], true)) {
                        $cleanDim = trim($attrVal);
                        if (!preg_match('/^\d{1,4}(?:%|px)?$/i', $cleanDim)) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'href' || $lower === 'data-blocked-src' || $lower === 'data-nx-remote-img') {
                        $decodedUrl = $this->decodeEntitiesIteratively(trim($attrVal));
                        $normalizedUrl = preg_replace('/[\x00-\x20]+/', '', $decodedUrl) ?? $decodedUrl;
                        $scheme = parse_url($normalizedUrl, PHP_URL_SCHEME);
                        $hasProtocolRelative = str_starts_with($normalizedUrl, '//');
                        $isRemoteAttr = ($lower === 'data-blocked-src' || $lower === 'data-nx-remote-img');
                        if (
                            $normalizedUrl === ''
                            || $hasProtocolRelative
                            || ($scheme !== null && !in_array(strtolower((string)$scheme), ['http', 'https', 'mailto'], true))
                            || ($isRemoteAttr && !in_array(strtolower((string)$scheme), ['http', 'https'], true))
                        ) {
                            $child->removeAttribute($attrName);
                        }
                        continue;
                    }

                    if ($lower === 'src') {
                        // Handled cleanly right below for <img>; strip src from all non-img elements
                        if ($tag !== 'img') {
                            $child->removeAttribute($attrName);
                        }
                    }
                }

                if ($tag === 'img') {
                    $blockedRemote = $child->hasAttribute('data-blocked-src')
                        ? $this->validateImageSrc($child->getAttribute('data-blocked-src'))
                        : ($child->hasAttribute('data-nx-remote-img') ? $this->validateImageSrc($child->getAttribute('data-nx-remote-img')) : null);

                    $rawSrc = $child->getAttribute('src');
                    $validSrc = $this->validateImageSrc($rawSrc);
                    $targetRemoteUrl = $blockedRemote;
                    if ($targetRemoteUrl === null && $validSrc !== null && !str_starts_with($validSrc, 'data:')) {
                        $targetRemoteUrl = $validSrc;
                    }

                    if ($targetRemoteUrl !== null) {
                        $resolvedEntry = $resolvedAssets[$targetRemoteUrl] ?? null;
                        if ($resolvedEntry !== null) {
                            $resolvedSrc = is_array($resolvedEntry) ? (string)($resolvedEntry['src'] ?? '') : (string)$resolvedEntry;
                            if ($resolvedSrc !== '') {
                                $child->setAttribute('src', $resolvedSrc);
                                if (is_array($resolvedEntry) && !empty($resolvedEntry['asset_id'])) {
                                    $child->setAttribute('data-nx-asset-id', (string)$resolvedEntry['asset_id']);
                                }
                                $child->removeAttribute('data-blocked-src');
                                $child->removeAttribute('data-nx-remote-img');
                                $existingClasses = preg_split('/\s+/', trim($child->getAttribute('class'))) ?: [];
                                $filteredClasses = array_values(array_diff($existingClasses, ['nx-blocked-img', '']));
                                if ($filteredClasses === []) {
                                    $child->removeAttribute('class');
                                } else {
                                    $child->setAttribute('class', implode(' ', $filteredClasses));
                                }
                                $child->setAttribute('alt', trim($child->getAttribute('alt')));
                                continue;
                            }
                        }

                        // Default Tier B blocked state: store remote URL in data-blocked-src & replace src with safe local placeholder PNG
                        $w = (int)preg_replace('/\D+/', '', $child->getAttribute('width'));
                        $h = (int)preg_replace('/\D+/', '', $child->getAttribute('height'));
                        $isPixel = ($w > 0 && $w <= 3) || ($h > 0 && $h <= 3);

                        $child->setAttribute('data-blocked-src', $targetRemoteUrl);
                        $child->setAttribute('src', self::SAFE_PLACEHOLDER_PNG_DATA_URI);
                        $child->removeAttribute('data-nx-remote-img');
                        $existingClasses = preg_split('/\s+/', trim($child->getAttribute('class'))) ?: [];
                        $addClass = $isPixel ? 'nx-tracking-pixel' : 'nx-blocked-img';
                        if (!in_array($addClass, $existingClasses, true)) {
                            $existingClasses[] = $addClass;
                        }
                        $child->setAttribute('class', trim(implode(' ', array_filter($existingClasses))));
                        if (!$isPixel && !$child->hasAttribute('title')) {
                            $child->setAttribute('title', 'External image blocked for privacy. Click Load Images above to scan & display.');
                        }
                        continue;
                    }

                    // Tier A inline data:image/* verification (+ zero-trust gating for untrusted senders)
                    if ($validSrc !== null && str_starts_with($validSrc, 'data:')) {
                        $commaPos = strpos($validSrc, ',');
                        $rawB64 = $commaPos !== false ? substr($validSrc, $commaPos + 1) : '';
                        $decodedImg = $rawB64 !== '' ? base64_decode($rawB64, true) : false;
                        $verified = is_string($decodedImg) ? self::verifyRasterImage($decodedImg) : null;
                        if ($verified === null) {
                            $node->removeChild($child);
                            continue;
                        }
                        if (!$allowInlineImages) {
                            $child->setAttribute('src', self::SAFE_PLACEHOLDER_PNG_DATA_URI);
                            $child->setAttribute('data-blocked-inline', '1');
                            $existingClasses = preg_split('/\s+/', trim($child->getAttribute('class'))) ?: [];
                            if (!in_array('nx-blocked-img', $existingClasses, true)) {
                                $existingClasses[] = 'nx-blocked-img';
                            }
                            $child->setAttribute('class', trim(implode(' ', array_filter($existingClasses))));
                            if (!$child->hasAttribute('title')) {
                                $child->setAttribute('title', 'Inline image blocked for untrusted sender. Click Load Images above to display.');
                            }
                            continue;
                        }
                        $child->removeAttribute('data-blocked-inline');
                        $child->setAttribute('src', 'data:' . $verified['mime'] . ';base64,' . base64_encode($verified['bytes']));
                        $child->setAttribute('alt', trim($child->getAttribute('alt')));
                        continue;
                    }

                    $node->removeChild($child);
                    continue;
                }

                if ($tag === 'a') {
                    $child->setAttribute('rel', 'noopener noreferrer');
                    $child->setAttribute('target', '_blank');
                }
            }

            if ($child->hasChildNodes()) {
                $this->sanitizeNodeRecursive($child, $allowRemoteImages, $resolvedAssets, $allowInlineImages);
            }
        }
    }

    private function validateImageSrc(string $rawSrc): ?string
    {
        $decoded = $this->decodeEntitiesIteratively(trim($rawSrc));
        $normalized = preg_replace('/[\x00-\x20]+/', '', $decoded) ?? $decoded;
        if ($normalized === '' || str_starts_with($normalized, '//')) {
            return null;
        }
        if (preg_match('/^data:image\/(?:png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+\/=]+$/i', $normalized)) {
            return $normalized;
        }
        $scheme = strtolower((string)(parse_url($normalized, PHP_URL_SCHEME) ?? ''));
        $host = parse_url($normalized, PHP_URL_HOST);
        if (in_array($scheme, ['http', 'https'], true) && is_string($host) && $host !== '') {
            return $normalized;
        }
        return null;
    }

    private function sanitizeCssDeclarations(string $css): string
    {
        $clean = preg_replace('/\/\*.*?\*\//s', '', $css) ?? $css;
        $clean = str_replace(["\0", '\\', '<', '>'], '', $clean);
        if ($clean === '') {
            return '';
        }

        $safeDecls = [];
        foreach (explode(';', $clean) as $decl) {
            if (!str_contains($decl, ':')) {
                continue;
            }
            [$prop, $val] = explode(':', $decl, 2);
            $prop = strtolower(trim($prop));
            $val = trim($val);
            if ($prop === '' || $val === '' || !in_array($prop, self::ALLOWED_CSS_PROPERTIES, true)) {
                continue;
            }
            if (preg_match('/(?:url\s*\(|expression\s*\(|@import|javascript:|vbscript:|-moz-binding|behavior|attr\s*\()/i', $val)) {
                continue;
            }
            if (preg_match('/[{};<>]/', $val)) {
                continue;
            }
            if (strlen($val) > 512) {
                continue;
            }
            $safeDecls[] = $prop . ': ' . $val;
        }

        return implode('; ', $safeDecls);
    }

    private function sanitizeCssBlock(string $cssText): string
    {
        $clean = preg_replace('/\/\*.*?\*\//s', '', $cssText) ?? $cssText;
        $clean = str_replace(["\0", '\\', '<', '>'], '', $clean);
        $clean = preg_replace('/@import[^;]*;/i', '', $clean) ?? $clean;
        $clean = preg_replace('/@(?:charset|namespace)\b[^;]*;/i', '', $clean) ?? $clean;

        return trim($this->sanitizeCssRuleList($clean));
    }

    private function sanitizeCssRuleList(string $css, int $depth = 0): string
    {
        if ($depth > 3 || trim($css) === '') {
            return '';
        }

        $out = '';
        foreach ($this->extractTopLevelCssBlocks($css) as [$rawSel, $rawBody]) {
            if ($rawSel === '' || $rawBody === '') {
                continue;
            }

            if (str_starts_with($rawSel, '@')) {
                if (preg_match('/^@media\s+[a-zA-Z0-9\s(),:\-\/]+$/i', $rawSel)) {
                    $innerCss = trim($this->sanitizeCssRuleList($rawBody, $depth + 1));
                    if ($innerCss !== '') {
                        $out .= $rawSel . " {\n" . $innerCss . "\n}\n";
                    }
                }
                continue;
            }

            $safeBody = $this->sanitizeCssDeclarations($rawBody);
            if ($safeBody === '') {
                continue;
            }

            $scopedSelectors = [];
            foreach (explode(',', $rawSel) as $selPart) {
                $s = trim($selPart);
                if ($s === '' || preg_match('/[^a-zA-Z0-9\s._#:\-\[\]=\'"*,>+~()]/', $s)) {
                    continue;
                }
                if (preg_match('/^(?:html|body)$/i', $s)) {
                    $scopedSelectors[] = '.nx-mail-content';
                } else {
                    $s = preg_replace('/^(?:html|body)\s+/i', '', $s) ?? $s;
                    $scopedSelectors[] = '.nx-mail-content ' . $s;
                }
            }
            if ($scopedSelectors !== []) {
                $out .= implode(', ', $scopedSelectors) . ' { ' . $safeBody . " }\n";
            }
        }

        return $out;
    }

    /**
     * Split CSS into top-level [selectorOrAtRule, innerBody] pairs using balanced brace tracking.
     *
     * @return list<array{0: string, 1: string}>
     */
    private function extractTopLevelCssBlocks(string $css): array
    {
        $blocks = [];
        $len = strlen($css);
        $header = '';
        $body = '';
        $depth = 0;

        for ($i = 0; $i < $len; $i++) {
            $ch = $css[$i];
            if ($depth === 0) {
                if ($ch === '{') {
                    $depth = 1;
                    $body = '';
                } elseif ($ch === ';') {
                    $header = '';
                } else {
                    $header .= $ch;
                }
                continue;
            }

            if ($ch === '{') {
                $depth++;
                $body .= $ch;
            } elseif ($ch === '}') {
                $depth--;
                if ($depth === 0) {
                    $blocks[] = [trim($header), trim($body)];
                    $header = '';
                    $body = '';
                } else {
                    $body .= $ch;
                }
            } else {
                $body .= $ch;
            }
        }

        return $blocks;
    }

    /**
     * Execute clamdscan/clamscan once across multiple part/attachment files so virus DB loads at most once.
     *
     * @param list<string> $filePaths
     */
    private function runClamScanFiles(array $filePaths, ?string $binary = null): ?array
    {
        if (!function_exists('proc_open')) {
            return null;
        }

        $binary = $binary ?? $this->findClamScanBinary();
        $targets = array_values(array_filter($filePaths, static fn(string $p): bool => $p !== '' && file_exists($p)));
        if ($binary === null || $targets === []) {
            return null;
        }

        $isDaemonClient = str_contains(basename($binary), 'clamdscan');
        $cmd = $isDaemonClient
            ? array_merge([$binary, '--no-summary', '--fdpass', '--infected', '--'], $targets)
            : array_merge([$binary, '--no-summary', '--infected', '--'], $targets);

        $proc = @proc_open(
            $cmd,
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proc)) {
            return null;
        }

        @fclose($pipes[0]);
        $stdout = (string)stream_get_contents($pipes[1]);
        @fclose($pipes[1]);
        @fclose($pipes[2]);
        $code = proc_close($proc);

        if ($code === 1 && trim($stdout) !== '') {
            $infectedFiles = [];
            $firstSig = trim($stdout);
            foreach (preg_split('/\r?\n/', trim($stdout)) ?: [] as $line) {
                if (preg_match('/^(.+?):\s*(.+?)\s+FOUND$/i', trim($line), $m)) {
                    $infectedFiles[trim($m[1])] = trim($m[2]);
                }
            }
            if ($infectedFiles !== []) {
                $firstSig = reset($infectedFiles) ?: $firstSig;
            } elseif (preg_match('/:\s*(.+?)\s+FOUND$/im', $firstSig, $m)) {
                $firstSig = trim($m[1]);
            }
            return [
                'infected' => true,
                'signature' => $firstSig,
                'infected_files' => $infectedFiles,
            ];
        }

        if ($code === 0) {
            return ['infected' => false, 'signature' => null, 'infected_files' => []];
        }

        // Exit code >= 2 indicates CLI/daemon failure (e.g., clamd unreachable); allow fallback
        return null;
    }

    /**
     * @return list<string>
     */
    private function findClamScanBinaries(): array
    {
        $found = [];
        foreach ([
            '/usr/bin/clamdscan',
            '/usr/local/bin/clamdscan',
            '/usr/bin/clamscan',
            '/usr/local/bin/clamscan',
        ] as $path) {
            if (is_file($path) && is_executable($path)) {
                $found[] = $path;
            }
        }
        return $found;
    }

    private function findClamScanBinary(): ?string
    {
        return $this->findClamScanBinaries()[0] ?? null;
    }
}

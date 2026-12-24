<?php
declare(strict_types=1);

namespace Nexus\Mail;

use Nexus\Core\HttpClient;

/**
 * Controlled Ephemeral Reader Jail
 *
 * Isolates opened email content inside an ephemeral container under storage/cache/jails/<jail_id>
 * paired with a zero-privilege CSP sandbox document. Automatically expires after 15 minutes
 * and immediately shreds + unlinks the container when reading finishes.
 */
class MailJail
{
    public const DEFAULT_TTL_SECONDS = 900;

    private string $jailRoot;
    private int $ttlSeconds;
    private ?HttpClient $imageHttpClient;

    public function __construct(
        ?string $jailRoot = null,
        int $ttlSeconds = self::DEFAULT_TTL_SECONDS,
        ?HttpClient $imageHttpClient = null
    ) {
        $configuredRoot = $jailRoot ?? (dirname(__DIR__, 2) . '/storage/cache/jails');
        $this->jailRoot = $this->resolveJailRoot(rtrim($configuredRoot, '/'));
        $this->ttlSeconds = max(60, $ttlSeconds);
        $this->imageHttpClient = $imageHttpClient;
    }

    public function setImageHttpClient(?HttpClient $client): void
    {
        $this->imageHttpClient = $client;
    }

    /**
     * Resolve a strictly 0700 writable jail directory for the current process UID.
     */
    private function resolveJailRoot(string $configuredDir): string
    {
        if (!is_dir($configuredDir)) {
            @mkdir($configuredDir, 0700, true);
        }
        if (is_dir($configuredDir) && !is_link($configuredDir)) {
            $ownerOk = true;
            if (function_exists('posix_geteuid')) {
                $owner = @fileowner($configuredDir);
                if ($owner !== false && $owner !== posix_geteuid()) {
                    $ownerOk = false;
                }
            }
            if ($ownerOk) {
                @chmod($configuredDir, 0700);
                $probe = $configuredDir . '/.nx_jail_probe_' . getmypid();
                if (@file_put_contents($probe, '1', LOCK_EX) !== false) {
                    @unlink($probe);
                    return $configuredDir;
                }
            }
        }

        $uid = function_exists('posix_geteuid') ? (string)posix_geteuid() : 'default';
        $fallbackDir = rtrim(sys_get_temp_dir(), '/') . '/nexus_jails_' . $uid;
        if (is_link($fallbackDir)) {
            throw new \RuntimeException('Insecure symlink detected in fallback jail directory.');
        }
        if (!is_dir($fallbackDir)) {
            @mkdir($fallbackDir, 0700, true);
        }
        if (function_exists('posix_geteuid')) {
            $owner = @fileowner($fallbackDir);
            if ($owner !== false && $owner !== posix_geteuid()) {
                throw new \RuntimeException('Fallback jail directory is not owned by the current process user.');
            }
        }
        @chmod($fallbackDir, 0700);
        return $fallbackDir;
    }

    /**
     * Open a controlled isolated jail container for reading a single scanned email.
     */
    public function open(
        string $userId,
        array $message,
        array $scanReport,
        ?MailScanner $scanner = null,
        bool $fetchRemoteImages = false
    ): array {
        $this->pruneExpired();

        if (!is_dir($this->jailRoot)) {
            @mkdir($this->jailRoot, 0700, true);
        }
        @chmod($this->jailRoot, 0700);

        $now = time();
        $expiresAt = $now + $this->ttlSeconds;
        $jailId = 'jail_' . bin2hex(random_bytes(12));
        $dir = $this->jailRoot . '/' . $jailId;

        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        @chmod($dir, 0700);

        $hydrateStats = ['asset_count' => 0, 'infected_count' => 0];
        if (
            $fetchRemoteImages
            && $scanner !== null
            && strtolower((string)($scanReport['status'] ?? 'clean')) !== 'infected'
        ) {
            $hydrateStats = $this->hydrateRemoteImagesIntoDir($dir, $jailId, $message, $scanReport, $scanner);
        }

        $sandboxHtml = $this->buildSandboxedDocument($message, $scanReport);

        $meta = [
            'jail_id' => $jailId,
            'user_id' => $userId,
            'message_id' => (string)($message['id'] ?? ''),
            'created_at' => $now,
            'created_iso' => gmdate('Y-m-d\TH:i:s\Z', $now),
            'expires_at' => $expiresAt,
            'expires_iso' => gmdate('Y-m-d\TH:i:s\Z', $expiresAt),
            'ttl_seconds' => $this->ttlSeconds,
            'scan_status' => (string)($scanReport['status'] ?? 'clean'),
            'threats' => (array)($scanReport['threats'] ?? []),
            'clamav' => (array)($scanReport['clamav'] ?? []),
            'rspamd' => (array)($scanReport['rspamd'] ?? []),
            'spam_score' => (float)($scanReport['spam_score'] ?? 0.0),
            'spam_action' => (string)($scanReport['spam_action'] ?? 'no action'),
            'allow_remote_images' => !empty($scanReport['allow_remote_images']),
            'jailed_assets_count' => (int)($scanReport['jailed_assets_count'] ?? $hydrateStats['asset_count']),
        ];

        $metaPath = $dir . '/meta.json';
        $contentPath = $dir . '/content.html';

        file_put_contents($metaPath, json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($metaPath, 0600);

        file_put_contents($contentPath, $sandboxHtml, LOCK_EX);
        @chmod($contentPath, 0600);

        return [
            'jail_id' => $jailId,
            'message_id' => $meta['message_id'],
            'ttl_seconds' => $this->ttlSeconds,
            'expires_at' => $expiresAt,
            'expires_iso' => $meta['expires_iso'],
            'isolated_path' => 'storage/cache/jails/' . $jailId,
            'scan_report' => $scanReport,
            'sandbox_html' => $sandboxHtml,
            'asset_count' => $hydrateStats['asset_count'],
            'infected_image_count' => $hydrateStats['infected_count'],
        ];
    }

    /**
     * Retrieve an active reader jail container verified for the given owner.
     */
    public function get(string $userId, string $jailId): ?array
    {
        $dir = $this->resolveContainedJailDir($jailId);
        if ($dir === null) {
            return null;
        }

        $metaPath = $dir . '/meta.json';
        $contentPath = $dir . '/content.html';

        if (!is_file($metaPath) || is_link($metaPath) || !is_file($contentPath) || is_link($contentPath)) {
            return null;
        }

        $meta = json_decode((string)file_get_contents($metaPath), true);
        if (!is_array($meta) || ($meta['user_id'] ?? '') !== $userId) {
            return null;
        }

        if ((int)($meta['expires_at'] ?? 0) < time()) {
            $this->shredDirectory($dir);
            return null;
        }

        $meta['sandbox_html'] = (string)file_get_contents($contentPath);
        return $meta;
    }

    /**
     * Refresh the sandboxed content inside an existing active jail owned by $userId
     * (e.g., after downloading, ClamAV-scanning, and jailing remote email images).
     */
    public function updateContent(string $userId, string $jailId, array $message, array $scanReport): ?array
    {
        $existing = $this->get($userId, $jailId);
        $dir = $this->resolveContainedJailDir($jailId);
        if ($existing === null || $dir === null) {
            return null;
        }

        $sandboxHtml = $this->buildSandboxedDocument($message, $scanReport);

        $existing['scan_status'] = (string)($scanReport['status'] ?? ($existing['scan_status'] ?? 'clean'));
        $existing['threats'] = (array)($scanReport['threats'] ?? ($existing['threats'] ?? []));
        $existing['clamav'] = (array)($scanReport['clamav'] ?? ($existing['clamav'] ?? []));
        $existing['allow_remote_images'] = !empty($scanReport['allow_remote_images']);
        $existing['jailed_assets_count'] = (int)($scanReport['jailed_assets_count'] ?? 0);
        unset($existing['sandbox_html']);

        $metaPath = $dir . '/meta.json';
        $contentPath = $dir . '/content.html';
        file_put_contents($metaPath, json_encode($existing, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($metaPath, 0600);
        file_put_contents($contentPath, $sandboxHtml, LOCK_EX);
        @chmod($contentPath, 0600);

        return [
            'jail_id' => $jailId,
            'message_id' => (string)($existing['message_id'] ?? ''),
            'ttl_seconds' => (int)($existing['ttl_seconds'] ?? $this->ttlSeconds),
            'expires_at' => (int)($existing['expires_at'] ?? 0),
            'expires_iso' => (string)($existing['expires_iso'] ?? ''),
            'isolated_path' => 'storage/cache/jails/' . $jailId,
            'scan_report' => $scanReport,
            'sandbox_html' => $sandboxHtml,
        ];
    }

    /**
     * Download, ClamAV-scan, and save remote images inside an existing active jail owned by $userId.
     *
     * @param array<string, mixed> $message
     * @param array<string, mixed> $scanReport
     * @return array{jail: array<string, mixed>, asset_count: int, infected_image_count: int}|null
     */
    public function loadRemoteImages(string $userId, string $jailId, array $message, array &$scanReport, MailScanner $scanner): ?array
    {
        $existing = $this->get($userId, $jailId);
        $dir = $this->resolveContainedJailDir($jailId);
        if ($existing === null || $dir === null) {
            return null;
        }

        $stats = $this->hydrateRemoteImagesIntoDir($dir, $jailId, $message, $scanReport, $scanner);
        $updated = $this->updateContent($userId, $jailId, $message, $scanReport);
        if ($updated === null) {
            return null;
        }

        return [
            'jail' => $updated,
            'asset_count' => $stats['asset_count'],
            'infected_image_count' => $stats['infected_count'],
        ];
    }

    /**
     * Persist a ClamAV-scanned, magic-byte-verified image binary inside <jail_id>/assets/<hash>.bin (0600).
     *
     * @return array{id: string, mime: string, ext: string, size: int}|null
     */
    public function saveAsset(string $userId, string $jailId, string $sourceUrl, string $bytes, string $mimeType, string $ext): ?array
    {
        if ($this->get($userId, $jailId) === null) {
            return null;
        }
        $dir = $this->resolveContainedJailDir($jailId);
        if ($dir === null) {
            return null;
        }

        return $this->writeAssetToJailDir($dir, $jailId, $sourceUrl, $bytes, $mimeType, $ext);
    }

    /**
     * @return array{id: string, mime: string, ext: string, size: int}
     */
    private function writeAssetToJailDir(string $jailDir, string $jailId, string $sourceUrl, string $bytes, string $mimeType, string $ext): array
    {
        $assetsDir = $jailDir . '/assets';
        if (!is_dir($assetsDir)) {
            @mkdir($assetsDir, 0700, true);
        }
        @chmod($assetsDir, 0700);

        $assetId = hash('sha256', $sourceUrl . '|' . $jailId);
        $binPath = $assetsDir . '/' . $assetId . '.bin';
        $metaPath = $assetsDir . '/' . $assetId . '.json';

        $meta = [
            'id' => $assetId,
            'mime' => $mimeType,
            'ext' => preg_replace('/[^a-z0-9]/i', '', $ext) ?: 'bin',
            'size' => strlen($bytes),
        ];

        file_put_contents($binPath, $bytes, LOCK_EX);
        @chmod($binPath, 0600);
        file_put_contents($metaPath, json_encode($meta, JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($metaPath, 0600);

        return $meta;
    }

    /**
     * Extract unique non-tracking remote HTTP(S) image URLs held in blocked placeholders or HTML tags.
     *
     * @return list<string>
     */
    public static function extractBlockedImageUrls(string $html): array
    {
        if (trim($html) === '') {
            return [];
        }

        $urls = [];
        $dom = new \DOMDocument('1.0', 'UTF-8');
        $prevErr = libxml_use_internal_errors(true);
        $wrapped = '<!DOCTYPE html><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8"></head><body>'
            . mb_encode_numericentity($html, [0x80, 0x10FFFF, 0, ~0], 'UTF-8')
            . '</body></html>';
        $dom->loadHTML($wrapped, LIBXML_NONET | LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD);
        libxml_clear_errors();
        libxml_use_internal_errors($prevErr);

        $xpath = new \DOMXPath($dom);
        foreach ($xpath->query('//*[@data-blocked-src or @data-nx-remote-img or self::img]') ?: [] as $el) {
            if (!($el instanceof \DOMElement)) {
                continue;
            }
            $classes = preg_split('/\s+/', trim($el->getAttribute('class'))) ?: [];
            if (in_array('nx-tracking-pixel', $classes, true)) {
                continue;
            }
            $raw = $el->getAttribute('data-blocked-src')
                ?: $el->getAttribute('data-nx-remote-img')
                ?: ($el->tagName === 'img' ? $el->getAttribute('src') : '');
            $raw = trim($raw);
            if ($raw === '' || str_starts_with(strtolower($raw), 'data:')) {
                continue;
            }
            $scheme = strtolower((string)(parse_url($raw, PHP_URL_SCHEME) ?? ''));
            $host = parse_url($raw, PHP_URL_HOST);
            if (!in_array($scheme, ['http', 'https'], true) || !is_string($host) || $host === '') {
                continue;
            }
            if (!in_array($raw, $urls, true)) {
                $urls[] = $raw;
                if (count($urls) >= 20) {
                    break;
                }
            }
        }

        return $urls;
    }

    /**
     * Download remote images via SSRF-safe HttpClient, scan through ClamAV, verify magic bytes/dimensions
     * (<=4096x4096, <=5MB), store 0600 files in <jailDir>/assets/, and rebuild sanitized_html.
     *
     * @param array<string, mixed> $message
     * @param array<string, mixed> $scanReport
     * @return array{asset_count: int, infected_count: int}
     */
    private function hydrateRemoteImagesIntoDir(string $jailDir, string $jailId, array $message, array &$scanReport, MailScanner $scanner): array
    {
        $sourceHtml = trim((string)($message['body_html'] ?? '')) !== ''
            ? (string)$message['body_html']
            : '<p>' . nl2br(htmlspecialchars((string)($message['body_text'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8')) . '</p>';

        $htmlToInspect = (string)($scanReport['sanitized_html'] ?? '') !== '' ? (string)$scanReport['sanitized_html'] : $sourceHtml;
        $candidateUrls = self::extractBlockedImageUrls($htmlToInspect);
        $hasBlockedInline = str_contains($htmlToInspect, 'data-blocked-inline');
        if ($candidateUrls === [] && !$hasBlockedInline) {
            return ['asset_count' => 0, 'infected_count' => 0];
        }

        $client = $this->imageHttpClient ?? new HttpClient(8, 4, false);
        $downloaded = [];
        foreach ($candidateUrls as $url) {
            try {
                $resp = $client->fetchBinary($url, MailScanner::MAX_IMAGE_BYTES, 5, true);
                if ($resp['status'] >= 200 && $resp['status'] < 400 && $resp['body'] !== '') {
                    $downloaded[$url] = $resp['body'];
                }
            } catch (\Throwable) {
                // Keep individual failed/SSRF-blocked image safely neutralized without breaking the message
            }
        }

        $resolvedAssets = [];
        $infectedCount = 0;

        if ($downloaded !== []) {
            $avReport = $scanner->scanBinaryAssets($downloaded);
            foreach ($downloaded as $url => $rawBytes) {
                $avEntry = $avReport['results'][$url] ?? ['clean' => true, 'signature' => null];
                if (empty($avEntry['clean'])) {
                    $infectedCount++;
                    continue;
                }
                $verified = MailScanner::verifyRasterImage($rawBytes);
                if ($verified === null) {
                    continue;
                }
                $saved = $this->writeAssetToJailDir($jailDir, $jailId, $url, $verified['bytes'], $verified['mime'], $verified['ext']);
                $resolvedAssets[$url] = [
                    'src' => 'data:' . $verified['mime'] . ';base64,' . base64_encode($verified['bytes']),
                    'asset_id' => $saved['id'],
                ];
            }

            if ($avReport['infected_count'] > 0) {
                $scanReport['status'] = 'infected';
                $scanReport['threats'] = array_values(array_unique(array_merge((array)($scanReport['threats'] ?? []), $avReport['threats'])));
                if (is_array($scanReport['clamav'] ?? null)) {
                    $scanReport['clamav']['infected'] = true;
                    $scanReport['clamav']['signature'] = $scanReport['clamav']['signature'] ?? ($avReport['threats'][0] ?? 'Remote.Image.Threat');
                }
            }
        }

        $scanReport['jailed_assets_count'] = count($resolvedAssets);
        $scanReport['allow_remote_images'] = count($resolvedAssets) > 0;
        $scanReport['sanitized_html'] = $scanner->sanitizeHtml($sourceHtml, true, $resolvedAssets);

        return [
            'asset_count' => count($resolvedAssets),
            'infected_count' => $infectedCount,
        ];
    }

    /**
     * Retrieve a scanned raster asset binary owned by $userId from an active reader jail.
     *
     * @return array{id: string, mime: string, ext: string, size: int, bytes: string}|null
     */
    public function getAsset(string $userId, string $jailId, string $assetId): ?array
    {
        if (!preg_match('/^[a-f0-9]{16,64}$/', $assetId)) {
            return null;
        }
        if ($this->get($userId, $jailId) === null) {
            return null;
        }
        $dir = $this->resolveContainedJailDir($jailId);
        if ($dir === null) {
            return null;
        }

        $assetsReal = realpath($dir . '/assets');
        if ($assetsReal === false) {
            return null;
        }

        $binPath = $assetsReal . '/' . $assetId . '.bin';
        $metaPath = $assetsReal . '/' . $assetId . '.json';
        if (!is_file($binPath) || is_link($binPath) || !is_file($metaPath) || is_link($metaPath)) {
            return null;
        }
        $binReal = realpath($binPath);
        if ($binReal === false || !str_starts_with($binReal, $assetsReal . DIRECTORY_SEPARATOR)) {
            return null;
        }

        $meta = json_decode((string)file_get_contents($metaPath), true);
        if (!is_array($meta) || empty($meta['mime'])) {
            return null;
        }

        $bytes = file_get_contents($binReal);
        if (!is_string($bytes)) {
            return null;
        }

        return [
            'id' => $assetId,
            'mime' => (string)$meta['mime'],
            'ext' => (string)($meta['ext'] ?? 'bin'),
            'size' => strlen($bytes),
            'bytes' => $bytes,
        ];
    }

    /**
     * Immediately shred and tear down the reader jail when the user closes or exits the message.
     */
    public function destroy(string $userId, string $jailId): bool
    {
        $dir = $this->resolveContainedJailDir($jailId);
        if ($dir === null) {
            return false;
        }

        $metaPath = $dir . '/meta.json';
        if (!is_file($metaPath) || is_link($metaPath)) {
            return false;
        }
        $meta = json_decode((string)file_get_contents($metaPath), true);
        if (!is_array($meta) || ($meta['user_id'] ?? '') !== $userId) {
            return false;
        }

        return $this->shredDirectory($dir);
    }

    /**
     * Destroy all active jails belonging to a specific user (e.g., before opening a new message).
     */
    public function destroyAllForUser(string $userId): int
    {
        if (!is_dir($this->jailRoot)) {
            return 0;
        }

        $count = 0;
        foreach (glob($this->jailRoot . '/jail_*') ?: [] as $dir) {
            if (!is_dir($dir)) {
                continue;
            }
            $metaPath = $dir . '/meta.json';
            $meta = is_file($metaPath) ? json_decode((string)file_get_contents($metaPath), true) : null;
            if (is_array($meta) && ($meta['user_id'] ?? '') === $userId) {
                if ($this->shredDirectory($dir)) {
                    $count++;
                }
            }
        }

        return $count;
    }

    /**
     * Reap expired jail containers left over from interrupted client sessions.
     */
    public function pruneExpired(?int $now = null): int
    {
        if (!is_dir($this->jailRoot)) {
            return 0;
        }

        $now = $now ?? time();
        $pruned = 0;

        foreach (glob($this->jailRoot . '/jail_*') ?: [] as $dir) {
            if (!is_dir($dir)) {
                continue;
            }

            $metaPath = $dir . '/meta.json';
            $meta = is_file($metaPath) ? json_decode((string)file_get_contents($metaPath), true) : null;

            if (!is_array($meta) || (int)($meta['expires_at'] ?? 0) < $now) {
                if ($this->shredDirectory($dir)) {
                    $pruned++;
                }
            }
        }

        return $pruned;
    }

    public function buildSandboxedDocument(array $message, array $scanReport): string
    {
        $status = (string)($scanReport['status'] ?? 'clean');
        $threats = (array)($scanReport['threats'] ?? []);
        $sanitizedBody = (string)($scanReport['sanitized_html'] ?? '<p>(Empty message)</p>');

        $warningHtml = '';
        if ($status !== 'clean' && !empty($threats)) {
            $items = '';
            foreach ($threats as $threat) {
                $items .= '<li>' . htmlspecialchars((string)$threat, ENT_QUOTES | ENT_HTML5, 'UTF-8') . '</li>';
            }
            $bg = $status === 'infected' ? '#fff1f2' : '#fffbeb';
            $border = $status === 'infected' ? '#fda4af' : '#fcd34d';
            $color = $status === 'infected' ? '#9f1239' : '#92400e';
            $label = $status === 'infected'
                ? 'AV Scanner Quarantined Threats (Neutralized Before Render)'
                : 'Suspicious Indicators Neutralized Inside Jail';

            $warningHtml = '<div style="margin:0 0 16px 0;padding:12px 14px;border-radius:8px;background:' . $bg . ';border:1px solid ' . $border . ';color:' . $color . ';font-size:13px;">'
                . '<strong>' . $label . ':</strong>'
                . '<ul style="margin:6px 0 0 18px;padding:0;">' . $items . '</ul>'
                . '</div>';
        }

        $attachments = (array)($message['attachments'] ?? []);
        $attHtml = '';
        if (!empty($attachments)) {
            $pills = [];
            $gallery = [];
            foreach ($attachments as $att) {
                if (is_object($att)) {
                    $att = (array)$att;
                }
                $name = is_array($att) ? (string)($att['name'] ?? 'attachment') : (is_scalar($att) ? (string)$att : 'attachment');
                $sizeBytes = is_array($att) ? (int)($att['size'] ?? 0) : 0;
                $sizeLabel = $sizeBytes >= 1048576
                    ? number_format($sizeBytes / 1048576, 1) . ' MB'
                    : ($sizeBytes >= 1024 ? round($sizeBytes / 1024) . ' KB' : ($sizeBytes > 0 ? $sizeBytes . ' B' : ''));
                $escapedName = htmlspecialchars($name, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                $preview = is_array($att) ? (string)($att['preview_data_uri'] ?? '') : '';

                if (
                    $status !== 'infected'
                    && $preview !== ''
                    && preg_match('/^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+\/=]+$/', $preview) === 1
                ) {
                    $metaText = $escapedName . ($sizeLabel !== '' ? ' · ' . $sizeLabel : '');
                    $gallery[] = '<figure class="nx-att-image-card">'
                        . '<img src="' . $preview . '" alt="' . $escapedName . '">'
                        . '<figcaption>' . $metaText . '</figcaption>'
                        . '</figure>';
                } else {
                    $metaText = $escapedName . ($sizeLabel !== '' ? ' · ' . $sizeLabel : '') . ' (Execution Blocked)';
                    $pills[] = '<span style="display:inline-block;padding:4px 10px;border-radius:999px;background:#f1f5f9;border:1px solid #cbd5e1;font-size:12px;color:#334155;">'
                        . $metaText . '</span>';
                }
            }
            $attHtml = '<div style="margin-top:18px;padding-top:12px;border-top:1px solid #e2e8f0;">';
            if (!empty($gallery)) {
                $attHtml .= '<div class="nx-att-gallery">' . implode('', $gallery) . '</div>';
            }
            if (!empty($pills)) {
                $attHtml .= '<div style="display:flex;gap:8px;flex-wrap:wrap;' . (!empty($gallery) ? 'margin-top:10px;' : '') . '">'
                    . implode(' ', $pills) . '</div>';
            }
            $attHtml .= '</div>';
        }

        return '<!DOCTYPE html><html lang="en"><head>'
            . '<meta charset="UTF-8">'
            . '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src \'self\' data:; base-uri \'none\'; form-action \'none\';">'
            . '<style>'
            . 'body{margin:0;padding:20px 24px;font-family:"Segoe UI",system-ui,-apple-system,sans-serif;font-size:14.5px;line-height:1.62;color:#0f172a;background:#ffffff;word-break:break-word;}'
            . ':where(.nx-mail-content a){color:#0369a1;text-decoration:underline;}'
            . 'pre,code{font-family:Consolas,Menlo,monospace;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:2px 6px;font-size:13px;}'
            . 'pre{padding:12px;overflow-x:auto;}'
            . 'blockquote{margin:12px 0;padding:8px 14px;border-left:3px solid #94a3b8;color:#475569;background:#f8fafc;}'
            . '.nx-mail-content{overflow-x:auto;}'
            . '.nx-mail-content img{max-width:100%;height:auto;border:0;}'
            . '.nx-mail-content img.nx-blocked-img{min-width:24px;min-height:24px;background:#f8fafc;border:1px dashed #cbd5e1;border-radius:6px;padding:4px;}'
            . '.nx-mail-content table{border-collapse:collapse;max-width:100%;}'
            . '.nx-remote-img-chip{display:inline-flex;align-items:center;padding:3px 9px;margin:2px 0;border-radius:6px;background:#f8fafc;border:1px dashed #cbd5e1;color:#64748b;font-size:12px;}'
            . '.nx-tracking-pixel{display:none;}'
            . '.nx-att-gallery{display:flex;flex-wrap:wrap;gap:12px;}'
            . '.nx-att-image-card{margin:0;padding:8px;border:1px solid #e2e8f0;border-radius:10px;background:#f8fafc;max-width:100%;}'
            . '.nx-att-image-card img{display:block;max-width:100%;max-height:520px;width:auto;height:auto;border-radius:6px;}'
            . '.nx-att-image-card figcaption{margin-top:6px;font-size:12px;color:#475569;}'
            . '</style></head><body>'
            . $warningHtml
            . '<div class="nx-mail-content">' . $sanitizedBody . '</div>'
            . $attHtml
            . '</body></html>';
    }

    private function resolveContainedJailDir(string $jailId): ?string
    {
        if (!$this->isValidJailId($jailId)) {
            return null;
        }

        $rootReal = realpath($this->jailRoot);
        $dir = $this->jailRoot . '/' . $jailId;
        if ($rootReal === false || !is_dir($dir) || is_link($dir)) {
            return null;
        }

        $dirReal = realpath($dir);
        if ($dirReal === false || !str_starts_with($dirReal, $rootReal . DIRECTORY_SEPARATOR)) {
            return null;
        }

        return $dirReal;
    }

    private function isValidJailId(string $jailId): bool
    {
        return (bool)preg_match('/^jail_[a-f0-9]{24}$/', $jailId);
    }

    private function shredDirectory(string $dir): bool
    {
        if (!is_dir($dir) || is_link($dir)) {
            return false;
        }

        $rootReal = realpath($this->jailRoot);
        $dirReal = realpath($dir);
        if ($rootReal === false || $dirReal === false || !str_starts_with($dirReal, $rootReal . DIRECTORY_SEPARATOR)) {
            return false;
        }

        foreach (scandir($dirReal) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $path = $dirReal . DIRECTORY_SEPARATOR . $entry;
            if (is_link($path)) {
                @unlink($path);
                continue;
            }
            if (is_dir($path)) {
                $this->shredDirectory($path);
                continue;
            }
            if (is_file($path)) {
                $size = max(64, (int)@filesize($path));
                @file_put_contents($path, random_bytes(min($size, 8192)), LOCK_EX);
                @unlink($path);
            }
        }

        return @rmdir($dirReal);
    }
}


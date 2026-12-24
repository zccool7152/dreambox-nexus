<?php
declare(strict_types=1);

namespace Nexus\Panel\Mail;

use InvalidArgumentException;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use RuntimeException;

/**
 * Declarative Mail Stack Template Engine (Postfix / Dovecot / SpamAssassin / DKIM)
 *
 * Compiles strictly validated domain mail specs into deterministic config maps,
 * blocks alias/forwarder loops (direct self-loops and transitive multi-hop cycles),
 * refuses plaintext mailbox passwords, generates 2048-bit RSA DKIM keys, and builds
 * MX/SPF/DKIM/DMARC DNS records for idempotent Cloudflare DNS dry-run sync.
 */
class MailTemplateEngine
{
    public const EMAIL_PATTERN = '/^[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/';
    public const HASH_PATTERN = '/^(\{ARGON2ID\}|\{SHA512-CRYPT\}|\{BLF-CRYPT\}|\$argon2id\$|\$6\$|\$2y\$).{20,}$/';
    public const DKIM_SELECTOR_PATTERN = '/^[a-z0-9][a-z0-9_-]{0,31}$/';
    public const SPAM_ACTIONS = ['tag', 'quarantine', 'reject'];
    public const SPF_POLICIES = ['~all', '-all', '?all'];
    public const DMARC_POLICIES = ['none', 'quarantine', 'reject'];

    public static function validateEmail(string $email, ?string $requiredDomain = null): string
    {
        $e = strtolower(trim($email));
        if ($e === '' || preg_match('/[\r\n\0:;,]/', $e) === 1 || preg_match(self::EMAIL_PATTERN, $e) !== 1) {
            throw new InvalidArgumentException("Invalid email address '{$email}'.");
        }
        if ($requiredDomain !== null && $requiredDomain !== '') {
            $dom = substr(strrchr($e, '@') ?: '', 1);
            if ($dom !== strtolower(trim($requiredDomain))) {
                throw new InvalidArgumentException("Email '{$e}' must belong to domain '{$requiredDomain}'.");
            }
        }
        return $e;
    }

    /**
     * Detect direct self-loops and multi-hop cycles across combined alias & forwarder mappings.
     *
     * @param array<string, list<string>> $edges Map of source email -> destination email list
     */
    public static function detectForwarderLoops(array $edges): void
    {
        // 0 = unvisited, 1 = visiting (on stack), 2 = done
        $state = [];
        $stack = [];

        $dfs = static function (string $node) use (&$dfs, &$state, &$stack, $edges): void {
            $state[$node] = 1;
            $stack[] = $node;
            foreach ($edges[$node] ?? [] as $next) {
                $nextState = $state[$next] ?? 0;
                if ($nextState === 1) {
                    $cycleStart = array_search($next, $stack, true);
                    $cycle = $cycleStart !== false ? array_slice($stack, (int)$cycleStart) : [$node];
                    $cycle[] = $next;
                    throw new InvalidArgumentException('Forwarder/alias loop detected: ' . implode(' -> ', $cycle));
                }
                if ($nextState === 0 && isset($edges[$next])) {
                    $dfs($next);
                }
            }
            array_pop($stack);
            $state[$node] = 2;
        };

        foreach (array_keys($edges) as $src) {
            if (($state[$src] ?? 0) === 0) {
                $dfs($src);
            }
        }
    }

    /**
     * Validate and normalize a full domain mail specification.
     *
     * @param array<string, mixed> $spec
     * @return array<string, mixed>
     */
    public static function validateDomainSpec(string $domain, array $spec): array
    {
        $domain = strtolower(trim($domain));
        if ($domain === '' || preg_match(VhostTemplateEngine::FQDN_PATTERN, $domain) !== 1) {
            throw new InvalidArgumentException("Invalid mail domain '{$domain}'.");
        }
        if (in_array($domain, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
            throw new InvalidArgumentException("Domain '{$domain}' is reserved for the control plane.");
        }

        // Mailboxes
        $mailboxes = [];
        $seenEmail = [];
        foreach ((array)($spec['mailboxes'] ?? []) as $mb) {
            if (!is_array($mb)) {
                throw new InvalidArgumentException('Each mailbox entry must be an object.');
            }
            $email = self::validateEmail((string)($mb['email'] ?? ''), $domain);
            if (isset($seenEmail[$email])) {
                throw new InvalidArgumentException("Duplicate mailbox '{$email}'.");
            }
            $seenEmail[$email] = true;

            $pwHash = (string)($mb['password_hash'] ?? '');
            if ($pwHash === '' || preg_match('/[\r\n\0:]/', $pwHash) === 1 || preg_match(self::HASH_PATTERN, $pwHash) !== 1) {
                throw new InvalidArgumentException("Mailbox '{$email}' password_hash must be securely hashed (Argon2id/SHA512-CRYPT/BLF-CRYPT); plaintext passwords are rejected.");
            }

            $quotaMb = (int)($mb['quota_mb'] ?? 1024);
            if ($quotaMb < 10 || $quotaMb > 102400) {
                throw new InvalidArgumentException("Mailbox '{$email}' quota_mb must be between 10 and 102400.");
            }

            $status = strtolower(trim((string)($mb['status'] ?? 'active')));
            if (!in_array($status, ['active', 'suspended'], true)) {
                throw new InvalidArgumentException("Invalid mailbox status '{$status}'.");
            }

            $mailboxes[] = [
                'email' => $email,
                'password_hash' => $pwHash,
                'quota_mb' => $quotaMb,
                'status' => $status,
            ];
        }
        usort($mailboxes, static fn (array $a, array $b): int => strcmp((string)$a['email'], (string)$b['email']));

        // Combined graph for loop detection
        $edges = [];
        $addEdge = static function (string $src, array $dests) use (&$edges): void {
            if (!isset($edges[$src])) {
                $edges[$src] = [];
            }
            foreach ($dests as $d) {
                if (!in_array($d, $edges[$src], true)) {
                    $edges[$src][] = $d;
                }
            }
        };

        // Aliases
        $aliases = [];
        foreach ((array)($spec['aliases'] ?? []) as $al) {
            if (!is_array($al)) {
                throw new InvalidArgumentException('Each alias entry must be an object.');
            }
            $src = self::validateEmail((string)($al['source'] ?? ''), $domain);
            $rawDests = is_array($al['destinations'] ?? null) ? $al['destinations'] : preg_split('/[\s,]+/', (string)($al['destinations'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
            $dests = [];
            foreach ((array)$rawDests as $d) {
                $de = self::validateEmail((string)$d);
                if (!in_array($de, $dests, true)) {
                    $dests[] = $de;
                }
            }
            if ($dests === []) {
                throw new InvalidArgumentException("Alias '{$src}' must specify at least one destination.");
            }
            sort($dests);
            $aliases[] = ['source' => $src, 'destinations' => $dests];
            $addEdge($src, $dests);
        }
        usort($aliases, static fn (array $a, array $b): int => strcmp((string)$a['source'], (string)$b['source']));

        // Forwarders
        $forwarders = [];
        foreach ((array)($spec['forwarders'] ?? []) as $fw) {
            if (!is_array($fw)) {
                throw new InvalidArgumentException('Each forwarder entry must be an object.');
            }
            $src = self::validateEmail((string)($fw['source'] ?? ''), $domain);
            $rawTargets = is_array($fw['targets'] ?? null) ? $fw['targets'] : preg_split('/[\s,]+/', (string)($fw['targets'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
            $targets = [];
            foreach ((array)$rawTargets as $t) {
                $te = self::validateEmail((string)$t);
                if (!in_array($te, $targets, true)) {
                    $targets[] = $te;
                }
            }
            if ($targets === []) {
                throw new InvalidArgumentException("Forwarder '{$src}' must specify at least one target.");
            }
            sort($targets);
            $forwarders[] = ['source' => $src, 'targets' => $targets];
            $addEdge($src, $targets);
        }
        usort($forwarders, static fn (array $a, array $b): int => strcmp((string)$a['source'], (string)$b['source']));

        // Reject all direct and transitive alias/forwarder loops
        self::detectForwarderLoops($edges);

        // Autoresponders
        $autoresponders = [];
        foreach ((array)($spec['autoresponders'] ?? []) as $ar) {
            if (!is_array($ar)) {
                throw new InvalidArgumentException('Each autoresponder entry must be an object.');
            }
            $email = self::validateEmail((string)($ar['email'] ?? ''), $domain);
            $enabled = !empty($ar['enabled']);
            $subject = trim((string)($ar['subject'] ?? ''));
            $body = (string)($ar['body'] ?? '');
            if ($enabled && ($subject === '' || strlen($subject) > 150 || preg_match('/[\r\n\0]/', $subject) === 1)) {
                throw new InvalidArgumentException("Autoresponder subject for '{$email}' must be 1..150 characters with no newlines.");
            }
            if (strlen($body) > 4000 || str_contains($body, "\0")) {
                throw new InvalidArgumentException("Autoresponder body for '{$email}' exceeds 4000 bytes or contains NUL.");
            }
            $startDate = trim((string)($ar['start_date'] ?? ''));
            $endDate = trim((string)($ar['end_date'] ?? ''));
            if ($startDate !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $startDate) !== 1) {
                throw new InvalidArgumentException("Invalid autoresponder start_date '{$startDate}'.");
            }
            if ($endDate !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $endDate) !== 1) {
                throw new InvalidArgumentException("Invalid autoresponder end_date '{$endDate}'.");
            }
            $autoresponders[] = [
                'email' => $email,
                'enabled' => $enabled,
                'subject' => $subject,
                'body' => $body,
                'start_date' => $startDate,
                'end_date' => $endDate,
            ];
        }
        usort($autoresponders, static fn (array $a, array $b): int => strcmp((string)$a['email'], (string)$b['email']));

        // SpamAssassin policy
        $rawSpam = is_array($spec['spam_policy'] ?? null) ? $spec['spam_policy'] : [];
        $spamEnabled = array_key_exists('enabled', $rawSpam) ? !empty($rawSpam['enabled']) : true;
        $score = isset($rawSpam['required_score']) ? (float)$rawSpam['required_score'] : 5.0;
        if ($score < 1.0 || $score > 15.0) {
            throw new InvalidArgumentException('SpamAssassin required_score must be between 1.0 and 15.0.');
        }
        $action = strtolower(trim((string)($rawSpam['action'] ?? 'tag')));
        if (!in_array($action, self::SPAM_ACTIONS, true)) {
            throw new InvalidArgumentException("Invalid SpamAssassin action '{$action}'.");
        }
        $greylisting = !empty($rawSpam['greylisting']);
        $allowlist = self::validateSenderList($rawSpam['allowlist'] ?? [], 'allowlist');
        $blocklist = self::validateSenderList($rawSpam['blocklist'] ?? [], 'blocklist');

        return [
            'domain' => $domain,
            'mailboxes' => $mailboxes,
            'aliases' => $aliases,
            'forwarders' => $forwarders,
            'autoresponders' => $autoresponders,
            'spam_policy' => [
                'enabled' => $spamEnabled,
                'required_score' => round($score, 1),
                'action' => $action,
                'greylisting' => $greylisting,
                'allowlist' => $allowlist,
                'blocklist' => $blocklist,
            ],
        ];
    }

    /**
     * Render deterministic Postfix/Dovecot/SpamAssassin config files and SHA-256 diff_hash.
     *
     * @param array<string, mixed> $validatedSpec
     * @return array{files: array<string, string>, preview: array<string, string>, diff_hash: string}
     */
    public static function renderConfigs(array $validatedSpec): array
    {
        $domain = (string)$validatedSpec['domain'];
        $mailboxes = (array)($validatedSpec['mailboxes'] ?? []);
        $aliases = (array)($validatedSpec['aliases'] ?? []);
        $forwarders = (array)($validatedSpec['forwarders'] ?? []);
        $autoresponders = (array)($validatedSpec['autoresponders'] ?? []);
        $spam = (array)($validatedSpec['spam_policy'] ?? []);

        $vdomains = "# Managed by DBPanel MailTemplateEngine (do not edit manually)\n{$domain} OK\n";

        $vmailboxLines = ['# Managed by DBPanel MailTemplateEngine'];
        $dovecotLines = ['# Managed by DBPanel MailTemplateEngine'];
        $dovecotPreviewLines = ['# Managed by DBPanel MailTemplateEngine'];
        foreach ($mailboxes as $mb) {
            if (($mb['status'] ?? 'active') !== 'active') {
                continue;
            }
            $email = (string)$mb['email'];
            $local = substr($email, 0, (int)strpos($email, '@'));
            $quotaMb = (int)$mb['quota_mb'];
            $hash = (string)$mb['password_hash'];
            $vmailboxLines[] = "{$email} {$domain}/{$local}/";
            $dovecotLines[] = "{$email}:{$hash}:5000:5000::/var/mail/vhosts/{$domain}/{$local}::userdb_quota_rule=*:storage={$quotaMb}M";
            $dovecotPreviewLines[] = "{$email}:[REDACTED_HASH]:5000:5000::/var/mail/vhosts/{$domain}/{$local}::userdb_quota_rule=*:storage={$quotaMb}M";
        }

        $aliasMap = [];
        foreach ($aliases as $al) {
            $src = (string)$al['source'];
            $aliasMap[$src] = array_values(array_unique(array_merge($aliasMap[$src] ?? [], (array)$al['destinations'])));
        }
        foreach ($forwarders as $fw) {
            $src = (string)$fw['source'];
            $aliasMap[$src] = array_values(array_unique(array_merge($aliasMap[$src] ?? [], (array)$fw['targets'])));
        }
        ksort($aliasMap);

        $valiasLines = ['# Managed by DBPanel MailTemplateEngine'];
        foreach ($aliasMap as $src => $dests) {
            sort($dests);
            $valiasLines[] = "{$src} " . implode(',', $dests);
        }

        $saLines = [
            "# Managed by DBPanel SpamAssassin policy for {$domain}",
            'required_score ' . number_format((float)($spam['required_score'] ?? 5.0), 1, '.', ''),
            '# dbpanel_enabled: ' . (!empty($spam['enabled']) ? 'true' : 'false'),
            '# dbpanel_action: ' . (string)($spam['action'] ?? 'tag'),
            '# dbpanel_greylisting: ' . (!empty($spam['greylisting']) ? 'true' : 'false'),
        ];
        if (($spam['action'] ?? 'tag') === 'tag') {
            $saLines[] = 'rewrite_header Subject [SPAM]';
        }
        foreach ((array)($spam['allowlist'] ?? []) as $wl) {
            $saLines[] = "whitelist_from {$wl}";
        }
        foreach ((array)($spam['blocklist'] ?? []) as $bl) {
            $saLines[] = "blacklist_from {$bl}";
        }

        $autoJson = json_encode($autoresponders, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        $files = [
            'postfix_vdomains' => $vdomains,
            'postfix_vmailbox' => implode("\n", $vmailboxLines) . "\n",
            'postfix_valias' => implode("\n", $valiasLines) . "\n",
            'dovecot_passwd' => implode("\n", $dovecotLines) . "\n",
            'spamassassin_local.cf' => implode("\n", $saLines) . "\n",
            'autoresponders.json' => ($autoJson === false ? '[]' : $autoJson) . "\n",
        ];
        $preview = $files;
        $preview['dovecot_passwd'] = implode("\n", $dovecotPreviewLines) . "\n";

        $diffHash = hash('sha256', (string)json_encode($files, JSON_UNESCAPED_SLASHES));

        return [
            'files' => $files,
            'preview' => $preview,
            'diff_hash' => $diffHash,
        ];
    }

    /**
     * Generate a 2048-bit RSA DKIM keypair using native PHP OpenSSL.
     *
     * @return array{private_pem: string, public_pem: string, dns_public_key: string}
     */
    public static function generateDkimKeyPair(): array
    {
        $res = @openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($res === false) {
            throw new RuntimeException('Failed to generate 2048-bit RSA DKIM keypair via OpenSSL.');
        }
        $privatePem = '';
        if (!openssl_pkey_export($res, $privatePem)) {
            throw new RuntimeException('Failed to export DKIM private key.');
        }
        $details = openssl_pkey_get_details($res);
        $publicPem = (string)($details['key'] ?? '');
        if ($publicPem === '') {
            throw new RuntimeException('Failed to extract DKIM public key.');
        }
        $dnsKey = preg_replace('/-----(BEGIN|END) PUBLIC KEY-----|\s+/', '', $publicPem) ?? '';

        return [
            'private_pem' => $privatePem,
            'public_pem' => $publicPem,
            'dns_public_key' => $dnsKey,
        ];
    }

    /**
     * Build MX, SPF, DKIM, and DMARC records compatible with CloudflareDnsService::computeDiff().
     *
     * @return list<array{type: string, name: string, content: string, ttl: int, proxied: bool, priority: ?int, comment: string}>
     */
    public static function buildDnsRecords(
        string $domain,
        string $selector,
        string $dkimDnsPublicKey,
        ?string $mailHost = null,
        string $spfAll = '~all',
        string $dmarcPolicy = 'quarantine',
        ?string $dmarcRua = null
    ): array {
        $domain = strtolower(trim($domain));
        if (preg_match(VhostTemplateEngine::FQDN_PATTERN, $domain) !== 1) {
            throw new InvalidArgumentException("Invalid mail domain '{$domain}'.");
        }
        $selector = strtolower(trim($selector));
        if (preg_match(self::DKIM_SELECTOR_PATTERN, $selector) !== 1) {
            throw new InvalidArgumentException("Invalid DKIM selector '{$selector}'.");
        }
        if (!in_array($spfAll, self::SPF_POLICIES, true)) {
            throw new InvalidArgumentException("Invalid SPF policy '{$spfAll}'.");
        }
        if (!in_array($dmarcPolicy, self::DMARC_POLICIES, true)) {
            throw new InvalidArgumentException("Invalid DMARC policy '{$dmarcPolicy}'.");
        }

        $mxTarget = strtolower(trim($mailHost !== null && $mailHost !== '' ? $mailHost : ('mail.' . $domain)));
        if (preg_match(VhostTemplateEngine::FQDN_PATTERN, $mxTarget) !== 1) {
            throw new InvalidArgumentException("Invalid mail host FQDN '{$mxTarget}'.");
        }
        $rua = $dmarcRua !== null && $dmarcRua !== '' ? self::validateEmail($dmarcRua) : ('postmaster@' . $domain);
        $cleanKey = preg_replace('/\s+/', '', trim($dkimDnsPublicKey)) ?? '';
        if ($cleanKey === '') {
            throw new InvalidArgumentException('DKIM DNS public key cannot be empty.');
        }

        return [
            [
                'type' => 'MX',
                'name' => $domain,
                'content' => $mxTarget,
                'ttl' => 300,
                'proxied' => false,
                'priority' => 10,
                'comment' => 'DBPanel Mail MX',
            ],
            [
                'type' => 'TXT',
                'name' => $domain,
                'content' => "v=spf1 mx a {$spfAll}",
                'ttl' => 300,
                'proxied' => false,
                'priority' => null,
                'comment' => 'DBPanel Mail SPF',
            ],
            [
                'type' => 'TXT',
                'name' => "{$selector}._domainkey.{$domain}",
                'content' => "v=DKIM1; k=rsa; p={$cleanKey}",
                'ttl' => 300,
                'proxied' => false,
                'priority' => null,
                'comment' => 'DBPanel Mail DKIM',
            ],
            [
                'type' => 'TXT',
                'name' => "_dmarc.{$domain}",
                'content' => "v=DMARC1; p={$dmarcPolicy}; rua=mailto:{$rua}; adkim=r; aspf=r",
                'ttl' => 300,
                'proxied' => false,
                'priority' => null,
                'comment' => 'DBPanel Mail DMARC',
            ],
        ];
    }

    /**
     * @param mixed $rawList
     * @return list<string>
     */
    private static function validateSenderList(mixed $rawList, string $label): array
    {
        if ($rawList === null || $rawList === '' || $rawList === []) {
            return [];
        }
        $list = is_array($rawList) ? $rawList : preg_split('/[\s,]+/', (string)$rawList, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($list) || count($list) > 50) {
            throw new InvalidArgumentException("SpamAssassin {$label} accepts at most 50 entries.");
        }
        $out = [];
        foreach ($list as $entry) {
            $item = strtolower(trim((string)$entry));
            if ($item === '') {
                continue;
            }
            if (preg_match('/[\r\n\0;|&`$<>]/', $item) === 1) {
                throw new InvalidArgumentException("Invalid characters in SpamAssassin {$label} entry '{$item}'.");
            }
            $isEmail = preg_match(self::EMAIL_PATTERN, $item) === 1;
            $isWildDom = preg_match('/^\*?@?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $item) === 1;
            if (!$isEmail && !$isWildDom) {
                throw new InvalidArgumentException("Invalid SpamAssassin {$label} entry '{$item}'.");
            }
            if (!in_array($item, $out, true)) {
                $out[] = $item;
            }
        }
        sort($out);
        return $out;
    }
}

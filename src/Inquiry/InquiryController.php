<?php
declare(strict_types=1);

namespace Nexus\Inquiry;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Auth\UserRepository;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Crypto\Crypto;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Mail\MailRepository;
use Nexus\Mail\MailScanner;
use Nexus\Security\Csrf;
use Nexus\Security\DataMasker;
use Nexus\Security\Session;
use Nexus\Security\Validator;
use Nexus\View\View;

/**
 * Zero-Trust Executive Briefing Vault & Interactive Security Sandbox Controller
 */
class InquiryController
{
    private InquiryRepository $inquiryRepo;
    private Auth $auth;
    private UserRepository $userRepo;
    private RoleManager $roleMgr;
    private ?Database $db;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private MailScanner $scanner;
    private ?MailRepository $mailRepo;
    private string $rateStoragePath;
    private int $submitMaxAttempts;
    private int $submitDecaySeconds;
    private int $sandboxMaxAttempts;
    private int $sandboxDecaySeconds;

    public function __construct(
        InquiryRepository $inquiryRepo,
        Auth $auth,
        UserRepository $userRepo,
        RoleManager $roleMgr,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session,
        ?MailScanner $scanner = null,
        ?MailRepository $mailRepo = null,
        ?string $rateStoragePath = null,
        int $submitMaxAttempts = 5,
        int $submitDecaySeconds = 900,
        int $sandboxMaxAttempts = 25,
        int $sandboxDecaySeconds = 60
    ) {
        $this->inquiryRepo = $inquiryRepo;
        $this->auth = $auth;
        $this->userRepo = $userRepo;
        $this->roleMgr = $roleMgr;
        $this->db = $db;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->scanner = $scanner ?? new MailScanner();
        $this->mailRepo = $mailRepo;
        $this->rateStoragePath = $rateStoragePath ?? (dirname(__DIR__, 2) . '/storage/cache');
        $this->submitMaxAttempts = $submitMaxAttempts;
        $this->submitDecaySeconds = $submitDecaySeconds;
        $this->sandboxMaxAttempts = $sandboxMaxAttempts;
        $this->sandboxDecaySeconds = $sandboxDecaySeconds;
    }

    /**
     * POST /api/v1/inquiries — Capture, scan, encrypt, and hash-chain an executive briefing inquiry.
     */
    public function submit(Request $request): Response
    {
        // 1. Verify active session & timing-safe HMAC CSRF token
        $this->session->start();
        $sessionId = $this->session->getId();
        if (!$this->csrf->verifyRequest($request, $sessionId, false)) {
            return Response::error(
                'CSRF security token validation failed or expired. Please refresh and retry.',
                ['csrf' => ['Invalid or missing CSRF token.']],
                419,
                [],
                $request->getTraceId()
            );
        }

        // 2. Enforce dedicated strict submission rate limit (default: 5 submissions / 15m per IP)
        $rateError = $this->enforceScopedRateLimit(
            $request,
            'inquiry_submit',
            $this->submitMaxAttempts,
            $this->submitDecaySeconds
        );
        if ($rateError !== null) {
            return $rateError;
        }

        // 3. Honeypot anti-automation trap (must be empty)
        $honeypot = trim($request->getString('website_url', ''));
        if ($honeypot !== '') {
            return Response::error(
                'Automated bot submission signature rejected.',
                ['website_url' => ['Automated form submission blocked.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        // 4. Normalize & validate schema fields
        $name = $this->stripControlChars($request->getString('name', ''));
        $email = strtolower($this->stripControlChars($request->getString('email', '')));
        $organization = $this->stripControlChars($request->getString('organization', ''));
        $track = strtolower($this->stripControlChars($request->getString('engagement_track', '')));
        $message = $this->stripNullBytes(trim($request->getString('message', '')));
        $rawConsent = $request->get('gdpr_consent');

        $allowedTracks = implode(',', array_keys(InquiryRepository::VALID_TRACKS));
        $validationPayload = [
            'name' => $name,
            'email' => $email,
            'engagement_track' => $track,
            'message' => $message,
        ];
        $rules = [
            'name' => 'required|string|min:2|max:120',
            'email' => 'required|email|max:191',
            'engagement_track' => 'required|in:' . $allowedTracks,
            'message' => 'required|string|min:15|max:2500',
        ];
        if ($organization !== '') {
            $validationPayload['organization'] = $organization;
            $rules['organization'] = 'string|max:140';
        }

        $validator = Validator::make($validationPayload, $rules);
        $errors = $validator->errors();

        $consentAccepted = $rawConsent === true
            || $rawConsent === 1
            || in_array(strtolower(trim((string)$rawConsent)), ['1', 'true', 'yes', 'on'], true);
        if (!$consentAccepted) {
            $errors['gdpr_consent'][] = 'Affirmative GDPR Art. 7 consent is required to encrypt and process your inquiry.';
        }

        if (!empty($errors)) {
            return Response::error(
                'Please review the highlighted inquiry fields.',
                $errors,
                422,
                [],
                $request->getTraceId()
            );
        }

        // 5. Real-time Antivirus, Spam & Heuristic Payload Inspection
        $trackLabel = InquiryRepository::VALID_TRACKS[$track] ?? 'Architecture Briefing';
        $scanSubject = "[Executive Briefing] {$trackLabel}";
        $scanResult = $this->scanner->scan($scanSubject, $message, nl2br(htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')));

        $scanStatus = (string)($scanResult['status'] ?? 'clean');
        $spamAction = strtolower((string)($scanResult['spam_action'] ?? 'no action'));
        if ($scanStatus === 'infected' || $spamAction === 'reject') {
            $auditLogger = new AuditLogger($this->db);
            $auditLogger->log(
                $request->getTraceId(),
                'GUEST_GATEWAY',
                'EXECUTIVE_INQUIRY_BLOCKED',
                'executive_inquiries',
                'threat_rejected',
                '127.0.0.1',
                'Nexus Threat Gate',
                null,
                [
                    'track' => $track,
                    'scan_status' => $scanStatus,
                    'threats_count' => count((array)($scanResult['threats'] ?? [])),
                ]
            );

            return Response::error(
                'Security Scanner rejected payload due to detected malware or prohibited threat signatures.',
                ['message' => ['Submission blocked by Nexus MailScanner threat inspection.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        // 6. Seal tamper-evident SHA-256 Merkle Audit Chain entry (strictly zero raw PII in logs!)
        $auditLogger = new AuditLogger($this->db);
        $consentVersion = 'v1.0-gdpr-art7';
        $auditHash = $auditLogger->log(
            $request->getTraceId(),
            'GUEST_GATEWAY',
            'EXECUTIVE_INQUIRY_RECEIVED',
            'executive_inquiries',
            $track,
            '127.0.0.1',
            'Nexus Briefing Vault',
            null,
            [
                'engagement_track' => $track,
                'scan_status' => $scanStatus,
                'cipher' => 'AES-256-GCM',
                'consent_version' => $consentVersion,
            ]
        );

        // 7. Encrypt all PII fields with per-record AAD and persist
        $created = $this->inquiryRepo->create([
            'name' => $name,
            'email' => $email,
            'organization' => $organization,
            'engagement_track' => $track,
            'message' => $message,
            'consent_version' => $consentVersion,
            'scan_status' => $scanStatus,
            'spam_score' => (float)($scanResult['spam_score'] ?? 0.0),
            'audit_hash' => $auditHash,
            'trace_id' => $request->getTraceId(),
            'client_ip' => $request->getClientIp(),
        ]);

        // 8. Mirror encrypted notification into SuperAdmin's Nexus Webmail Inbox when provisioned
        $this->deliverToAdminWebmail($created, $scanResult);

        $receipt = [
            'inquiry_id' => $created['id'],
            'reference_code' => $created['reference_code'],
            'engagement_track' => $created['engagement_track'],
            'track_label' => $created['track_label'],
            'masked_email' => $created['email_masked'],
            'cipher_suite' => 'AES-256-GCM (HKDF-SHA256 + Per-Record AAD)',
            'scan_status' => strtoupper($created['scan_status']),
            'audit_hash' => $auditHash,
            'consent_recorded' => true,
            'consent_version' => $consentVersion,
            'submitted_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];

        return Response::json(
            $receipt,
            'Encrypted executive briefing sealed and recorded in cryptographic vault.',
            201,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/sandbox/inspect — Zero-Persistence Interactive Security Sandbox
     *
     * Uses an ephemeral per-request CSPRNG 256-bit key (never APP_KEY) to demonstrate
     * real PCI-DSS/HIPAA/GDPR PII scrubbing, AES-256-GCM AEAD + 1-bit tamper rejection,
     * XSS/phishing DOM neutralization, and SHA-256 Merkle block sealing.
     */
    public function inspectSandbox(Request $request): Response
    {
        $startNs = hrtime(true);

        $this->session->start();
        $sessionId = $this->session->getId();
        if (!$this->csrf->verifyRequest($request, $sessionId, false)) {
            return Response::error(
                'CSRF security token validation failed or expired.',
                ['csrf' => ['Invalid or missing CSRF token.']],
                419,
                [],
                $request->getTraceId()
            );
        }

        $rateError = $this->enforceScopedRateLimit(
            $request,
            'sandbox_inspect',
            $this->sandboxMaxAttempts,
            $this->sandboxDecaySeconds
        );
        if ($rateError !== null) {
            return $rateError;
        }

        $mode = strtolower(trim($request->getString('mode', '')));
        $rawInput = $this->stripNullBytes($request->getString('payload', ''));

        $validator = Validator::make(
            ['mode' => $mode, 'payload' => $rawInput],
            [
                'mode' => 'required|in:compliance_redaction,aead_merkle_seal,threat_sanitizer',
                'payload' => 'required|string|min:1|max:600',
            ]
        );

        if ($validator->fails()) {
            return Response::error(
                'Invalid sandbox inspection parameters.',
                $validator->errors(),
                422,
                [],
                $request->getTraceId()
            );
        }

        // 1. Multi-Framework PII & Credential Scrubber (PCI-DSS Req 3.4, HIPAA, EU GDPR)
        $redactionReport = $this->scrubSensitivePatterns($rawInput);
        $redactedText = $redactionReport['redacted'];

        // 2. Ephemeral-Key AES-256-GCM AEAD + Active Single-Bit Tamper Probe (Zero APP_KEY Oracle)
        $ephemeralKey = 'base64:' . base64_encode(random_bytes(32));
        $ephemeralCrypto = new Crypto($ephemeralKey);
        $sandboxAad = 'nexus-sandbox|' . $mode . '|' . $request->getTraceId();
        $ciphertext = $ephemeralCrypto->encrypt($redactedText, $sandboxAad);
        $decrypted = $ephemeralCrypto->decrypt($ciphertext, $sandboxAad);
        $roundtripOk = hash_equals($redactedText, $decrypted);

        $decodedCipher = (string)base64_decode($ciphertext, true);
        $flippedByte = chr(ord($decodedCipher[strlen($decodedCipher) - 1]) ^ 0x01);
        $tamperedPayload = base64_encode(substr($decodedCipher, 0, -1) . $flippedByte);
        $tamperRejected = false;
        try {
            $ephemeralCrypto->decrypt($tamperedPayload, $sandboxAad);
        } catch (\Throwable) {
            $tamperRejected = true;
        }

        // 3. Heuristic Threat, EICAR & DOM Allowlist Sanitizer
        $scan = $this->scanner->scan('[Sandbox Probe]', $rawInput, $rawInput);
        $sanitizedHtml = trim((string)($scan['sanitized_html'] ?? ''));

        // 4. Deterministic SHA-256 Merkle Chain Seal Simulation (In-Memory Only)
        $syntheticPrevHash = hash('sha256', 'NEXUS_SANDBOX_GENESIS_BLOCK');
        $timestampUtc = gmdate('Y-m-d H:i:s');
        $merkleHash = AuditLogger::computeHash(
            $syntheticPrevHash,
            $request->getTraceId(),
            'SANDBOX_EPHEMERAL',
            'SANDBOX_' . strtoupper($mode),
            'zero_persistence_sandbox',
            $mode,
            '127.0.0.1',
            null,
            json_encode(['redactions' => $redactionReport['count'], 'scan' => $scan['status']]),
            $timestampUtc
        );

        $elapsedMs = round((hrtime(true) - $startNs) / 1_000_000, 2);

        return Response::json([
            'mode' => $mode,
            'persistence' => 'ZERO_DISK_ZERO_DB_EPHEMERAL',
            'latency_ms' => $elapsedMs,
            'redaction' => [
                'redacted_output' => $redactedText,
                'total_redactions' => $redactionReport['count'],
                'findings' => $redactionReport['findings'],
                'mandates_enforced' => $redactionReport['mandates'],
            ],
            'cryptography' => [
                'cipher' => 'AES-256-GCM',
                'key_isolation' => 'Ephemeral CSPRNG 256-bit (Zero APP_KEY Oracle)',
                'aad_context' => $sandboxAad,
                'iv_bits' => 96,
                'tag_bits' => 128,
                'ciphertext_preview' => strlen($ciphertext) > 96
                    ? substr($ciphertext, 0, 48) . '...' . substr($ciphertext, -32)
                    : $ciphertext,
                'ciphertext_bytes' => strlen($decodedCipher),
                'roundtrip_verified' => $roundtripOk,
                'single_bit_tamper_rejected' => $tamperRejected,
            ],
            'threat_scanner' => [
                'verdict' => strtoupper((string)($scan['status'] ?? 'clean')),
                'threats_detected' => array_values((array)($scan['threats'] ?? [])),
                'sanitized_preview' => $sanitizedHtml !== '' ? $sanitizedHtml : '[All executable markup stripped]',
            ],
            'merkle_ledger' => [
                'algorithm' => 'SHA-256',
                'previous_block_hash' => $syntheticPrevHash,
                'sealed_block_hash' => $merkleHash,
                'sealed_at_utc' => $timestampUtc,
            ],
        ], 'Zero-trust sandbox inspection completed in memory.', 200, [], $request->getTraceId());
    }

    /**
     * GET /admin/inquiries & GET /api/v1/admin/inquiries — Decrypted Executive Briefing Console
     */
    public function adminIndex(Request $request): Response
    {
        $authCheck = $this->authorizeAdmin($request);
        if ($authCheck['error'] !== null) {
            return $authCheck['error'];
        }
        $actor = $authCheck['user'];

        $statusFilter = strtolower(trim($request->getString('status', 'all')));
        if (!in_array($statusFilter, ['all', 'new', 'reviewed', 'archived'], true)) {
            return Response::error(
                'Invalid inquiry status filter.',
                ['status' => ['Allowed status filters: all, new, reviewed, archived.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $inquiries = $this->inquiryRepo->listAll($statusFilter);
        $counts = $this->inquiryRepo->getCounts();

        if ($request->wantsJson()) {
            return Response::json([
                'filter' => $statusFilter,
                'counts' => $counts,
                'inquiries' => $inquiries,
            ], 'Executive briefing inquiries retrieved.', 200, [], $request->getTraceId());
        }

        $this->session->start();
        $csrfToken = $this->csrf->generate($this->session->getId());

        $html = $this->view->render('admin.inquiries', [
            'currentUser' => $actor,
            'user' => $actor,
            'inquiries' => $inquiries,
            'counts' => $counts,
            'activeFilter' => $statusFilter,
            'csrfToken' => $csrfToken,
            'success' => $this->session->getFlash('admin_inquiry_success'),
            'error' => $this->session->getFlash('admin_inquiry_error'),
        ]);

        return Response::html($html);
    }

    /**
     * POST /admin/inquiries & POST /api/v1/admin/inquiries/{id}/status — Update Triage Status
     */
    public function adminUpdateStatus(Request $request, ?string $id = null): Response
    {
        $authCheck = $this->authorizeAdmin($request);
        if ($authCheck['error'] !== null) {
            return $authCheck['error'];
        }
        $actor = $authCheck['user'];

        $this->session->start();
        $allowBearer = ($actor['guard'] ?? '') === 'bearer';
        if (!$this->csrf->verifyRequest($request, $this->session->getId(), $allowBearer)) {
            if ($request->wantsJson()) {
                return Response::error(
                    'CSRF token validation failed.',
                    ['csrf' => ['Invalid or missing CSRF token.']],
                    419,
                    [],
                    $request->getTraceId()
                );
            }
            $this->session->flash('admin_inquiry_error', 'Security token (CSRF) expired. Please try again.');
            return Response::redirect(Request::getAppBase() . '/admin/inquiries/');
        }

        $resolvedId = trim($id ?? $request->getString('inquiry_id', ''));
        $newStatus = strtolower(trim($request->getString('status', '')));

        $validator = Validator::make(
            ['id' => $resolvedId, 'status' => $newStatus],
            [
                'id' => 'required|string|min:4|max:64',
                'status' => 'required|in:new,reviewed,archived',
            ]
        );

        if ($validator->fails()) {
            if ($request->wantsJson()) {
                return Response::error(
                    'Invalid status update request.',
                    $validator->errors(),
                    422,
                    [],
                    $request->getTraceId()
                );
            }
            $this->session->flash('admin_inquiry_error', 'Invalid inquiry status selected.');
            return Response::redirect(Request::getAppBase() . '/admin/inquiries/');
        }

        $existing = $this->inquiryRepo->findById($resolvedId);
        if ($existing === null) {
            if ($request->wantsJson()) {
                return Response::error('Executive inquiry not found.', ['id' => ['Inquiry ID not found.']], 404, [], $request->getTraceId());
            }
            $this->session->flash('admin_inquiry_error', 'Inquiry record not found.');
            return Response::redirect(Request::getAppBase() . '/admin/inquiries/');
        }

        $updated = $this->inquiryRepo->updateStatus($resolvedId, $newStatus);

        $auditLogger = new AuditLogger($this->db);
        $auditLogger->log(
            $request->getTraceId(),
            (string)$actor['id'],
            'EXECUTIVE_INQUIRY_STATUS_UPDATED',
            'executive_inquiries',
            $resolvedId,
            $request->getClientIp(),
            $request->getUserAgent(),
            ['status' => $existing['status']],
            ['status' => $newStatus, 'reference_code' => $existing['reference_code']]
        );

        if ($request->wantsJson()) {
            return Response::json([
                'inquiry' => $updated,
            ], 'Executive inquiry status updated.', 200, [], $request->getTraceId());
        }

        $this->session->flash(
            'admin_inquiry_success',
            "Briefing {$existing['reference_code']} marked as " . strtoupper($newStatus) . '.'
        );
        return Response::redirect(Request::getAppBase() . '/admin/inquiries/');
    }

    /**
     * Authorize an administrator or security officer with `inquiries.manage` (or `users.view`).
     *
     * @return array{user: ?array<string, mixed>, error: ?Response}
     */
    private function authorizeAdmin(Request $request): array
    {
        $appBase = Request::getAppBase();
        $user = $this->auth->user($request);
        if ($user === null) {
            return [
                'user' => null,
                'error' => $request->wantsJson()
                    ? Response::error('Authentication required.', [], 401, [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/login/'),
            ];
        }

        $fresh = $this->userRepo->findById((string)$user['id']);
        if ($fresh === null || ($fresh['status'] ?? '') !== 'active') {
            $this->auth->logout();
            return [
                'user' => null,
                'error' => $request->wantsJson()
                    ? Response::error('Authentication required.', [], 401, [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/login/'),
            ];
        }

        $verified = array_merge(UserRepository::toPublicArray($fresh), ['guard' => $user['guard'] ?? 'session']);
        if (!empty($verified['must_change_password'])) {
            return [
                'user' => null,
                'error' => $request->wantsJson()
                    ? Response::error('First-time authentication: password rotation required.', [], 403, [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/password/change/'),
            ];
        }

        $allowed = $this->roleMgr->userHasPermission($verified, 'inquiries.manage')
            || $this->roleMgr->userHasPermission($verified, 'users.manage');

        if (!$allowed) {
            return [
                'user' => null,
                'error' => Response::error(
                    'Forbidden: Insufficient permissions to access the Executive Briefing Vault.',
                    [],
                    403,
                    [],
                    $request->getTraceId()
                ),
            ];
        }

        return ['user' => $verified, 'error' => null];
    }

    /**
     * Enforce an isolated per-endpoint sliding-window rate limit using atomic file locks.
     */
    private function enforceScopedRateLimit(Request $request, string $scope, int $maxHits, int $windowSeconds): ?Response
    {
        if (!is_dir($this->rateStoragePath)) {
            @mkdir($this->rateStoragePath, 0750, true);
        }

        $now = time();
        $key = 'rate_' . hash('sha256', $request->getClientIp() . '|' . $scope);
        $filePath = rtrim($this->rateStoragePath, '/') . '/' . $key . '.rate';
        $resetAt = $now + $windowSeconds;
        $hits = $maxHits + 1;

        if (!is_link($this->rateStoragePath) && !is_link($filePath)) {
            $isNew = !file_exists($filePath);
            $fp = @fopen($filePath, 'c+');
            if ($fp !== false) {
                if ($isNew) {
                    @chmod($filePath, 0600);
                }
                if (@flock($fp, LOCK_EX)) {
                    $hits = 1;
                    $raw = (string)stream_get_contents($fp);
                    if ($raw !== '') {
                        $decoded = json_decode($raw, true);
                        if (is_array($decoded) && (int)($decoded['reset_at'] ?? 0) >= $now) {
                            $hits = ((int)($decoded['hits'] ?? 0)) + 1;
                            $resetAt = (int)$decoded['reset_at'];
                        }
                    }
                    ftruncate($fp, 0);
                    rewind($fp);
                    fwrite($fp, (string)json_encode(['hits' => $hits, 'reset_at' => $resetAt]));
                    fflush($fp);
                    @flock($fp, LOCK_UN);
                }
                @fclose($fp);
            }
        }

        if ($hits > $maxHits) {
            $retryAfter = max(1, $resetAt - $now);
            return Response::error(
                'Too many requests to this security endpoint. Please wait before retrying.',
                ['rate_limit' => ["Rate limit exceeded. Retry in {$retryAfter} seconds."]],
                429,
                [
                    'Retry-After' => (string)$retryAfter,
                    'X-RateLimit-Limit' => (string)$maxHits,
                    'X-RateLimit-Remaining' => '0',
                    'X-RateLimit-Reset' => (string)$resetAt,
                ],
                $request->getTraceId()
            );
        }

        return null;
    }

    /**
     * Scrub PANs, SSNs, email addresses, and API/Bearer secrets from a sandbox string.
     *
     * @return array{redacted: string, count: int, findings: array<int, string>, mandates: array<int, string>}
     */
    private function scrubSensitivePatterns(string $text): array
    {
        $count = 0;
        $findings = [];
        $mandates = [];

        // 1. Secret / Bearer / API tokens
        $redacted = preg_replace_callback(
            '/\b(?:sk_(?:live|test)_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9\-._~+\/]+=*)/i',
            static function (array $m) use (&$count, &$findings, &$mandates): string {
                $count++;
                $findings[] = 'Credential / Bearer Token Redacted';
                $mandates[] = 'OWASP A02 / NIST PR.DS-1';
                return str_starts_with(strtolower($m[0]), 'bearer ') ? 'Bearer [REDACTED_TOKEN]' : '[REDACTED_SECRET]';
            },
            $text
        ) ?? $text;

        // 2. US Social Security Numbers (XXX-XX-XXXX)
        $redacted = preg_replace_callback(
            '/\b(\d{3}-\d{2}-\d{4})\b/',
            static function (array $m) use (&$count, &$findings, &$mandates): string {
                $count++;
                $findings[] = '9-Digit SSN Masked to Last-4';
                $mandates[] = 'HIPAA §164.312 / GDPR Art. 5(1)(c)';
                return DataMasker::maskSsn($m[1]);
            },
            $redacted
        ) ?? $redacted;

        // 3. Payment Card PANs (13 to 19 digits with optional spaces or hyphens)
        $redacted = preg_replace_callback(
            '/\b(?:\d[ -]*?){13,19}\b/',
            static function (array $m) use (&$count, &$findings, &$mandates): string {
                $digits = preg_replace('/\D/', '', $m[0]) ?? '';
                if (strlen($digits) < 13 || strlen($digits) > 19) {
                    return $m[0];
                }
                $count++;
                $findings[] = 'Payment Card PAN Truncated (First-6 / Last-4)';
                $mandates[] = 'PCI-DSS v4.0 Req 3.4';
                return DataMasker::maskPan($digits);
            },
            $redacted
        ) ?? $redacted;

        // 4. Email Addresses
        $redacted = preg_replace_callback(
            '/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/',
            static function (array $m) use (&$count, &$findings, &$mandates): string {
                $count++;
                $findings[] = 'Email Identity Pseudonymized';
                $mandates[] = 'EU GDPR Art. 5(1)(c) & Art. 32';
                return DataMasker::maskEmail($m[0]);
            },
            $redacted
        ) ?? $redacted;

        return [
            'redacted' => $redacted,
            'count' => $count,
            'findings' => array_values(array_unique($findings)),
            'mandates' => array_values(array_unique($mandates)),
        ];
    }

    /**
     * Deliver an encrypted copy of the executive briefing into any provisioned SuperAdmin Webmail inbox.
     *
     * @param array<string, mixed> $inquiry
     * @param array<string, mixed> $precomputedScan
     */
    private function deliverToAdminWebmail(array $inquiry, array $precomputedScan): void
    {
        if ($this->mailRepo === null) {
            return;
        }

        try {
            $adminMailbox = $this->mailRepo->getMailboxByAddress('admin@' . MailRepository::getMailDomain());
            if ($adminMailbox === null && method_exists($this->userRepo, 'all')) {
                foreach ($this->userRepo->all() as $u) {
                    $roles = (array)($u['roles'] ?? []);
                    if (in_array('SuperAdmin', $roles, true) && !empty($u['id'])) {
                        $mb = $this->mailRepo->getMailboxForUser((string)$u['id']);
                        if ($mb !== null) {
                            $adminMailbox = $mb;
                            break;
                        }
                    }
                }
            }

            if ($adminMailbox === null || empty($adminMailbox['user_id'])) {
                return;
            }

            $systemFromAddress = 'noreply@' . MailRepository::getMailDomain();
            $refCode = (string)($inquiry['reference_code'] ?? '');
            $trackLabel = (string)($inquiry['track_label'] ?? 'General');
            $auditHash = (string)($inquiry['audit_hash'] ?? '');
            $scanStatus = (string)($precomputedScan['status'] ?? 'clean');

            $bodyText = "A new encrypted executive briefing inquiry has been logged in the vault.\n\n"
                . "Reference: {$refCode}\n"
                . "Track: {$trackLabel}\n"
                . "Security Scan: {$scanStatus}\n"
                . "Audit Block Hash: {$auditHash}\n\n"
                . "To protect submitter PII (GDPR/HIPAA), contact details and message content are stored exclusively in the encrypted Inquiry Vault. "
                . "Review the decrypted submission inside /admin/inquiries.";

            $safeBodyHtml = '<div class="nx-briefing-mail">'
                . '<p>A new encrypted executive briefing inquiry has been logged in the vault.</p>'
                . '<p><strong>Executive Briefing Reference:</strong> ' . htmlspecialchars($refCode, ENT_QUOTES, 'UTF-8') . '<br>'
                . '<strong>Track:</strong> ' . htmlspecialchars($trackLabel, ENT_QUOTES, 'UTF-8') . '<br>'
                . '<strong>Security Scan:</strong> ' . htmlspecialchars($scanStatus, ENT_QUOTES, 'UTF-8') . '<br>'
                . '<strong>Audit Block Hash:</strong> <code>' . htmlspecialchars($auditHash, ENT_QUOTES, 'UTF-8') . '</code></p>'
                . '<p>Submitter contact details and message content are stored exclusively in the encrypted Inquiry Vault. '
                . 'Open <strong>/admin/inquiries</strong> to review this submission.</p>'
                . '</div>';

            $this->mailRepo->saveMessage([
                'owner_user_id' => (string)$adminMailbox['user_id'],
                'mailbox_address' => (string)$adminMailbox['address'],
                'folder' => 'inbox',
                'from_name' => 'Nexus Briefing Vault',
                'from_address' => $systemFromAddress,
                'to_address' => (string)$adminMailbox['address'],
                'subject' => "[{$refCode}] New Executive Briefing — {$trackLabel}",
                'body_text' => $bodyText,
                'body_html' => $safeBodyHtml,
                'is_read' => false,
                'is_starred' => true,
            ], [
                'status' => $scanStatus,
                'sanitized_html' => $safeBodyHtml,
                'threats' => $precomputedScan['threats'] ?? [],
                'spam_score' => $precomputedScan['spam_score'] ?? 0.0,
                'spam_action' => 'no action',
                'scanned_at' => gmdate('Y-m-d H:i:s'),
            ]);
        } catch (\Throwable) {
            // Best-effort internal mailbox notification; primary vault storage already succeeded
        }
    }

    private function stripControlChars(string $value): string
    {
        $clean = str_replace("\0", '', $value);
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $clean) ?? $clean;
        return trim($clean);
    }

    private function stripNullBytes(string $value): string
    {
        return str_replace("\0", '', $value);
    }
}

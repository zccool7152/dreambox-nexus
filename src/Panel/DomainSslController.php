<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\Broker\SslActionHandler;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Tier 0 Domains, Vhosts & SSL Certificate Controller
 *
 * Manages primary/addon/subdomain/alias/redirect domain metadata and invokes
 * Tier 2 `panel-agent` (`issue_ssl`, optional `reload_vhost`) without ever
 * exposing SSL private keys to MongoDB, audit logs, or API responses.
 */
class DomainSslController
{
    private Auth $auth;
    private DomainRepository $domainRepo;
    private SslCertificateRepository $sslRepo;
    private VhostRepository $vhostRepo;
    private ContextManager $contextMgr;
    private BrokerClient $broker;
    private ?AuditLedger $audit;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        DomainRepository $domainRepo,
        SslCertificateRepository $sslRepo,
        VhostRepository $vhostRepo,
        ContextManager $contextMgr,
        BrokerClient $broker,
        ?AuditLedger $audit = null,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->domainRepo = $domainRepo;
        $this->sslRepo = $sslRepo;
        $this->vhostRepo = $vhostRepo;
        $this->contextMgr = $contextMgr;
        $this->broker = $broker;
        $this->audit = $audit;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
    }

    /**
     * GET /api/v1/panel/domains/dns-check?domain=example.com
     * Read-only DNS pre-flight check before requesting Let's Encrypt AutoSSL.
     */
    public function dnsCheck(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $rawDomain = strtolower(trim((string)$request->get('domain', '')));
        $rawDomain = preg_replace('#^https?://#i', '', $rawDomain) ?? $rawDomain;
        $rawDomain = trim(explode('/', $rawDomain)[0], " \t\n\r\0\x0B.");

        if ($rawDomain === '' || str_contains($rawDomain, '..') || preg_match(VhostTemplateEngine::FQDN_PATTERN, $rawDomain) !== 1) {
            return Response::error(
                'Please enter a valid domain name (for example: app.example.com, without https://).',
                ['domain' => ['Invalid domain format.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $aRecords = [];
        $aaaaRecords = [];
        $aRaw = @dns_get_record($rawDomain, DNS_A);
        if (is_array($aRaw)) {
            foreach ($aRaw as $rec) {
                if (!empty($rec['ip']) && is_string($rec['ip'])) {
                    $aRecords[] = $rec['ip'];
                }
            }
        }
        $aaaaRaw = @dns_get_record($rawDomain, DNS_AAAA);
        if (is_array($aaaaRaw)) {
            foreach ($aaaaRaw as $rec) {
                if (!empty($rec['ipv6']) && is_string($rec['ipv6'])) {
                    $aaaaRecords[] = $rec['ipv6'];
                }
            }
        }
        $aRecords = array_values(array_unique($aRecords));
        $aaaaRecords = array_values(array_unique($aaaaRecords));

        $serverIp = trim((string)\Nexus\Core\Env::get('PANEL_PUBLIC_IP', ''));
        if ($serverIp === '') {
            $host = strtolower(trim(explode(':', (string)($_SERVER['HTTP_HOST'] ?? ''))[0]));
            if ($host !== '' && $host !== 'localhost' && filter_var($host, FILTER_VALIDATE_IP) === false) {
                $hostA = @dns_get_record($host, DNS_A);
                if (is_array($hostA) && !empty($hostA[0]['ip'])) {
                    $serverIp = (string)$hostA[0]['ip'];
                }
            }
        }
        if ($serverIp === '') {
            $srvAddr = trim((string)($_SERVER['SERVER_ADDR'] ?? ''));
            if ($srvAddr !== '' && !str_starts_with($srvAddr, '127.') && $srvAddr !== '::1') {
                $serverIp = $srvAddr;
            }
        }

        $pointsToServer = ($serverIp !== '' && in_array($serverIp, $aRecords, true));
        $readyForAutossl = $pointsToServer || ($serverIp === '' && $aRecords !== []);

        if ($aRecords === [] && $aaaaRecords === []) {
            $hint = "No DNS records found for {$rawDomain} yet."
                . ($serverIp !== '' ? " Add an A record pointing to {$serverIp} at your registrar or Cloudflare, wait a few minutes, then check again." : ' Add an A record pointing to this server IP at your registrar or Cloudflare.');
        } elseif ($pointsToServer) {
            $hint = "Great! {$rawDomain} points directly to this server ({$serverIp}). You are ready for Free AutoSSL (Let's Encrypt).";
        } elseif ($serverIp !== '') {
            $found = implode(', ', $aRecords);
            $hint = "{$rawDomain} currently resolves to {$found}, not this server ({$serverIp}). If you use Cloudflare Orange-Cloud Proxy, AutoSSL may still work; otherwise update the A record to {$serverIp} before requesting HTTPS.";
        } else {
            $found = implode(', ', $aRecords);
            $hint = "{$rawDomain} resolves to {$found}. Confirm that IP belongs to this server before requesting Free AutoSSL.";
        }

        return Response::json([
            'domain' => $rawDomain,
            'server_ip' => $serverIp,
            'a_records' => $aRecords,
            'aaaa_records' => $aaaaRecords,
            'points_to_server' => $pointsToServer,
            'ready_for_autossl' => $readyForAutossl,
            'hint' => $hint,
        ], 'DNS pre-flight check complete.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/panel/domains — List domains joined with vhost & SSL metadata.
     */
    public function listDomains(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $onlyTenant = (($active['context_role'] ?? '') === 'user') ? (string)($active['tenant_id'] ?? '') : null;
        $domains = $this->domainRepo->listAll($onlyTenant);

        $vhostsByDomain = [];
        foreach ($this->vhostRepo->listAll($onlyTenant) as $vh) {
            $d = strtolower((string)($vh['domain'] ?? ''));
            if ($d !== '') {
                $vhostsByDomain[$d] = [
                    'mode' => (string)($vh['spec']['mode'] ?? ''),
                    'tls_mode' => (string)($vh['spec']['tls_mode'] ?? 'http_only'),
                    'active_revision' => (int)($vh['active_revision'] ?? 1),
                    'diff_hash' => (string)($vh['diff_hash'] ?? ''),
                ];
            }
        }

        $sslByDomain = [];
        foreach ($this->sslRepo->listAll($onlyTenant) as $cert) {
            $d = strtolower((string)($cert['domain'] ?? ''));
            if ($d !== '') {
                $sslByDomain[$d] = [
                    'status' => (string)($cert['status'] ?? 'active'),
                    'provider' => (string)($cert['provider'] ?? ''),
                    'issuer_cn' => (string)($cert['issuer_cn'] ?? ''),
                    'expires_at' => (string)($cert['expires_at'] ?? ''),
                    'days_remaining' => $cert['days_remaining'] ?? null,
                    'expiry_status' => (string)($cert['expiry_status'] ?? 'unknown'),
                    'auto_renew' => !empty($cert['auto_renew']),
                ];
            }
        }

        $enriched = [];
        foreach ($domains as $dom) {
            $fqdn = strtolower((string)($dom['fqdn'] ?? ''));
            $dom['vhost'] = $vhostsByDomain[$fqdn] ?? null;
            $dom['ssl'] = $sslByDomain[$fqdn] ?? null;
            $enriched[] = $dom;
        }

        return Response::json(
            ['domains' => $enriched],
            'Domains retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/panel/domains — Create or update a domain record.
     */
    public function saveDomain(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $tenantId = trim((string)($body['tenant_id'] ?? ($body['tenant_slug'] ?? ($active['tenant_id'] ?? ''))));

        try {
            $this->contextMgr->assertTenantAccess($active, $tenantId, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body['tenant_id'] = $tenantId;

        try {
            $domain = $this->domainRepo->upsertDomain($body, (string)($user['id'] ?? 'unknown'));
            $this->audit?->record([
                'actor' => (string)($user['id'] ?? 'unknown'),
                'action' => 'domain.upsert',
                'target' => 'domain:' . (string)($domain['fqdn'] ?? ''),
                'diff' => ['type' => $domain['type'], 'tenant_id' => $domain['tenant_id'], 'aliases' => $domain['aliases']],
                'syntax_check' => 'n/a',
                'exit_code' => 0,
                'trace_id' => $request->getTraceId(),
                'tier' => 0,
            ]);

            return Response::json(
                ['domain' => $domain],
                'Domain saved.',
                201,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['domain' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    /**
     * DELETE /api/v1/panel/domains/{id} — Delete a domain metadata record.
     */
    public function deleteDomain(Request $request, string $id): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $existing = $this->domainRepo->findById($id);
        if ($existing === null) {
            return Response::error('Domain not found.', [], 404, [], $request->getTraceId());
        }

        try {
            $this->contextMgr->assertTenantAccess($active, (string)($existing['tenant_id'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $this->domainRepo->deleteById($id);
        $this->audit?->record([
            'actor' => (string)($user['id'] ?? 'unknown'),
            'action' => 'domain.delete',
            'target' => 'domain:' . (string)($existing['fqdn'] ?? $id),
            'diff' => ['id' => $id, 'tenant_id' => $existing['tenant_id'] ?? ''],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $request->getTraceId(),
            'tier' => 0,
        ]);

        return Response::json(
            ['deleted' => true, 'id' => $id],
            'Domain deleted.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/panel/ssl — List SSL certificate metadata (zero private keys).
     */
    public function listSsl(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $onlyTenant = (($active['context_role'] ?? '') === 'user') ? (string)($active['tenant_id'] ?? '') : null;
        return Response::json(
            ['certificates' => $this->sslRepo->listAll($onlyTenant)],
            'SSL certificate metadata retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/panel/ssl/issue — Issue AutoSSL or install validated manual SSL via Tier 2 broker.
     */
    public function issueSsl(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $domain = strtolower(trim((string)($body['domain'] ?? '')));
        $tenantSlug = strtolower(trim((string)($body['tenant_slug'] ?? ($body['tenant_id'] ?? ($active['tenant_id'] ?? '')))));
        $mode = strtolower(trim((string)($body['mode'] ?? 'acme')));
        $dryRun = !empty($body['dry_run']);

        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        if ($domain === '' || preg_match(VhostTemplateEngine::FQDN_PATTERN, $domain) !== 1) {
            return Response::error('Invalid domain FQDN.', ['domain' => ['Invalid domain FQDN.']], 422, [], $request->getTraceId());
        }
        if (in_array($domain, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
            return Response::error("Domain '{$domain}' is reserved for the control plane.", [], 422, [], $request->getTraceId());
        }
        if (!in_array($mode, SslActionHandler::VALID_MODES, true)) {
            return Response::error("Invalid SSL mode '{$mode}'. Expected: acme or manual.", [], 422, [], $request->getTraceId());
        }

        $rpcParams = [
            'domain' => $domain,
            'tenant_slug' => $tenantSlug,
            'mode' => $mode,
            'dry_run' => $dryRun,
        ];

        if ($mode === 'acme') {
            $email = trim((string)($body['email'] ?? ''));
            if ($email === '' || preg_match(SslActionHandler::EMAIL_PATTERN, $email) !== 1) {
                return Response::error('ACME AutoSSL requires a valid contact email.', ['email' => ['Valid email is required.']], 422, [], $request->getTraceId());
            }
            $rpcParams['email'] = $email;
            if (!empty($body['force_renewal'])) {
                $rpcParams['force_renewal'] = true;
            }
            if (isset($body['san_domains']) && is_array($body['san_domains'])) {
                $rpcParams['san_domains'] = array_values(array_map('strval', $body['san_domains']));
            }
        } else {
            $certB64 = $this->toSingleLineBase64($body['cert_pem_b64'] ?? null, $body['cert_pem'] ?? null);
            $keyB64 = $this->toSingleLineBase64($body['key_pem_b64'] ?? null, $body['key_pem'] ?? null);
            $chainB64 = $this->toSingleLineBase64($body['chain_pem_b64'] ?? null, $body['chain_pem'] ?? null);

            if ($certB64 === '' || $keyB64 === '') {
                return Response::error(
                    'Manual SSL requires certificate PEM (cert_pem or cert_pem_b64) and private key PEM (key_pem or key_pem_b64).',
                    [],
                    422,
                    [],
                    $request->getTraceId()
                );
            }
            $rpcParams['cert_pem_b64'] = $certB64;
            $rpcParams['key_pem_b64'] = $keyB64;
            if ($chainB64 !== '') {
                $rpcParams['chain_pem_b64'] = $chainB64;
            }
        }

        try {
            $actor = (string)($user['id'] ?? 'unknown');
            $brokerRes = $this->broker->call('issue_ssl', $rpcParams, $actor, $request->getTraceId());

            if (($brokerRes['syntax_check'] ?? 'fail') !== 'pass' || (int)($brokerRes['exit_code'] ?? 1) !== 0) {
                return Response::error(
                    'SSL issuance or validation failed; production state preserved.',
                    ['ssl' => [$brokerRes['error'] ?? 'Certificate issuance failed.']],
                    422,
                    [],
                    $request->getTraceId()
                );
            }

            $certificate = null;
            $vhostReloaded = false;

            if (!$dryRun) {
                $certificate = $this->sslRepo->upsertCertificate($brokerRes, $actor);

                if (!empty($body['auto_reload_vhost'])) {
                    $existingVhost = $this->vhostRepo->findByDomain($domain);
                    if ($existingVhost !== null && is_array($existingVhost['spec'] ?? null)) {
                        $spec = $existingVhost['spec'];
                        $spec['tls_mode'] = in_array((string)($spec['tls_mode'] ?? ''), ['https_only', 'https_redirect'], true)
                            ? $spec['tls_mode']
                            : 'https_redirect';
                        $spec['ssl_cert_path'] = (string)($brokerRes['cert_path'] ?? '');
                        $spec['ssl_key_path'] = (string)($brokerRes['key_path'] ?? '');
                        $rendered = VhostTemplateEngine::render($spec);
                        $reloadParams = $rendered['spec'];
                        foreach ($reloadParams as $k => $v) {
                            if ($v === null) {
                                unset($reloadParams[$k]);
                            }
                        }
                        $reloadRes = $this->broker->call('reload_vhost', $reloadParams, $actor, $request->getTraceId());
                        if (($reloadRes['syntax_check'] ?? 'fail') === 'pass' && empty($reloadRes['rolled_back'])) {
                            $this->vhostRepo->upsertVhost($rendered['spec'], $rendered['config'], $rendered['diff_hash'], $actor);
                            $vhostReloaded = true;
                        }
                    }
                }
            }

            // Guarantee zero private key material in response
            unset($brokerRes['key_pem'], $brokerRes['key_pem_b64'], $brokerRes['private_key']);

            return Response::json(
                [
                    'certificate' => $certificate,
                    'broker' => $brokerRes,
                    'vhost_reloaded' => $vhostReloaded,
                ],
                $dryRun ? 'SSL issuance dry-run passed.' : 'SSL certificate validated and installed.',
                $dryRun ? 200 : 201,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['ssl' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $status = in_array($e->getCode(), [-32602, -32000], true) ? 422 : 500;
            return Response::error($e->getMessage(), [], $status, [], $request->getTraceId());
        }
    }

    private function toSingleLineBase64(mixed $b64Input, mixed $rawPemInput): string
    {
        if (is_string($b64Input) && trim($b64Input) !== '') {
            return preg_replace('/\s+/', '', $b64Input) ?? '';
        }
        if (is_string($rawPemInput) && trim($rawPemInput) !== '') {
            return base64_encode(trim($rawPemInput));
        }
        return '';
    }

    /**
     * @return array<string, mixed>|null
     */
    private function authenticate(Request $request): ?array
    {
        $bearer = $request->getBearerToken();
        if ($bearer !== null && $this->jwtService !== null) {
            $claims = $this->jwtService->verify($bearer);
            if ($claims !== null) {
                return [
                    'id' => (string)$claims['sub'],
                    'roles' => array_values((array)($claims['roles'] ?? ['Member'])),
                    'guard' => 'jwt',
                    'jwt_claims' => $claims,
                ];
            }
        }
        return $this->auth->user($request);
    }

    /**
     * @param array<string, mixed> $user
     */
    private function verifyMutationCsrf(Request $request, array $user): ?Response
    {
        $guard = (string)($user['guard'] ?? 'session');
        if ($guard !== 'session' || $this->csrf === null) {
            return null;
        }
        $token = (string)($request->getHeader('X-CSRF-Token') ?? '');
        $sessionId = $this->session?->getId() ?? '';
        if ($token === '' || !$this->csrf->validateToken($token, $sessionId !== '' ? $sessionId : null)) {
            return Response::error('CSRF token missing or invalid.', [], 419, [], $request->getTraceId());
        }
        return null;
    }
}

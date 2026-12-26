<?php
declare(strict_types=1);

namespace Nexus\Assets;

use InvalidArgumentException;
use Nexus\Assets\Providers\ExternalStorageRegistry;
use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Headers;
use Nexus\Security\Session;
use Nexus\View\View;
use RuntimeException;

/**
 * Dreambox Nexus Asset Manager Controller (Web UI + /api/v1/assets/* + /s/{token})
 *
 * Enforces dual auth (SessionCookie + CSRF for Web UI, BearerAuth for API),
 * granular ACL permissions, AES-256-GCM encryption at rest, live disk telemetry,
 * one-time burn-after-download share links, and in-depth audit logging.
 */
class AssetController
{
    private AssetRepository $repo;
    private AssetStorageService $storage;
    private AssetPermissionService $perms;
    private AssetShareService $shares;
    private AssetDiskTelemetryService $telemetry;
    private AssetPmSyncService $pmSync;
    private ExternalStorageRegistry $extRegistry;
    private Auth $auth;
    private RoleManager $roleMgr;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private ?AuditLogger $audit;

    public function __construct(
        AssetRepository $repo,
        AssetStorageService $storage,
        AssetPermissionService $perms,
        AssetShareService $shares,
        AssetDiskTelemetryService $telemetry,
        AssetPmSyncService $pmSync,
        Auth $auth,
        RoleManager $roleMgr,
        View $view,
        Csrf $csrf,
        Session $session,
        ?AuditLogger $audit = null,
        ?ExternalStorageRegistry $extRegistry = null
    ) {
        $this->repo = $repo;
        $this->storage = $storage;
        $this->perms = $perms;
        $this->shares = $shares;
        $this->telemetry = $telemetry;
        $this->pmSync = $pmSync;
        $this->extRegistry = $extRegistry ?? new ExternalStorageRegistry();
        $this->auth = $auth;
        $this->roleMgr = $roleMgr;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    // ── Web UI Routes ──────────────────────────────────────────────────────────

    /**
     * GET /assets — Render the Asset Manager Console UI.
     */
    public function index(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login/?next=' . rawurlencode($appBase . '/assets/'));
        }

        $this->session->start();
        $csrfToken = '';
        if ($this->session->getId() !== '') {
            try {
                $csrfToken = $this->csrf->generate($this->session->getId());
            } catch (\Throwable) {
                $csrfToken = '';
            }
        }

        // Auto-sync any new PM ticket attachments on console load
        try {
            $this->pmSync->syncAll();
        } catch (\Throwable) {
            // graceful fallback
        }

        $html = $this->view->render('assets.index', [
            'title' => 'Asset Manager — Dreambox Nexus',
            'user' => $user,
            'isAdmin' => $this->perms->isAdmin($user),
            'csrfToken' => $csrfToken,
            'appBase' => $appBase,
            'nonce' => Headers::getNonce(),
        ]);

        return Response::html($html);
    }

    /**
     * GET /s/{token} — Public One-Time / Expiring Share Link Landing Page.
     */
    public function shareLanding(Request $request, string $token): Response
    {
        $appBase = Request::getAppBase();
        $user = $this->auth->user($request);
        $info = $this->shares->inspectToken($token, $request->getClientIp(), $user);

        if (!empty($info['share_id'])) {
            $this->recordLog(
                $request,
                'share.viewed',
                $info['asset']['id'] ?? null,
                null,
                (string)$info['share_id'],
                $user ? (string)$user['id'] : null,
                $user ? 'human' : 'public_share',
                200,
                0,
                ['status' => $info['status']]
            );
        }

        $this->session->start();
        $csrfToken = $this->csrf->generate($this->session->getId());

        $html = $this->view->render('assets.share', [
            'title' => 'Secure Asset Share — Dreambox Nexus',
            'token' => $token,
            'shareInfo' => $info,
            'user' => $user,
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'nonce' => Headers::getNonce(),
        ]);

        return Response::html($html, 200, [
            'Referrer-Policy' => 'no-referrer',
            'Cache-Control' => 'no-store, no-cache, must-revalidate, private',
            'X-Robots-Tag' => 'noindex, nofollow',
        ]);
    }

    // ── Telemetry & Vaults API ─────────────────────────────────────────────────

    public function getTelemetry(Request $request): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }

        try {
            $this->pmSync->syncAll();
        } catch (\Throwable) {
            // non-fatal
        }

        // Refresh stale (>5 min) or uncached cloud storage quotas (e.g. Google Drive 5 TB)
        $this->refreshStaleCloudQuotas();

        return Response::json($this->telemetry->snapshot(), 'Disk & storage telemetry snapshot retrieved.');
    }

    private function refreshStaleCloudQuotas(): void
    {
        try {
            $conns = $this->repo->listConnections();
            $nowTs = time();
            foreach ($conns as $c) {
                if (($c['provider'] ?? '') !== 'gdrive') {
                    continue;
                }
                if (($c['status'] ?? '') === 'error') {
                    continue;
                }
                $cfg = is_array($c['config'] ?? null) ? $c['config'] : [];
                $updatedAt = isset($cfg['quota_updated_at']) ? strtotime((string)$cfg['quota_updated_at']) : false;
                if ($updatedAt !== false && ($nowTs - $updatedAt) < 300 && !empty($cfg['quota_limit_bytes'])) {
                    continue;
                }
                $withSec = $this->repo->findConnectionWithSecrets((string)$c['id']);
                if ($withSec === null || empty($withSec['encrypted_credentials'])) {
                    continue;
                }
                $creds = $this->extRegistry->decryptCredentials((string)$c['id'], (string)$withSec['encrypted_credentials']);
                $adapter = $this->extRegistry->get('gdrive');
                $res = $adapter->verify($withSec, $creds);
                if (!empty($res['ok']) && !empty($res['quota']) && is_array($res['quota'])) {
                    $limit = isset($res['quota']['limit_bytes']) ? (int)$res['quota']['limit_bytes'] : 0;
                    $used = isset($res['quota']['used_bytes']) ? (int)$res['quota']['used_bytes'] : 0;
                    if ($limit > 0) {
                        $cfg['quota_limit_bytes'] = $limit;
                        $cfg['quota_used_bytes'] = $used;
                        $cfg['quota_free_bytes'] = max(0, $limit - $used);
                        $cfg['quota_updated_at'] = AssetRepository::nowUtc();
                        $this->repo->updateConnection((string)$c['id'], [
                            'config' => $cfg,
                            'status' => 'connected',
                            'last_verified_at' => AssetRepository::nowUtc(),
                            'last_latency_ms' => (int)($res['latency_ms'] ?? 0),
                            'last_error' => null,
                        ]);
                    }
                }
            }
        } catch (\Throwable) {
            // Best-effort cloud quota refresh; never fail telemetry endpoint
        }
    }

    public function listVaults(Request $request): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }

        $snap = $this->telemetry->snapshot();
        return Response::json(['vaults' => $snap['vaults']], 'Asset vaults retrieved.');
    }

    public function createVault(Request $request): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can create new storage vaults.', 403);
        }

        $body = $request->getBody();
        $name = trim((string)($body['name'] ?? ''));
        if ($name === '' || strlen($name) > 120) {
            return Response::error('Vault name is required (1–120 characters).', 422, ['errors' => ['name' => ['Vault name is required.']]]);
        }

        $slug = trim((string)($body['slug'] ?? ''));
        if ($slug === '') {
            $slug = strtolower(preg_replace('/[^a-z0-9]+/i', '-', $name) ?: 'vault');
            $slug = trim($slug, '-');
        }
        if (!preg_match('/^[a-z0-9][a-z0-9_-]{1,78}$/', $slug)) {
            return Response::error('Vault slug must be lowercase alphanumeric with hyphens/underscores.', 422);
        }
        if ($this->repo->findVaultBySlug($slug) !== null) {
            return Response::error("A vault with slug '{$slug}' already exists.", 422);
        }

        $visibility = strtolower((string)($body['visibility'] ?? 'private'));
        if (!in_array($visibility, ['private', 'team', 'public'], true)) {
            $visibility = 'private';
        }

        $storageConnId = !empty($body['storage_connection_id']) ? trim((string)$body['storage_connection_id']) : null;
        if ($storageConnId !== null && $this->repo->findConnectionById($storageConnId) === null) {
            return Response::error("External storage connection '{$storageConnId}' not found.", 404);
        }

        $vault = $this->repo->createVault([
            'name' => $name,
            'slug' => $slug,
            'description' => isset($body['description']) ? trim((string)$body['description']) : null,
            'default_encrypted' => !empty($body['default_encrypted']),
            'visibility' => $visibility,
            'quota_bytes' => isset($body['quota_bytes']) ? (int)$body['quota_bytes'] : 1073741824,
            'storage_connection_id' => $storageConnId,
            'remote_prefix' => isset($body['remote_prefix']) ? trim((string)$body['remote_prefix'], '/') : null,
            'created_by' => (string)$user['id'],
        ]);

        $this->recordLog($request, 'vault.created', null, (string)$vault['id'], null, (string)$user['id'], 'human', 201, 0, [
            'slug' => $slug,
            'default_encrypted' => $vault['default_encrypted'],
            'storage_connection_id' => $storageConnId,
        ]);
        return Response::json(['vault' => $vault], 'Asset vault created.', 201);
    }

    public function mountVaultStorage(Request $request, string $vaultId): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can mount external storage on vaults.', 403);
        }

        $vault = $this->repo->findVaultById($vaultId);
        if ($vault === null) {
            return Response::error('Vault not found.', 404);
        }
        if ($vaultId === 'vlt_pm_attachments') {
            return Response::error('Ticket Attachments vault is managed by Project Hub and cannot be remounted.', 422);
        }

        $body = $request->getBody();
        $connId = !empty($body['storage_connection_id']) ? trim((string)$body['storage_connection_id']) : null;
        if ($connId !== null && $this->repo->findConnectionById($connId) === null) {
            return Response::error("External storage connection '{$connId}' not found.", 404);
        }
        $remotePrefix = isset($body['remote_prefix']) && trim((string)$body['remote_prefix']) !== ''
            ? trim((string)$body['remote_prefix'], '/')
            : null;

        $updated = $this->repo->updateVault($vaultId, [
            'storage_connection_id' => $connId,
            'remote_prefix' => $remotePrefix,
        ]);

        $this->recordLog($request, 'vault.storage_mounted', null, $vaultId, null, (string)$user['id'], 'human', 200, 0, [
            'storage_connection_id' => $connId,
            'remote_prefix' => $remotePrefix,
        ]);

        return Response::json(['vault' => $updated], $connId !== null ? 'External storage mounted to vault.' : 'Vault switched back to local private disk.');
    }

    // ── External Storage Connections (S3, Google Drive, Azure, WebDAV, SFTP) ──

    public function listConnections(Request $request): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can view external storage connections.', 403);
        }
        $conns = $this->repo->listConnections();
        foreach ($conns as &$c) {
            $c['credential_status'] = [];
            $c['public_identifiers'] = [];
            $withSec = $this->repo->findConnectionWithSecrets((string)$c['id']);
            if ($withSec !== null && !empty($withSec['encrypted_credentials'])) {
                try {
                    $creds = $this->extRegistry->decryptCredentials((string)$c['id'], (string)$withSec['encrypted_credentials']);
                    $nonSecretKeys = ['client_id', 'access_key_id', 'account_name', 'username'];
                    foreach ($creds as $k => $v) {
                        $hasVal = is_array($v) ? !empty($v) : trim((string)$v) !== '';
                        if (!$hasVal) {
                            continue;
                        }
                        if (in_array((string)$k, $nonSecretKeys, true) && is_string($v)) {
                            $c['public_identifiers'][(string)$k] = $v;
                            $c['credential_status'][(string)$k] = 'saved';
                        } else {
                            $strVal = is_string($v) ? $v : 'json';
                            $len = strlen($strVal);
                            $masked = $len >= 8 ? (substr($strVal, 0, 3) . '••••' . substr($strVal, -3)) : '••••••';
                            $c['credential_status'][(string)$k] = $masked;
                        }
                    }
                } catch (\Throwable) {
                    // ignore
                }
            }
        }
        unset($c);

        return Response::json([
            'connections' => $conns,
            'providers' => ExternalStorageRegistry::catalog(),
        ], 'External storage connections retrieved.');
    }

    public function createConnection(Request $request): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can add external storage providers.', 403);
        }

        $body = $request->getBody();
        $name = trim((string)($body['name'] ?? ''));
        $provider = strtolower(trim((string)($body['provider'] ?? '')));
        if ($name === '' || strlen($name) > 120) {
            return Response::error('Connection name is required (1–120 characters).', 422);
        }
        if (!in_array($provider, ExternalStorageRegistry::VALID_PROVIDERS, true)) {
            return Response::error("Unsupported provider '{$provider}'. Choose s3, gdrive, azure_blob, webdav, or sftp.", 422);
        }

        $endpointUrl = trim((string)($body['endpoint_url'] ?? ''));
        $allowPrivate = !empty($body['allow_private_endpoint']);
        try {
            ExternalStorageRegistry::assertSafeEndpoint($provider, $endpointUrl, $allowPrivate);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422);
        }

        $creds = is_array($body['credentials'] ?? null) ? $body['credentials'] : [];
        $connId = AssetRepository::generateId('scon');
        $encryptedCreds = !empty($creds) ? $this->extRegistry->encryptCredentials($connId, $creds) : null;
        $secretHint = !empty($creds) ? ExternalStorageRegistry::buildSecretHint($provider, $creds) : null;

        $cfg = is_array($body['config'] ?? null) ? $body['config'] : [];
        if (array_key_exists('path_style', $body)) {
            $cfg['path_style'] = (bool)$body['path_style'];
        }

        $conn = $this->repo->createConnection([
            'id' => $connId,
            'name' => $name,
            'provider' => $provider,
            'endpoint_url' => $endpointUrl !== '' ? $endpointUrl : null,
            'region' => isset($body['region']) ? trim((string)$body['region']) : null,
            'bucket_or_root' => isset($body['bucket_or_root']) ? trim((string)$body['bucket_or_root']) : null,
            'base_prefix' => isset($body['base_prefix']) ? trim((string)$body['base_prefix'], '/') : null,
            'auth_mode' => isset($body['auth_mode']) ? trim((string)$body['auth_mode']) : 'keys',
            'config' => $cfg,
            'encrypted_credentials' => $encryptedCreds,
            'secret_hint' => $secretHint,
            'allow_private_endpoint' => $allowPrivate ? 1 : 0,
            'visibility' => 'team',
            'created_by' => (string)$user['id'],
        ]);

        $this->recordLog($request, 'storage.connection_created', null, null, null, (string)$user['id'], 'human', 201, 0, [
            'connection_id' => $connId,
            'provider' => $provider,
            'name' => $name,
        ]);

        return Response::json(['connection' => $conn], 'External storage connection saved with AES-256-GCM encrypted credentials.', 201);
    }

    public function updateConnection(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can edit external storage providers.', 403);
        }

        $existing = $this->repo->findConnectionWithSecrets($id);
        if ($existing === null) {
            return Response::error('External storage connection not found.', 404);
        }

        $body = $request->getBody();
        $provider = (string)$existing['provider'];
        $updates = [];

        if (isset($body['name'])) {
            $name = trim((string)$body['name']);
            if ($name === '' || strlen($name) > 120) {
                return Response::error('Connection name must be 1–120 characters.', 422);
            }
            $updates['name'] = $name;
        }

        $endpointUrl = array_key_exists('endpoint_url', $body)
            ? trim((string)$body['endpoint_url'])
            : (string)($existing['endpoint_url'] ?? '');
        $allowPrivate = array_key_exists('allow_private_endpoint', $body)
            ? (bool)$body['allow_private_endpoint']
            : (bool)$existing['allow_private_endpoint'];

        try {
            \Nexus\Assets\Providers\ExternalStorageRegistry::assertSafeEndpoint($provider, $endpointUrl, $allowPrivate);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422);
        }

        if (array_key_exists('endpoint_url', $body)) {
            $updates['endpoint_url'] = $endpointUrl !== '' ? $endpointUrl : null;
        }
        if (array_key_exists('allow_private_endpoint', $body)) {
            $updates['allow_private_endpoint'] = $allowPrivate ? 1 : 0;
        }
        if (array_key_exists('region', $body)) {
            $reg = trim((string)$body['region']);
            $updates['region'] = $reg !== '' ? $reg : null;
        }
        if (array_key_exists('bucket_or_root', $body)) {
            $bkt = trim((string)$body['bucket_or_root']);
            $updates['bucket_or_root'] = $bkt !== '' ? $bkt : null;
        }
        if (array_key_exists('base_prefix', $body)) {
            $bp = trim((string)$body['base_prefix'], '/');
            $updates['base_prefix'] = $bp !== '' ? $bp : null;
        }
        if (array_key_exists('auth_mode', $body)) {
            $updates['auth_mode'] = trim((string)$body['auth_mode']) ?: 'keys';
        }
        if (array_key_exists('path_style', $body) || (isset($body['config']) && is_array($body['config']))) {
            $cfg = is_array($existing['config'] ?? null) ? $existing['config'] : [];
            if (isset($body['config']) && is_array($body['config'])) {
                $cfg = array_merge($cfg, $body['config']);
            }
            if (array_key_exists('path_style', $body)) {
                $cfg['path_style'] = (bool)$body['path_style'];
            }
            $updates['config'] = $cfg;
        }

        // Safely merge any newly supplied non-empty credential keys onto existing decrypted credentials
        if (isset($body['credentials']) && is_array($body['credentials'])) {
            $incoming = [];
            foreach ($body['credentials'] as $k => $v) {
                if (is_string($v) && trim($v) !== '') {
                    $incoming[(string)$k] = trim($v);
                } elseif (is_array($v) && !empty($v)) {
                    $incoming[(string)$k] = $v;
                }
            }
            if (!empty($incoming)) {
                $existingCreds = [];
                try {
                    $existingCreds = $this->extRegistry->decryptCredentials($id, $existing['encrypted_credentials'] ?? null);
                } catch (\Throwable) {
                    $existingCreds = [];
                }
                // If switching Google Drive auth mode, start clean with incoming credentials for that mode if switching away from SA
                $merged = array_merge($existingCreds, $incoming);
                $updates['encrypted_credentials'] = $this->extRegistry->encryptCredentials($id, $merged);
                $updates['secret_hint'] = \Nexus\Assets\Providers\ExternalStorageRegistry::buildSecretHint($provider, $merged);
            }
        }

        $updates['status'] = 'unverified';
        $updates['last_error'] = null;

        $updated = $this->repo->updateConnection($id, $updates);
        $this->recordLog($request, 'storage.connection_updated', null, null, null, (string)$user['id'], 'human', 200, 0, [
            'connection_id' => $id,
            'provider' => $provider,
            'fields' => array_values(array_diff(array_keys($updates), ['encrypted_credentials'])),
        ]);

        return Response::json(['connection' => $updated], 'External storage connection updated. Click "Verify Connection" to test.');
    }

    public function deleteConnection(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can remove external storage connections.', 403);
        }
        $conn = $this->repo->findConnectionById($id);
        if ($conn === null) {
            return Response::error('External storage connection not found.', 404);
        }

        $this->repo->deleteConnection($id);
        $this->recordLog($request, 'storage.connection_deleted', null, null, null, (string)$user['id'], 'human', 200, 0, [
            'connection_id' => $id,
            'provider' => $conn['provider'],
            'name' => $conn['name'],
        ]);
        return Response::json(['deleted' => true], 'External storage connection removed and encrypted credentials scrubbed.');
    }

    public function verifyConnection(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can verify external storage connections.', 403);
        }
        $conn = $this->repo->findConnectionWithSecrets($id);
        if ($conn === null) {
            return Response::error('External storage connection not found.', 404);
        }

        try {
            $creds = $this->extRegistry->decryptCredentials($id, $conn['encrypted_credentials'] ?? null);
            $adapter = $this->extRegistry->get((string)$conn['provider']);
            $res = $adapter->verify($conn, $creds);
        } catch (\Throwable $e) {
            $res = ['ok' => false, 'latency_ms' => 0, 'message' => $e->getMessage()];
        }

        $now = AssetRepository::nowUtc();
        $connUpdates = [
            'status' => !empty($res['ok']) ? 'connected' : 'error',
            'last_verified_at' => $now,
            'last_latency_ms' => (int)($res['latency_ms'] ?? 0),
            'last_error' => !empty($res['ok']) ? null : substr((string)($res['message'] ?? 'Verification failed'), 0, 500),
        ];
        if (!empty($res['ok']) && !empty($res['quota']) && is_array($res['quota'])) {
            $cfg = is_array($conn['config'] ?? null) ? $conn['config'] : [];
            $limit = isset($res['quota']['limit_bytes']) ? (int)$res['quota']['limit_bytes'] : 0;
            $used = isset($res['quota']['used_bytes']) ? (int)$res['quota']['used_bytes'] : 0;
            if ($limit > 0) {
                $cfg['quota_limit_bytes'] = $limit;
                $cfg['quota_used_bytes'] = $used;
                $cfg['quota_free_bytes'] = max(0, $limit - $used);
                $cfg['quota_updated_at'] = $now;
                $connUpdates['config'] = $cfg;
            }
        }
        $updated = $this->repo->updateConnection($id, $connUpdates);

        $this->recordLog($request, 'storage.connection_verified', null, null, null, (string)$user['id'], 'human', !empty($res['ok']) ? 200 : 502, 0, [
            'connection_id' => $id,
            'provider' => $conn['provider'],
            'ok' => !empty($res['ok']),
            'latency_ms' => (int)($res['latency_ms'] ?? 0),
        ]);

        return Response::json([
            'connection' => $updated,
            'verification' => $res,
        ], !empty($res['ok']) ? (string)$res['message'] : ('Connection failed: ' . (string)$res['message']));
    }

    public function browseConnection(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can browse external storage connections.', 403);
        }
        $conn = $this->repo->findConnectionWithSecrets($id);
        if ($conn === null) {
            return Response::error('External storage connection not found.', 404);
        }

        $qp = $request->getQueryParams();
        $prefix = trim((string)($qp['prefix'] ?? ''));
        $limit = min(200, max(1, (int)($qp['limit'] ?? 100)));

        try {
            $creds = $this->extRegistry->decryptCredentials($id, $conn['encrypted_credentials'] ?? null);
            $adapter = $this->extRegistry->get((string)$conn['provider']);
            $items = $adapter->listObjects($conn, $creds, $prefix, $limit);
        } catch (\Throwable $e) {
            return Response::error('Unable to browse external storage: ' . $e->getMessage(), 502);
        }

        return Response::json([
            'connection_id' => $id,
            'provider' => $conn['provider'],
            'prefix' => $prefix,
            'items' => $items,
        ], 'Remote objects retrieved.');
    }

    public function importFromConnection(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can import from external storage connections.', 403);
        }
        $conn = $this->repo->findConnectionWithSecrets($id);
        if ($conn === null) {
            return Response::error('External storage connection not found.', 404);
        }

        $body = $request->getBody();
        $remoteKey = trim((string)($body['remote_key'] ?? ''));
        if ($remoteKey === '') {
            return Response::error('remote_key is required to import an object.', 422);
        }

        $vaultId = trim((string)($body['vault_id'] ?? 'vlt_general')) ?: 'vlt_general';
        $this->repo->ensureDefaultVaults();
        $vault = $this->repo->findVaultById($vaultId) ?? $this->repo->findVaultBySlug($vaultId);
        if ($vault === null) {
            return Response::error("Target vault '{$vaultId}' not found.", 404);
        }

        $filename = trim((string)($body['filename'] ?? '')) ?: (basename($remoteKey) ?: 'imported-asset.bin');
        $mode = strtolower(trim((string)($body['mode'] ?? 'copy')));
        $encrypt = array_key_exists('encrypt', $body) ? (bool)$body['encrypt'] : (bool)$vault['default_encrypted'];

        try {
            $creds = $this->extRegistry->decryptCredentials($id, $conn['encrypted_credentials'] ?? null);
            $adapter = $this->extRegistry->get((string)$conn['provider']);
            $rawBytes = $adapter->getObject($conn, $creds, $remoteKey);
        } catch (\Throwable $e) {
            return Response::error('Failed to download remote object: ' . $e->getMessage(), 502);
        }

        // F-42: Enforce vault quota_bytes when copying remote bytes into a local vault
        if ($mode !== 'mount') {
            $vaultQuota = (int)($vault['quota_bytes'] ?? 0);
            if ($vaultQuota > 0 && empty($vault['storage_connection_id'])) {
                $existingInVault = $this->repo->listAssets(['vault_id' => (string)$vault['id']], 10000);
                $usedBytes = 0;
                foreach ($existingInVault as $existingAsset) {
                    $usedBytes += (int)($existingAsset['disk_bytes'] ?? $existingAsset['size_bytes'] ?? 0);
                }
                if (($usedBytes + strlen($rawBytes)) > $vaultQuota) {
                    return Response::error('Target vault storage quota exceeded.', 413);
                }
            }
        }

        $assetId = AssetRepository::generateId('ast');
        if ($mode === 'mount') {
            try {
                $validated = $this->storage->validateBytes($filename, $rawBytes, true);
            } catch (InvalidArgumentException $e) {
                return Response::error($e->getMessage(), 422);
            }
            $asset = $this->repo->createAsset([
                'id' => $assetId,
                'vault_id' => (string)$vault['id'],
                'owner_id' => (string)$user['id'],
                'owner_type' => 'human',
                'source_type' => 'external_import',
                'source_id' => $id . ':' . $remoteKey,
                'original_filename' => $validated['original_filename'],
                'stored_filename' => basename($remoteKey),
                'storage_driver' => 'external_' . (string)$conn['provider'],
                'storage_rel_path' => 'external://' . $id . '/' . $remoteKey,
                'storage_connection_id' => $id,
                'remote_key' => $remoteKey,
                'mime_type' => $validated['mime_type'],
                'extension' => $validated['extension'],
                'size_bytes' => $validated['size_bytes'],
                'disk_bytes' => $validated['size_bytes'],
                'sha256_hash' => $validated['sha256_hash'],
                'is_encrypted' => 0,
                'visibility' => 'private',
                'classification' => 'internal',
                'tags' => ['external', (string)$conn['provider']],
                'metadata' => array_merge($validated['metadata'], ['external_connection_name' => $conn['name'], 'import_mode' => 'mount']),
            ]);
        } else {
            try {
                $stored = $this->storage->storeBytes($vault, $assetId, $filename, $rawBytes, $encrypt);
            } catch (InvalidArgumentException $e) {
                return Response::error($e->getMessage(), 422);
            }
            $asset = $this->repo->createAsset([
                'id' => $assetId,
                'vault_id' => (string)$vault['id'],
                'owner_id' => (string)$user['id'],
                'owner_type' => 'human',
                'source_type' => 'external_import',
                'source_id' => $id . ':' . $remoteKey,
                'original_filename' => $stored['original_filename'],
                'stored_filename' => $stored['stored_filename'],
                'storage_driver' => $stored['storage_driver'],
                'storage_rel_path' => $stored['storage_rel_path'],
                'storage_connection_id' => $stored['storage_connection_id'] ?? null,
                'remote_key' => $stored['remote_key'] ?? null,
                'mime_type' => $stored['mime_type'],
                'extension' => $stored['extension'],
                'size_bytes' => $stored['size_bytes'],
                'disk_bytes' => $stored['disk_bytes'],
                'sha256_hash' => $stored['sha256_hash'],
                'is_encrypted' => $stored['is_encrypted'] ? 1 : 0,
                'encryption_algo' => $stored['encryption_algo'],
                'visibility' => 'private',
                'classification' => 'internal',
                'tags' => ['imported', (string)$conn['provider']],
                'metadata' => array_merge($stored['metadata'] ?? [], ['imported_from' => $conn['name'], 'source_remote_key' => $remoteKey]),
            ]);
        }

        $this->recordLog($request, 'storage.remote_imported', (string)$asset['id'], (string)$vault['id'], null, (string)$user['id'], 'human', 201, strlen($rawBytes), [
            'connection_id' => $id,
            'provider' => $conn['provider'],
            'remote_key' => $remoteKey,
            'mode' => $mode,
        ]);

        return Response::json(['asset' => $asset], 'Remote file imported into Asset Manager.', 201);
    }

    public function mirrorAsset(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can mirror assets to external storage connections.', 403);
        }
        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'manage') && !$this->perms->can($asset, $user, 'download')) {
            return Response::error('You do not have permission to mirror this asset.', 403);
        }

        $body = $request->getBody();
        $connId = trim((string)($body['connection_id'] ?? ''));
        if ($connId === '') {
            return Response::error('connection_id is required.', 422);
        }
        $conn = $this->repo->findConnectionWithSecrets($connId);
        if ($conn === null) {
            return Response::error('Target external storage connection not found.', 404);
        }

        $remotePrefix = trim((string)($body['remote_prefix'] ?? ''), '/');
        $encryptRemote = array_key_exists('encrypt_remote', $body) ? (bool)$body['encrypt_remote'] : (bool)$asset['is_encrypted'];

        try {
            $res = $this->storage->mirrorAssetToConnection($asset, $conn, $remotePrefix, $encryptRemote);
        } catch (\Throwable $e) {
            return Response::error('Mirror to external storage failed: ' . $e->getMessage(), 502);
        }

        $now = AssetRepository::nowUtc();
        $updated = $this->repo->updateAsset($id, [
            'mirror_connection_id' => $connId,
            'mirror_remote_key' => $res['remote_key'],
            'last_mirrored_at' => $now,
        ]);

        $this->recordLog($request, 'asset.mirrored', $id, (string)$asset['vault_id'], null, (string)$user['id'], 'human', 200, $res['size_bytes'], [
            'connection_id' => $connId,
            'provider' => $res['provider'],
            'remote_key' => $res['remote_key'],
            'encrypted_remote' => $res['encrypted'],
        ]);

        return Response::json([
            'asset' => $updated,
            'mirror' => $res,
        ], 'Asset pushed to ' . $conn['name'] . ($res['encrypted'] ? ' (Zero-Knowledge AES-256-GCM encrypted).' : '.'));
    }

    // ── Assets CRUD, Upload, Download, Verify & Sync ───────────────────────────

    public function listAssets(Request $request): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }

        try {
            $this->pmSync->syncAll();
        } catch (\Throwable) {
            // non-fatal
        }

        $qp = $request->getQueryParams();
        $filters = [
            'vault_id' => (string)($qp['vault_id'] ?? ''),
            'source_type' => (string)($qp['source_type'] ?? ''),
            'mime_group' => (string)($qp['mime_group'] ?? ''),
            'encrypted' => (string)($qp['encrypted'] ?? ''),
            'q' => (string)($qp['q'] ?? ''),
            'limit' => min(500, max(1, (int)($qp['limit'] ?? 200))),
        ];

        $all = $this->repo->listAssets($filters);
        $visible = [];
        foreach ($all as $asset) {
            $eff = $this->perms->effectivePermissions($asset, $user);
            if ($eff['view']) {
                $asset['effective_permissions'] = $eff;
                $visible[] = $asset;
            }
        }

        return Response::json(['assets' => $visible, 'count' => count($visible)], 'Assets retrieved.');
    }

    public function uploadAsset(Request $request): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $vaultId = 'vlt_general';
        $encryptParam = null;
        $visibility = 'private';
        $classification = 'internal';
        $tags = [];
        $notes = '';
        $originalFilename = '';
        $rawBytes = '';

        // 1. Multipart file upload
        if (!empty($_FILES['file']) && is_array($_FILES['file'])) {
            $file = $_FILES['file'];
            $err = (int)($file['error'] ?? UPLOAD_ERR_NO_FILE);
            if ($err !== UPLOAD_ERR_OK) {
                return Response::error('File upload failed with PHP upload error code ' . $err . '.', 422);
            }
            $tmp = (string)($file['tmp_name'] ?? '');
            if ($tmp === '' || !is_file($tmp)) {
                return Response::error('Uploaded file payload is missing.', 422);
            }
            $rawBytes = (string)@file_get_contents($tmp);
            $originalFilename = (string)($file['name'] ?? 'upload.bin');

            $vaultId = trim((string)($_POST['vault_id'] ?? 'vlt_general')) ?: 'vlt_general';
            if (isset($_POST['encrypt']) && $_POST['encrypt'] !== '') {
                $encryptParam = in_array(strtolower((string)$_POST['encrypt']), ['1', 'true', 'yes', 'on'], true);
            }
            $visibility = strtolower(trim((string)($_POST['visibility'] ?? 'private')));
            $classification = strtolower(trim((string)($_POST['classification'] ?? 'internal')));
            $notes = trim((string)($_POST['notes'] ?? ''));
            $tagsRaw = trim((string)($_POST['tags'] ?? ''));
            if ($tagsRaw !== '') {
                $tags = array_values(array_filter(array_map('trim', explode(',', $tagsRaw))));
            }
        } else {
            // 2. JSON base64 upload
            $body = $request->getBody();
            $originalFilename = trim((string)($body['filename'] ?? ''));
            $b64 = (string)($body['content_base64'] ?? '');
            if ($originalFilename === '' || $b64 === '') {
                return Response::error('Provide either multipart "file" or JSON "filename" + "content_base64".', 422);
            }
            $decoded = base64_decode($b64, true);
            if ($decoded === false) {
                return Response::error('Invalid base64 payload.', 422);
            }
            $rawBytes = $decoded;
            $vaultId = trim((string)($body['vault_id'] ?? 'vlt_general')) ?: 'vlt_general';
            if (array_key_exists('encrypt', $body)) {
                $encryptParam = (bool)$body['encrypt'];
            }
            $visibility = strtolower(trim((string)($body['visibility'] ?? 'private')));
            $classification = strtolower(trim((string)($body['classification'] ?? 'internal')));
            $notes = trim((string)($body['notes'] ?? ''));
            if (isset($body['tags']) && is_array($body['tags'])) {
                $tags = array_values(array_filter(array_map('trim', array_map('strval', $body['tags']))));
            }
        }

        if (!in_array($visibility, ['private', 'team', 'restricted'], true)) {
            $visibility = 'private';
        }
        if (!in_array($classification, ['public', 'internal', 'confidential', 'restricted'], true)) {
            $classification = 'internal';
        }

        $this->repo->ensureDefaultVaults();
        $vault = $this->repo->findVaultById($vaultId) ?? $this->repo->findVaultBySlug($vaultId);
        if ($vault === null) {
            return Response::error("Target vault '{$vaultId}' not found.", 404);
        }

        // F-42: Enforce vault write authorization (admin, vault creator, team vault, or explicit vault manage ACL)
        if (!$this->canUploadToVault($vault, $user)) {
            return Response::error('You do not have permission to upload assets to this vault.', 403);
        }

        // F-42: Enforce vault quota_bytes before persisting new asset bytes
        $vaultQuota = (int)($vault['quota_bytes'] ?? 0);
        if ($vaultQuota > 0 && empty($vault['storage_connection_id'])) {
            $existingInVault = $this->repo->listAssets(['vault_id' => (string)$vault['id']], 10000);
            $usedBytes = 0;
            foreach ($existingInVault as $existingAsset) {
                $usedBytes += (int)($existingAsset['disk_bytes'] ?? $existingAsset['size_bytes'] ?? 0);
            }
            if (($usedBytes + strlen($rawBytes)) > $vaultQuota) {
                return Response::error('Target vault storage quota exceeded.', 413);
            }
        }

        $shouldEncrypt = $encryptParam !== null ? $encryptParam : (bool)$vault['default_encrypted'];
        $assetId = AssetRepository::generateId('ast');

        try {
            $stored = $this->storage->storeBytes($vault, $assetId, $originalFilename, $rawBytes, $shouldEncrypt);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422);
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), 500);
        }

        $meta = $stored['metadata'] ?? [];
        if ($notes !== '') {
            $meta['notes'] = substr($notes, 0, 1000);
        }

        $asset = $this->repo->createAsset([
            'id' => $assetId,
            'vault_id' => (string)$vault['id'],
            'owner_id' => (string)$user['id'],
            'owner_type' => 'human',
            'source_type' => 'upload',
            'original_filename' => $stored['original_filename'],
            'stored_filename' => $stored['stored_filename'],
            'storage_driver' => (string)($stored['storage_driver'] ?? 'local_private'),
            'storage_rel_path' => $stored['storage_rel_path'],
            'storage_connection_id' => $stored['storage_connection_id'] ?? null,
            'remote_key' => $stored['remote_key'] ?? null,
            'mime_type' => $stored['mime_type'],
            'extension' => $stored['extension'],
            'size_bytes' => $stored['size_bytes'],
            'disk_bytes' => $stored['disk_bytes'],
            'sha256_hash' => $stored['sha256_hash'],
            'is_encrypted' => $stored['is_encrypted'] ? 1 : 0,
            'encryption_algo' => $stored['encryption_algo'],
            'visibility' => $visibility,
            'classification' => $classification,
            'tags' => $tags,
            'metadata' => $meta,
            'integrity_status' => 'verified',
        ]);

        $this->recordLog(
            $request,
            'asset.uploaded',
            (string)$asset['id'],
            (string)$vault['id'],
            null,
            (string)$user['id'],
            'human',
            201,
            (int)$asset['size_bytes'],
            [
                'filename' => $asset['original_filename'],
                'mime_type' => $asset['mime_type'],
                'encrypted' => $asset['is_encrypted'],
                'sha256' => $asset['sha256_hash'],
            ]
        );

        $asset['effective_permissions'] = $this->perms->effectivePermissions($asset, $user);
        return Response::json(['asset' => $asset], 'Asset uploaded and indexed.', 201);
    }

    public function syncPmAttachments(Request $request): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $summary = $this->pmSync->syncAll();
        $this->recordLog($request, 'asset.pm_synced', null, 'vlt_pm_attachments', null, (string)$user['id'], 'human', 200, 0, $summary);
        return Response::json($summary, 'PM ticket attachments reconciled with Asset Manager.');
    }

    public function getAsset(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }

        $eff = $this->perms->effectivePermissions($asset, $user);
        if (!$eff['view']) {
            return Response::error('You do not have permission to inspect this asset.', 403);
        }

        $vault = $this->repo->findVaultById((string)$asset['vault_id']);
        $disk = $this->storage->inspectDiskMetadata($asset);
        $permissions = $eff['manage'] ? $this->repo->listPermissionsForAsset($id) : [];
        $shares = ($eff['share'] || $eff['manage'])
            ? array_map([$this->shares, 'sanitizeForResponse'], $this->repo->listShareLinksForAsset($id))
            : [];
        $logs = $this->repo->listAccessLogs($id, null, 50);

        $this->recordLog($request, 'asset.viewed', $id, (string)$asset['vault_id'], null, (string)$user['id'], 'human', 200, 0, ['filename' => $asset['original_filename']]);

        $asset['effective_permissions'] = $eff;
        return Response::json([
            'asset' => $asset,
            'vault' => $vault,
            'disk' => $disk,
            'permissions' => $permissions,
            'shares' => $shares,
            'logs' => $logs,
        ], 'Asset inspection loaded.');
    }

    public function updateAsset(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'manage')) {
            return Response::error('You do not have permission to modify this asset.', 403);
        }

        $body = $request->getBody();
        $updates = [];

        if (isset($body['original_filename'])) {
            $name = basename(str_replace(['\\', "\0", "\r", "\n"], ['/', '', '', ''], trim((string)$body['original_filename'])));
            if ($name !== '') {
                $updates['original_filename'] = substr($name, 0, 200);
            }
        }
        if (isset($body['visibility']) && in_array(strtolower((string)$body['visibility']), ['private', 'team', 'restricted'], true)) {
            $updates['visibility'] = strtolower((string)$body['visibility']);
        }
        if (isset($body['classification']) && in_array(strtolower((string)$body['classification']), ['public', 'internal', 'confidential', 'restricted'], true)) {
            $updates['classification'] = strtolower((string)$body['classification']);
        }
        if (isset($body['tags']) && is_array($body['tags'])) {
            $updates['tags'] = array_values(array_filter(array_map('trim', array_map('strval', $body['tags']))));
        }
        if (array_key_exists('notes', $body)) {
            $meta = is_array($asset['metadata'] ?? null) ? $asset['metadata'] : [];
            $meta['notes'] = substr(trim((string)$body['notes']), 0, 1000);
            $updates['metadata'] = $meta;
        }

        if (array_key_exists('is_encrypted', $body)) {
            $targetEnc = (bool)$body['is_encrypted'];
            if ($targetEnc !== (bool)$asset['is_encrypted']) {
                try {
                    $rekey = $this->storage->rekeyEncryption($asset, $targetEnc);
                    $updates['is_encrypted'] = $rekey['is_encrypted'] ? 1 : 0;
                    $updates['encryption_algo'] = $rekey['encryption_algo'];
                    $updates['disk_bytes'] = $rekey['disk_bytes'];
                    $this->recordLog($request, 'asset.encrypted', $id, (string)$asset['vault_id'], null, (string)$user['id'], 'human', 200, $rekey['disk_bytes'], ['is_encrypted' => $targetEnc]);
                } catch (InvalidArgumentException $e) {
                    return Response::error($e->getMessage(), 422);
                } catch (RuntimeException $e) {
                    return Response::error($e->getMessage(), 500);
                }
            }
        }

        $updated = $this->repo->updateAsset($id, $updates);
        $this->recordLog($request, 'asset.updated', $id, (string)$asset['vault_id'], null, (string)$user['id'], 'human', 200, 0, ['fields' => array_keys($updates)]);
        return Response::json(['asset' => $updated], 'Asset updated.');
    }

    public function downloadAsset(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'download')) {
            return Response::error('You do not have permission to download this asset.', 403);
        }

        try {
            $bytes = $this->storage->readPlaintextBytes($asset);
        } catch (RuntimeException $e) {
            $status = in_array($e->getCode(), [404, 502, 503], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), $status);
        }

        $qp = $request->getQueryParams();
        $inline = ((string)($qp['inline'] ?? '0')) === '1';
        $safeInlineMimes = ['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'application/pdf', 'text/plain', 'text/markdown', 'application/json'];
        $disposition = ($inline && in_array((string)$asset['mime_type'], $safeInlineMimes, true)) ? 'inline' : 'attachment';

        $this->repo->updateAsset($id, [
            'download_count' => (int)$asset['download_count'] + 1,
            'last_accessed_at' => AssetRepository::nowUtc(),
        ]);

        $this->recordLog(
            $request,
            $inline ? 'asset.previewed' : 'asset.downloaded',
            $id,
            (string)$asset['vault_id'],
            null,
            (string)$user['id'],
            'human',
            200,
            strlen($bytes),
            ['disposition' => $disposition, 'encrypted' => (bool)$asset['is_encrypted']]
        );

        return $this->binaryResponse($bytes, (string)$asset['mime_type'], (string)$asset['original_filename'], $disposition);
    }

    public function verifyAsset(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'view')) {
            return Response::error('Forbidden.', 403);
        }

        $result = $this->storage->verifyIntegrity($asset);
        $now = AssetRepository::nowUtc();
        $this->repo->updateAsset($id, [
            'integrity_status' => $result['status'],
            'last_verified_at' => $now,
        ]);

        $eventType = $result['status'] === 'verified' ? 'asset.integrity_verified' : 'asset.integrity_failed';
        $this->recordLog($request, $eventType, $id, (string)$asset['vault_id'], null, (string)$user['id'], 'human', 200, 0, ['status' => $result['status']]);

        return Response::json([
            'integrity' => $result,
            'verified_at' => $now,
        ], $result['status'] === 'verified' ? 'SHA-256 integrity verified.' : 'Integrity mismatch or missing file detected.');
    }

    public function shredAsset(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'shred')) {
            return Response::error('You do not have permission to shred this asset.', 403);
        }

        // Revoke all share links, cryptographically overwrite & unlink file (protecting remote objects for non-admins / mounted imports), soft-delete catalog record
        $isExternal = $this->storage->isExternalAsset($asset);
        $isMountedExternal = $this->storage->isMountedExternalAsset($asset);
        $allowRemoteDelete = $this->perms->isAdmin($user) && !$isMountedExternal;

        $revokedShares = $this->repo->revokeAllShareLinksForAsset($id, (string)$user['id']);
        $shreddedDisk = $this->storage->shredFile($asset, $allowRemoteDelete);
        $this->repo->softDeleteAsset($id);

        if (($asset['source_type'] ?? '') === 'pm_attachment' && !empty($asset['source_id'])) {
            $this->repo->softDeletePmAttachment((string)$asset['source_id']);
        }

        $this->recordLog(
            $request,
            'asset.shredded',
            $id,
            (string)$asset['vault_id'],
            null,
            (string)$user['id'],
            'human',
            200,
            0,
            [
                'filename' => $asset['original_filename'],
                'disk_shredded' => $shreddedDisk,
                'remote_deleted' => $isExternal ? $shreddedDisk : false,
                'detached_only' => $isExternal && !$shreddedDisk,
                'revoked_shares' => $revokedShares,
            ]
        );

        $msg = ($isExternal && !$shreddedDisk)
            ? 'Asset detached from Nexus catalog and active share links revoked (remote object preserved).'
            : 'Asset cryptographically shredded and all active share links revoked.';

        return Response::json([
            'id' => $id,
            'disk_shredded' => $shreddedDisk,
            'remote_deleted' => $isExternal ? $shreddedDisk : false,
            'revoked_shares' => $revokedShares,
        ], $msg);
    }

    // ── Permissions (ACL) Endpoints ────────────────────────────────────────────

    public function listPermissions(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'manage')) {
            return Response::error('Only asset managers or admins can view ACLs.', 403);
        }

        return Response::json(['permissions' => $this->repo->listPermissionsForAsset($id)], 'Asset permissions retrieved.');
    }

    public function grantPermission(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'manage')) {
            return Response::error('Only asset managers or admins can grant permissions.', 403);
        }

        $body = $request->getBody();
        $subjectType = strtolower(trim((string)($body['subject_type'] ?? '')));
        $subjectId = trim((string)($body['subject_id'] ?? ''));

        if (!in_array($subjectType, AssetPermissionService::VALID_SUBJECT_TYPES, true) || $subjectId === '') {
            return Response::error('Valid subject_type (user|role|group) and subject_id are required.', 422);
        }

        $perm = $this->repo->upsertPermission([
            'asset_id' => $id,
            'vault_id' => null,
            'subject_type' => $subjectType,
            'subject_id' => substr($subjectId, 0, 64),
            'can_view' => array_key_exists('can_view', $body) ? (bool)$body['can_view'] : true,
            'can_download' => array_key_exists('can_download', $body) ? (bool)$body['can_download'] : true,
            'can_share' => !empty($body['can_share']),
            'can_manage' => !empty($body['can_manage']),
            'can_shred' => !empty($body['can_shred']),
            'granted_by' => (string)$user['id'],
            'expires_at' => !empty($body['expires_at']) ? (string)$body['expires_at'] : null,
        ]);

        $this->recordLog($request, 'permission.granted', $id, (string)$asset['vault_id'], null, (string)$user['id'], 'human', 201, 0, [
            'subject' => $subjectType . ':' . $subjectId,
            'can_download' => $perm['can_download'],
            'can_share' => $perm['can_share'],
            'can_manage' => $perm['can_manage'],
            'can_shred' => $perm['can_shred'],
        ]);

        return Response::json(['permission' => $perm], 'ACL permission saved.', 201);
    }

    public function revokePermission(Request $request, string $id, string $permId): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'manage')) {
            return Response::error('Only asset managers or admins can revoke permissions.', 403);
        }

        $deleted = $this->repo->deletePermission($permId, $id);
        if (!$deleted) {
            return Response::error('Permission entry not found.', 404);
        }

        $this->recordLog($request, 'permission.revoked', $id, (string)$asset['vault_id'], null, (string)$user['id'], 'human', 200, 0, ['permission_id' => $permId]);
        return Response::json(['revoked' => true], 'ACL permission revoked.');
    }

    // ── Share Links Endpoints ──────────────────────────────────────────────────

    public function listShares(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'share') && !$this->perms->can($asset, $user, 'manage')) {
            return Response::error('You do not have permission to view share links for this asset.', 403);
        }

        $links = array_map([$this->shares, 'sanitizeForResponse'], $this->repo->listShareLinksForAsset($id));
        return Response::json(['shares' => $links], 'Share links retrieved.');
    }

    public function createShare(Request $request, string $id): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'share') && !$this->perms->can($asset, $user, 'manage')) {
            return Response::error('You do not have permission to create share links for this asset.', 403);
        }

        $body = $request->getBody();
        try {
            $share = $this->shares->createShareLink($asset, (string)$user['id'], $body);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422);
        }

        $appBase = Request::getAppBase();
        $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
        $host = (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
        $sharePath = $appBase . '/s/' . $share['raw_token'];
        $share['share_path'] = $sharePath;
        $share['share_url'] = $scheme . '://' . $host . $sharePath;

        $this->recordLog(
            $request,
            'share.created',
            $id,
            (string)$asset['vault_id'],
            (string)$share['id'],
            (string)$user['id'],
            'human',
            201,
            0,
            [
                'is_one_time' => $share['is_one_time'],
                'max_downloads' => $share['max_downloads'],
                'has_passphrase' => $share['has_passphrase'],
                'expires_at' => $share['expires_at'],
            ]
        );

        return Response::json(['share' => $share], 'Secure share link created. Copy the URL now — the raw token will not be shown again.', 201);
    }

    public function revokeShare(Request $request, string $id, string $shareId): Response
    {
        $user = $this->requireAuthAndCsrf($request);
        if ($user instanceof Response) {
            return $user;
        }

        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'share') && !$this->perms->can($asset, $user, 'manage')) {
            return Response::error('Forbidden.', 403);
        }

        $revoked = $this->shares->revokeShareLink($shareId, $id, (string)$user['id']);
        if ($revoked === null) {
            return Response::error('Share link not found.', 404);
        }

        $this->recordLog($request, 'share.revoked', $id, (string)$asset['vault_id'], $shareId, (string)$user['id'], 'human', 200, 0, []);
        return Response::json(['share' => $revoked], 'Share link revoked immediately.');
    }

    // ── Public Share Inspection & Redemption API ───────────────────────────────

    public function inspectPublicShare(Request $request, string $token): Response
    {
        $user = $this->auth->user($request);
        $info = $this->shares->inspectToken($token, $request->getClientIp(), $user);
        if (($info['status'] ?? '') === 'not_found') {
            return Response::error('Share link not found.', 404);
        }
        return Response::json($info, 'Share link metadata loaded.');
    }

    public function redeemPublicShare(Request $request, string $token): Response
    {
        // F-36: Enforce CSRF token validation for browser/session share redemptions (Bearer API callers exempt)
        if ($request->getBearerToken() === null) {
            $this->session->start();
            $csrfToken = (string)($request->getHeader('x-csrf-token') ?? $request->get('csrf_token') ?? $_POST['_csrf'] ?? '');
            if ($this->session->getId() === '' || !$this->csrf->validateToken($csrfToken, $this->session->getId())) {
                return Response::error('Invalid or missing CSRF token.', 403);
            }
        }

        $body = $request->getBody();
        $passphrase = isset($body['passphrase'])
            ? (string)$body['passphrase']
            : (isset($_POST['passphrase']) ? (string)$_POST['passphrase'] : null);

        $user = $this->auth->user($request);
        $clientIp = $request->getClientIp();

        $res = $this->shares->redeemToken($token, $passphrase, $clientIp, $user);
        if (!$res['ok']) {
            $shareId = isset($res['share']['id']) ? (string)$res['share']['id'] : null;
            $assetId = isset($res['asset']['id']) ? (string)$res['asset']['id'] : null;
            $this->recordLog(
                $request,
                'share.denied',
                $assetId,
                isset($res['asset']['vault_id']) ? (string)$res['asset']['vault_id'] : null,
                $shareId,
                $user ? (string)$user['id'] : null,
                $user ? 'human' : 'public_share',
                (int)$res['http_status'],
                0,
                ['reason' => $res['reason'] ?? 'denied']
            );
            return Response::error((string)($res['reason'] ?? 'Share link cannot be redeemed.'), (int)$res['http_status']);
        }

        $asset = $res['asset'];
        $share = $res['share'];

        try {
            $bytes = $this->storage->readPlaintextBytes($asset);
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), 500);
        }

        $this->repo->updateAsset((string)$asset['id'], [
            'download_count' => (int)$asset['download_count'] + 1,
            'last_accessed_at' => AssetRepository::nowUtc(),
        ]);

        $this->recordLog(
            $request,
            'share.redeemed',
            (string)$asset['id'],
            (string)$asset['vault_id'],
            (string)$share['id'],
            $user ? (string)$user['id'] : null,
            $user ? 'human' : 'public_share',
            200,
            strlen($bytes),
            ['burned' => (bool)$res['burned'], 'download_count' => $share['download_count']]
        );

        if (!empty($res['burned'])) {
            $this->recordLog(
                $request,
                'share.burned',
                (string)$asset['id'],
                (string)$asset['vault_id'],
                (string)$share['id'],
                $user ? (string)$user['id'] : null,
                $user ? 'human' : 'public_share',
                200,
                0,
                ['reason' => $share['is_one_time'] ? 'one_time_consumed' : 'max_downloads_reached']
            );
        }

        return $this->binaryResponse($bytes, (string)$asset['mime_type'], (string)$asset['original_filename'], 'attachment');
    }

    // ── Access Logs Endpoints ──────────────────────────────────────────────────

    public function listGlobalLogs(Request $request): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }
        if (!$this->perms->isAdmin($user)) {
            return Response::error('Only system administrators can view global asset access logs.', 403);
        }
        $qp = $request->getQueryParams();
        $eventType = trim((string)($qp['event_type'] ?? ''));
        $limit = min(300, max(1, (int)($qp['limit'] ?? 100)));
        $logs = $this->repo->listAccessLogs(null, $eventType !== '' ? $eventType : null, $limit);
        return Response::json(['logs' => $logs], 'Asset access logs retrieved.');
    }

    public function listAssetLogs(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request);
        if ($user instanceof Response) {
            return $user;
        }
        $asset = $this->repo->findAssetById($id);
        if ($asset === null) {
            return Response::error('Asset not found.', 404);
        }
        if (!$this->perms->can($asset, $user, 'view')) {
            return Response::error('Forbidden.', 403);
        }
        $logs = $this->repo->listAccessLogs($id, null, 100);
        return Response::json(['logs' => $logs], 'Asset access logs retrieved.');
    }

    // ── Helpers ────────────────────────────────────────────────────────────────

    /**
     * @return array<string, mixed>|Response
     */
    private function requireAuth(Request $request): array|Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', 401);
        }
        return $user;
    }

    /**
     * @return array<string, mixed>|Response
     */
    private function requireAuthAndCsrf(Request $request): array|Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', 401);
        }
        // Bearer tokens are exempt from CSRF; SessionCookie requires X-CSRF-Token
        if ($request->getBearerToken() === null) {
            $this->session->start();
            $token = (string)($request->getHeader('x-csrf-token') ?? $_POST['_csrf'] ?? '');
            if ($this->session->getId() === '' || !$this->csrf->validateToken($token, $this->session->getId())) {
                return Response::error('Invalid or missing CSRF token.', 403);
            }
        }
        return $user;
    }

    /**
     * Verify whether a user is authorized to upload assets into a target vault.
     *
     * @param array<string, mixed> $vault
     * @param array<string, mixed> $user
     */
    private function canUploadToVault(array $vault, array $user): bool
    {
        if ($this->perms->isAdmin($user)) {
            return true;
        }
        $userId = (string)($user['id'] ?? '');
        if ($userId !== '' && (string)($vault['created_by'] ?? '') === $userId) {
            return true;
        }
        if (strtolower((string)($vault['visibility'] ?? 'private')) === 'team') {
            return true;
        }

        $roleSlugs = $this->perms->getUserRoleSlugs($user);
        $groupIds = isset($user['groups']) && is_array($user['groups']) ? array_map('strval', $user['groups']) : [];
        $nowTs = time();
        foreach ($this->repo->listPermissionsForVault((string)($vault['id'] ?? '')) as $entry) {
            if (empty($entry['can_manage'])) {
                continue;
            }
            if (!empty($entry['expires_at'])) {
                $exp = strtotime((string)$entry['expires_at']);
                if ($exp !== false && $exp < $nowTs) {
                    continue;
                }
            }
            $stype = (string)($entry['subject_type'] ?? '');
            $sid = (string)($entry['subject_id'] ?? '');
            if (
                ($stype === 'user' && $userId !== '' && $sid === $userId)
                || ($stype === 'role' && in_array(strtolower($sid), $roleSlugs, true))
                || ($stype === 'group' && in_array($sid, $groupIds, true))
            ) {
                return true;
            }
        }
        return false;
    }

    private function binaryResponse(string $bytes, string $mimeType, string $filename, string $disposition): Response
    {
        $safeFilename = str_replace(['"', "\r", "\n"], '', $filename);
        $headers = [
            'Content-Type' => $mimeType,
            'Content-Length' => (string)strlen($bytes),
            'Content-Disposition' => $disposition . '; filename="' . $safeFilename . '"',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'private, no-store, max-age=0',
        ];
        if ($disposition === 'inline') {
            $headers['Content-Security-Policy'] = "default-src 'none'; sandbox";
        }
        return new Response($bytes, 200, $headers);
    }

    /**
     * @param array<string, mixed> $details
     */
    private function recordLog(
        Request $request,
        string $eventType,
        ?string $assetId,
        ?string $vaultId,
        ?string $shareLinkId,
        ?string $actorId,
        string $actorType,
        int $statusCode,
        int $bytesTransferred,
        array $details = []
    ): void {
        try {
            $this->repo->insertAccessLog([
                'asset_id' => $assetId,
                'vault_id' => $vaultId,
                'share_link_id' => $shareLinkId,
                'event_type' => $eventType,
                'actor_id' => $actorId,
                'actor_type' => $actorType,
                'ip_address' => $request->getClientIp(),
                'user_agent' => $request->getUserAgent(),
                'trace_id' => $request->getTraceId(),
                'status_code' => $statusCode,
                'bytes_transferred' => $bytesTransferred,
                'details' => $details,
            ]);
        } catch (\Throwable) {
            // Never break user response on secondary telemetry write
        }

        if ($this->audit !== null) {
            try {
                $this->audit->log(
                    $request->getTraceId(),
                    $actorId,
                    $eventType,
                    'assets',
                    $assetId ?? $vaultId ?? $shareLinkId,
                    $request->getClientIp(),
                    $request->getUserAgent(),
                    null,
                    $details
                );
            } catch (\Throwable) {
                // ignore
            }
        }
    }
}

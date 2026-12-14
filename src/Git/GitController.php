<?php
declare(strict_types=1);

namespace Nexus\Git;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Events\AuditLogger;
use Nexus\Git\Providers\ProviderRegistry;
use Nexus\Security\Csrf;
use Nexus\Security\Headers;
use Nexus\Security\Session;
use Nexus\Security\Validator;
use Nexus\View\View;
use RuntimeException;

/**
 * Dreambox Nexus Git Front End Controller (Web UI + /api/v1/git/* REST API)
 *
 * Enforces dual authentication (SessionCookie + CSRF for Web UI, BearerAuth for API),
 * uniform JSON envelopes with trace IDs, RBAC visibility isolation, and strict input validation.
 */
class GitController
{
    private GitRepositoryStore $store;
    private GitMirrorService $mirror;
    private ProviderRegistry $providers;
    private Auth $auth;
    private RoleManager $roleMgr;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private ?AuditLogger $audit;

    public function __construct(
        GitRepositoryStore $store,
        GitMirrorService $mirror,
        ProviderRegistry $providers,
        Auth $auth,
        RoleManager $roleMgr,
        View $view,
        Csrf $csrf,
        Session $session,
        ?AuditLogger $audit = null
    ) {
        $this->store = $store;
        $this->mirror = $mirror;
        $this->providers = $providers;
        $this->auth = $auth;
        $this->roleMgr = $roleMgr;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    /**
     * GET /git — Render the Git Workspace Console UI.
     */
    public function index(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login/?next=' . rawurlencode($appBase . '/git/'));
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

        $isAdmin = $this->isSystemAdmin($user);
        $connections = [];
        $repositories = [];
        try {
            $connections = $this->store->listConnections($user, $isAdmin);
            $repositories = $this->store->listRepositories($user, $isAdmin);
        } catch (\Throwable) {
            // Gracefully render UI if tables have not yet been migrated
        }

        $html = $this->view->render('git.index', [
            'user' => $user,
            'currentUser' => $user,
            'appBase' => $appBase,
            'nonce' => Headers::getNonce(),
            'csrfToken' => $csrfToken,
            'isSystemAdmin' => $isAdmin,
            'wsActive' => '/git',
            'connections' => $connections,
            'repositories' => $repositories,
            'supportedProviders' => $this->providers->supportedProviders(),
        ]);

        return Response::html($html);
    }

    // ── Connections API ────────────────────────────────────────────────────────

    /**
     * GET /api/v1/git/connections
     */
    public function listConnections(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $connections = $this->store->listConnections($user, $this->isSystemAdmin($user));
        return Response::json(
            ['connections' => $connections],
            'Git connections retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/git/connections
     */
    public function createConnection(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $payload = $request->getBody();
        $validator = Validator::make($payload, [
            'label' => 'required|string|min:1|max:128',
            'provider' => 'required|string|in:' . implode(',', GitRepositoryStore::VALID_PROVIDERS),
            'auth_type' => 'string|in:' . implode(',', GitRepositoryStore::VALID_AUTH_TYPES),
            'visibility' => 'string|in:' . implode(',', GitRepositoryStore::VALID_VISIBILITIES),
        ]);
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        try {
            $connection = $this->store->createConnection($user, $payload, $this->auditCtx($request));
            return Response::json(
                ['connection' => $connection],
                'Git connection created.',
                201,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['connection' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    /**
     * PUT /api/v1/git/connections/{id}
     */
    public function updateConnection(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $payload = $request->getBody();
        $validator = Validator::make($payload, [
            'label' => 'string|min:1|max:128',
            'provider' => 'string|in:' . implode(',', GitRepositoryStore::VALID_PROVIDERS),
            'auth_type' => 'string|in:' . implode(',', GitRepositoryStore::VALID_AUTH_TYPES),
            'visibility' => 'string|in:' . implode(',', GitRepositoryStore::VALID_VISIBILITIES),
        ]);
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        try {
            $updated = $this->store->updateConnection($id, $user, $payload, $this->isSystemAdmin($user), $this->auditCtx($request));
            if ($updated === null) {
                return Response::error('Git connection not found.', [], 404, [], $request->getTraceId());
            }
            return Response::json(
                ['connection' => $updated],
                'Git connection updated.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['connection' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    /**
     * DELETE /api/v1/git/connections/{id}
     */
    public function deleteConnection(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        try {
            $deleted = $this->store->deleteConnection($id, $user, $this->isSystemAdmin($user), $this->auditCtx($request));
            if (!$deleted) {
                return Response::error('Git connection not found.', [], 404, [], $request->getTraceId());
            }
            return Response::json(
                ['deleted' => true, 'id' => $id],
                'Git connection deleted and credentials scrubbed.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/git/connections/{id}/verify
     */
    public function verifyConnection(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $isAdmin = $this->isSystemAdmin($user);
        $connection = $this->store->getConnection($id, $user, $isAdmin);
        if ($connection === null) {
            return Response::error('Git connection not found.', [], 404, [], $request->getTraceId());
        }
        if (!$this->store->canModify($connection, $user, $isAdmin)) {
            return Response::error(
                'Forbidden: Only the connection owner or an administrator can verify this connection.',
                [],
                403,
                [],
                $request->getTraceId()
            );
        }

        $body = $request->getBody();
        if (!empty($body['test_url']) && is_string($body['test_url'])) {
            $testUrl = trim($body['test_url']);
            try {
                GitUrlValidator::assertMatchesConnectionOrigin($testUrl, (string)($connection['base_url'] ?? ''));
                GitUrlValidator::validateCloneUrl(
                    $testUrl,
                    $isAdmin && $this->mirror->allowsLocalPaths(),
                    $this->mirror->getAllowedLocalRoots()
                );
            } catch (InvalidArgumentException $e) {
                return Response::error($e->getMessage(), ['test_url' => [$e->getMessage()]], 422, [], $request->getTraceId());
            }
            $connection['test_url'] = $testUrl;
        }

        $secret = $this->store->getDecryptedSecret($id, $user, $isAdmin);
        $provider = $this->providers->resolve((string)$connection['provider']);

        try {
            $result = $provider->verifyConnection($connection, $secret);
            $updated = $this->store->markConnectionVerification(
                $id,
                (bool)$result['ok'],
                $result['ok'] ? null : (string)$result['message']
            );
            $this->logAudit($request, $user, 'GIT_CONNECTION_VERIFIED', 'git_connection', $id, null, [
                'verified' => (bool)$result['ok'],
                'identity' => $result['account'] ?? null,
            ]);

            return Response::json(
                [
                    'verified' => (bool)$result['ok'],
                    'identity' => $result['account'] ?? null,
                    'connection' => $updated ?? $connection,
                ],
                (string)($result['message'] ?? 'Verification completed.'),
                200,
                [],
                $request->getTraceId()
            );
        } catch (\Throwable $e) {
            $updated = $this->store->markConnectionVerification($id, false, $e->getMessage());
            return Response::json(
                [
                    'verified' => false,
                    'identity' => null,
                    'connection' => $updated ?? $connection,
                ],
                'Verification failed: ' . $e->getMessage(),
                200,
                [],
                $request->getTraceId()
            );
        }
    }

    /**
     * GET /api/v1/git/connections/{id}/remote-repos
     */
    public function listRemoteRepos(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $isAdmin = $this->isSystemAdmin($user);
        $connection = $this->store->getConnection($id, $user, $isAdmin);
        if ($connection === null) {
            return Response::error('Git connection not found.', [], 404, [], $request->getTraceId());
        }

        $provider = $this->providers->resolve((string)$connection['provider']);
        if (!$provider->supportsDiscovery()) {
            return Response::error(
                "Provider '{$connection['provider']}' does not support remote repository discovery. Add repositories directly by URL.",
                [],
                422,
                [],
                $request->getTraceId()
            );
        }

        $page = max(1, (int)$request->getString('page', '1'));
        $perPage = max(1, min(100, (int)$request->getString('per_page', '30')));
        $q = trim($request->getString('q', ''));
        $visibility = trim($request->getString('visibility', 'all'));

        $secret = $this->store->getDecryptedSecret($id, $user, $isAdmin);

        try {
            $repos = $provider->listRemoteRepos($connection, $secret, [
                'page' => $page,
                'per_page' => $perPage,
                'q' => $q,
                'visibility' => $visibility,
            ]);

            return Response::json(
                [
                    'repositories' => $repos,
                    'page' => $page,
                    'per_page' => $perPage,
                    'has_more' => count($repos) >= $perPage,
                ],
                'Remote repositories retrieved.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 502, [], $request->getTraceId());
        }
    }

    // ── Repositories API ───────────────────────────────────────────────────────

    /**
     * GET /api/v1/git/repositories
     */
    public function listRepositories(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $repos = $this->store->listRepositories($user, $this->isSystemAdmin($user));
        return Response::json(
            ['repositories' => $repos],
            'Git repositories retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/git/repositories
     */
    public function createRepository(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $payload = $request->getBody();
        $validator = Validator::make($payload, [
            'remote_url' => 'required|string|min:3|max:1024',
            'name' => 'string|max:160',
            'provider' => 'string|in:' . implode(',', GitRepositoryStore::VALID_PROVIDERS),
            'visibility' => 'string|in:' . implode(',', GitRepositoryStore::VALID_VISIBILITIES),
        ]);
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        $isAdmin = $this->isSystemAdmin($user);
        try {
            $repo = $this->store->createRepository(
                $user,
                $payload,
                $isAdmin,
                $isAdmin && $this->mirror->allowsLocalPaths(),
                $this->auditCtx($request),
                $this->mirror->getAllowedLocalRoots()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['remote_url' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        if (!empty($payload['auto_sync'])) {
            $repo = $this->performSync($repo, $user, $isAdmin, $request);
        }

        return Response::json(
            ['repository' => $repo],
            'Git repository added.',
            201,
            [],
            $request->getTraceId()
        );
    }

    /**
     * PUT /api/v1/git/repositories/reorder
     */
    public function reorderRepositories(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $payload = $request->getBody();
        $ids = $payload['repository_ids'] ?? null;
        if (!is_array($ids) || $ids === []) {
            return Response::error(
                'Validation failed.',
                ['repository_ids' => ['repository_ids must be a non-empty array of repository IDs.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        try {
            $repos = $this->store->reorderRepositories(
                $ids,
                $user,
                $this->isSystemAdmin($user),
                $this->auditCtx($request)
            );
            return Response::json(
                ['repositories' => $repos],
                'Git repository order updated.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['repository_ids' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    /**
     * DELETE /api/v1/git/repositories/{id}
     */
    public function deleteRepository(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        try {
            $deleted = $this->store->deleteRepository($id, $user, $this->isSystemAdmin($user), $this->auditCtx($request));
            if (!$deleted) {
                return Response::error('Git repository not found.', [], 404, [], $request->getTraceId());
            }
            $this->mirror->deleteMirror($id);

            return Response::json(
                ['deleted' => true, 'id' => $id],
                'Git repository deleted and local mirror purged.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/git/repositories/{id}/sync
     */
    public function syncRepository(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $isAdmin = $this->isSystemAdmin($user);
        $repo = $this->store->getRepository($id, $user, $isAdmin);
        if ($repo === null) {
            return Response::error('Git repository not found.', [], 404, [], $request->getTraceId());
        }

        $updated = $this->performSync($repo, $user, $isAdmin, $request);
        if (($updated['sync_status'] ?? '') === 'error') {
            return Response::error(
                'Repository sync failed: ' . (string)($updated['last_error'] ?? 'Unknown error'),
                ['repository' => [$updated['last_error'] ?? 'Sync failed']],
                502,
                [],
                $request->getTraceId()
            );
        }

        return Response::json(
            ['repository' => $updated],
            'Git repository mirror synchronized.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/git/repositories/{id}/refs
     */
    public function listRefs(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $isAdmin = $this->isSystemAdmin($user);
        $repo = $this->store->getRepository($id, $user, $isAdmin);
        if ($repo === null) {
            return Response::error('Git repository not found.', [], 404, [], $request->getTraceId());
        }

        try {
            if ($this->shouldUseGitHubApi($repo)) {
                $ctx = $this->resolveRepoConnection($repo, $user, $isAdmin);
                $refs = $this->getGitHubProvider()->listRefs($repo, $ctx['connection'], $ctx['secret']);
            } else {
                $refs = $this->mirror->listRefs($id);
            }
            return Response::json($refs, 'Repository refs retrieved.', 200, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 409, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/git/repositories/{id}/commits
     */
    public function listCommits(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $isAdmin = $this->isSystemAdmin($user);
        $repo = $this->store->getRepository($id, $user, $isAdmin);
        if ($repo === null) {
            return Response::error('Git repository not found.', [], 404, [], $request->getTraceId());
        }

        $ref = trim($request->getString('ref', ''));
        $limit = max(1, min(100, (int)$request->getString('limit', '30')));
        $offset = max(0, (int)$request->getString('offset', '0'));
        $path = trim($request->getString('path', ''));

        try {
            if ($this->shouldUseGitHubApi($repo)) {
                $ctx = $this->resolveRepoConnection($repo, $user, $isAdmin);
                $commits = $this->getGitHubProvider()->getCommits(
                    $repo,
                    $ctx['connection'],
                    $ctx['secret'],
                    $ref !== '' ? $ref : null,
                    $limit,
                    $offset,
                    $path !== '' ? $path : null
                );
            } else {
                $commits = $this->mirror->getCommits(
                    $id,
                    $ref !== '' ? $ref : null,
                    $limit,
                    $offset,
                    $path !== '' ? $path : null
                );
            }
            $effectiveRef = $ref !== '' ? $ref : (string)($repo['default_branch'] ?? 'HEAD');
            return Response::json(
                ['ref' => $effectiveRef, 'commits' => $commits],
                'Repository commits retrieved.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 409, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/git/repositories/{id}/tree
     */
    public function getTree(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $isAdmin = $this->isSystemAdmin($user);
        $repo = $this->store->getRepository($id, $user, $isAdmin);
        if ($repo === null) {
            return Response::error('Git repository not found.', [], 404, [], $request->getTraceId());
        }

        $ref = trim($request->getString('ref', ''));
        $path = $request->getString('path', '');

        try {
            if ($this->shouldUseGitHubApi($repo)) {
                $ctx = $this->resolveRepoConnection($repo, $user, $isAdmin);
                $tree = $this->getGitHubProvider()->getTree(
                    $repo,
                    $ctx['connection'],
                    $ctx['secret'],
                    $ref !== '' ? $ref : null,
                    $path
                );
            } else {
                $tree = $this->mirror->getTree($id, $ref !== '' ? $ref : null, $path);
            }
            return Response::json($tree, 'Repository tree retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['path' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 404, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/git/repositories/{id}/blob
     */
    public function getBlob(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $isAdmin = $this->isSystemAdmin($user);
        $repo = $this->store->getRepository($id, $user, $isAdmin);
        if ($repo === null) {
            return Response::error('Git repository not found.', [], 404, [], $request->getTraceId());
        }

        $ref = trim($request->getString('ref', ''));
        $path = $request->getString('path', '');
        if (trim($path) === '') {
            return Response::error('File path is required.', ['path' => ['The path query parameter is required.']], 422, [], $request->getTraceId());
        }

        try {
            if ($this->shouldUseGitHubApi($repo)) {
                $ctx = $this->resolveRepoConnection($repo, $user, $isAdmin);
                $blob = $this->getGitHubProvider()->getBlob(
                    $repo,
                    $ctx['connection'],
                    $ctx['secret'],
                    $ref !== '' ? $ref : null,
                    $path
                );
            } else {
                $blob = $this->mirror->getBlob($id, $ref !== '' ? $ref : null, $path);
            }
            return Response::json(['blob' => $blob], 'Repository file blob retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['path' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 404, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/git/repositories/{id}/commits/{sha}/diff
     */
    public function getCommitDiff(Request $request, string $id, string $sha): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $isAdmin = $this->isSystemAdmin($user);
        $repo = $this->store->getRepository($id, $user, $isAdmin);
        if ($repo === null) {
            return Response::error('Git repository not found.', [], 404, [], $request->getTraceId());
        }

        try {
            if ($this->shouldUseGitHubApi($repo)) {
                $ctx = $this->resolveRepoConnection($repo, $user, $isAdmin);
                $diff = $this->getGitHubProvider()->getCommitDiff($repo, $ctx['connection'], $ctx['secret'], $sha);
            } else {
                $diff = $this->mirror->getCommitDiff($id, $sha);
            }
            return Response::json($diff, 'Commit diff retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['sha' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 404, [], $request->getTraceId());
        }
    }

    // ── Internal Helpers ───────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $repo
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function performSync(array $repo, array $user, bool $isAdmin, Request $request): array
    {
        $repoId = (string)$repo['id'];
        $this->store->updateSyncState($repoId, 'syncing');

        $ctx = $this->resolveRepoConnection($repo, $user, $isAdmin);

        try {
            $remoteUrl = (string)($repo['remote_url'] ?? '');
            if (str_starts_with(trim($remoteUrl), '/') && !$isAdmin) {
                throw new RuntimeException('Forbidden: Local filesystem Git mirroring requires system administrator privileges.');
            }
            if ($ctx['connection'] !== null) {
                $connProvider = strtolower((string)($ctx['connection']['provider'] ?? ''));
                $repoProvider = strtolower((string)($repo['provider'] ?? ''));
                if ($connProvider !== '' && $repoProvider !== '' && $connProvider !== $repoProvider) {
                    throw new RuntimeException('Repository provider does not match linked Git connection provider.');
                }
                $connBase = trim((string)($ctx['connection']['base_url'] ?? ''));
                if ($connBase !== '') {
                    GitUrlValidator::assertMatchesConnectionOrigin($remoteUrl, $connBase);
                }
            }

            if (!$this->mirror->canExecuteCli() && strtolower((string)($repo['provider'] ?? '')) === 'github') {
                $meta = $this->getGitHubProvider()->syncRepository($repo, $ctx['connection'], $ctx['secret']);
            } else {
                $meta = $this->mirror->syncMirror($repoId, $remoteUrl, $ctx['username'], $ctx['secret']);
            }
            $updated = $this->store->updateSyncState($repoId, 'synced', $meta) ?? $repo;
            $this->logAudit($request, $user, 'GIT_REPOSITORY_SYNCED', 'git_repository', $repoId, null, [
                'default_branch' => $meta['default_branch'] ?? null,
                'head_commit_sha' => $meta['head_commit_sha'] ?? null,
            ]);
            return $updated;
        } catch (\Throwable $e) {
            $updated = $this->store->updateSyncState($repoId, 'error', [], $e->getMessage()) ?? $repo;
            $this->logAudit($request, $user, 'GIT_REPOSITORY_SYNC_FAILED', 'git_repository', $repoId, null, [
                'error' => substr($e->getMessage(), 0, 255),
            ]);
            return $updated;
        }
    }

    /**
     * Use pure-HTTPS GitHub REST API when PHP-FPM disables proc_open or the repo is API-backed.
     *
     * @param array<string, mixed> $repo
     */
    private function shouldUseGitHubApi(array $repo): bool
    {
        if (strtolower((string)($repo['provider'] ?? '')) !== 'github') {
            return false;
        }
        if (!$this->mirror->canExecuteCli()) {
            return true;
        }
        $mirrorPath = (string)($repo['mirror_path'] ?? '');
        return str_starts_with($mirrorPath, 'api://github/') && !$this->mirror->mirrorExists((string)($repo['id'] ?? ''));
    }

    private function getGitHubProvider(): \Nexus\Git\Providers\GitHubProvider
    {
        $provider = $this->providers->resolve('github');
        if ($provider instanceof \Nexus\Git\Providers\GitHubProvider) {
            return $provider;
        }
        return new \Nexus\Git\Providers\GitHubProvider();
    }

    /**
     * @param array<string, mixed> $repo
     * @param array<string, mixed> $user
     * @return array{connection: ?array<string, mixed>, username: ?string, secret: ?string}
     */
    private function resolveRepoConnection(array $repo, array $user, bool $isAdmin): array
    {
        $conn = null;
        $username = null;
        $secret = null;
        if (!empty($repo['connection_id'])) {
            $connId = (string)$repo['connection_id'];
            $conn = $this->store->getConnection($connId, $user, $isAdmin);
            if ($conn !== null) {
                $username = isset($conn['username']) ? (string)$conn['username'] : null;
                $secret = $this->store->getDecryptedSecret($connId, $user, $isAdmin);
            }
        }
        return [
            'connection' => $conn,
            'username' => $username,
            'secret' => $secret,
        ];
    }

    /**
     * @param array<string, mixed> $user
     */
    private function isSystemAdmin(array $user): bool
    {
        $roles = (array)($user['roles'] ?? []);
        return in_array('SuperAdmin', $roles, true)
            || in_array('Admin', $roles, true)
            || $this->roleMgr->userHasPermission($user, 'admin.access');
    }

    private function requireAuth(Request $request, ?Response &$errorResponse): ?array
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            $errorResponse = Response::error('Authentication required.', [], 401, [], $request->getTraceId());
            return null;
        }
        $errorResponse = null;
        return $user;
    }

    /**
     * Enforce CSRF verification on stateful session-cookie mutations; stateless BearerAuth skips CSRF.
     *
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $request, array $user): ?Response
    {
        if (($user['guard'] ?? '') === 'bearer') {
            return null;
        }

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

        return null;
    }

    /**
     * @return array{trace_id: string, ip: string, user_agent: string}
     */
    private function auditCtx(Request $request): array
    {
        return [
            'trace_id' => $request->getTraceId(),
            'ip' => $request->getClientIp(),
            'user_agent' => $request->getHeader('user-agent', ''),
        ];
    }

    /**
     * @param array<string, mixed> $user
     */
    private function logAudit(
        Request $request,
        array $user,
        string $action,
        string $resource,
        string $resourceId,
        ?array $before,
        ?array $after
    ): void {
        if ($this->audit === null) {
            return;
        }
        try {
            $this->audit->log(
                $request->getTraceId(),
                (string)($user['id'] ?? 'SYSTEM'),
                $action,
                $resource,
                $resourceId,
                $request->getClientIp(),
                $request->getHeader('user-agent', ''),
                $before,
                $after
            );
        } catch (\Throwable) {
            // Never block API response if auxiliary audit ledger is contended
        }
    }
}

<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Pm\Automation\AutomationEngine;
use Nexus\Pm\Webhooks\WebhookDispatcherJob;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\View;
use Throwable;

/**
 * Nexus PM Sprint 6 Controller: Outbound Webhooks, Workflow Automations & MCP Config Page
 */
class AutomationController
{
    private ProjectRepository $projectRepo;
    private AutomationRepository $autoRepo;
    private WebhookDispatcherJob $dispatcher;
    private Auth $auth;
    private ProjectPolicy $policy;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $projectRepo,
        AutomationRepository $autoRepo,
        Auth $auth,
        RoleManager $roleManager,
        View $view,
        Csrf $csrf,
        Session $session,
        AuditLogger $audit,
        ?WebhookDispatcherJob $dispatcher = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->autoRepo = $autoRepo;
        $this->dispatcher = $dispatcher ?? new WebhookDispatcherJob($autoRepo);
        $this->auth = $auth;
        $this->policy = new ProjectPolicy($roleManager);
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    // ── HTML Page ────────────────────────────────────────────────────────────

    /**
     * GET /projects/{projectId}/automations — MCP Config, Webhooks & Automation Rules UI
     */
    public function page(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/' . $projectId . '/automations'));
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return new Response('<h1>404 Project Not Found</h1>', 404, ['Content-Type' => 'text/html; charset=utf-8']);
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return new Response('<h1>403 Forbidden</h1><p>You do not have access to this project workspace.</p>', 403, ['Content-Type' => 'text/html; charset=utf-8']);
        }

        $this->session->start();
        $csrfToken = $this->csrf->generateToken($this->session->getId());
        $canManage = $this->policy->canManageTasks($user, $project, $membership);

        $webhooks = array_map([$this, 'redactWebhook'], $this->autoRepo->listWebhooksByProject($projectId));
        $rules = $this->autoRepo->listRulesByProject($projectId);
        $runs = $this->autoRepo->listRunsByProject($projectId, 30);

        $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
        $host = (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
        $mcpUrl = $scheme . '://' . $host . $appBase . '/api/v1/pm/mcp';

        $html = $this->view->render('pm.automations', [
            'project' => $project,
            'webhooks' => $webhooks,
            'rules' => $rules,
            'runs' => $runs,
            'mcpUrl' => $mcpUrl,
            'validTriggers' => AutomationEngine::VALID_TRIGGERS,
            'validActions' => AutomationEngine::VALID_ACTIONS,
            'canManage' => $canManage,
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects/' . $projectId . '/automations',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => \Nexus\Security\Headers::getNonce(),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=utf-8']);
    }

    // ── Outbound Webhooks REST API ───────────────────────────────────────────

    /**
     * GET /api/v1/pm/webhooks?project_id=...
     */
    public function listWebhooks(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $projectId = trim($request->getString('project_id', ''));
        if ($projectId === '') {
            return Response::error('Validation failed.', ['project_id' => ['Query parameter project_id is required.']], 422, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: No read access to project.', [], 403, [], $request->getTraceId());
        }

        $webhooks = array_map([$this, 'redactWebhook'], $this->autoRepo->listWebhooksByProject($projectId));
        return Response::json(['webhooks' => $webhooks], 'Webhooks retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/webhooks
     */
    public function createWebhook(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $body = $request->getBody();
        $projectId = trim((string)($body['project_id'] ?? ''));
        $name = trim((string)($body['name'] ?? ''));
        $targetUrl = trim((string)($body['target_url'] ?? ''));
        $events = is_array($body['events'] ?? null) ? $body['events'] : ['*'];

        $errors = [];
        if ($projectId === '') {
            $errors['project_id'][] = 'project_id is required.';
        }
        if ($name === '' || mb_strlen($name) > 120) {
            $errors['name'][] = 'name is required (1-120 chars).';
        }
        if ($targetUrl === '' || mb_strlen($targetUrl) > 512) {
            $errors['target_url'][] = 'target_url is required (max 512 chars).';
        }
        if ($errors !== []) {
            return Response::error('Validation failed.', $errors, 422, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manage permission required to register webhooks.', [], 403, [], $request->getTraceId());
        }

        // Strict SSRF validation before saving
        try {
            $this->dispatcher->validateTargetUrl($targetUrl);
        } catch (Throwable $e) {
            return Response::error(
                'Invalid or SSRF-blocked webhook URL.',
                ['target_url' => [$e->getMessage()]],
                422,
                [],
                $request->getTraceId()
            );
        }

        $webhook = $this->autoRepo->createWebhook($projectId, [
            'name' => $name,
            'target_url' => $targetUrl,
            'events' => $events,
        ], (string)$user['id']);

        $this->logAudit($request, $user, 'PM_WEBHOOK_CREATED', 'pm_webhooks', (string)$webhook['id'], null, [
            'project_id' => $projectId,
            'name' => $webhook['name'],
            'target_url' => $webhook['target_url'],
            'events' => $webhook['events'],
        ]);

        // Return signing_secret ONCE upon creation
        return Response::json([
            'webhook' => $this->redactWebhook($webhook),
            'signing_secret' => $webhook['signing_secret'],
        ], 'Webhook registered. Save signing_secret now; it will not be shown again.', 201, [], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/webhooks/{id}
     */
    public function deleteWebhook(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $webhook = $this->autoRepo->findWebhookById($id);
        if ($webhook === null) {
            return Response::error('Webhook not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$webhook['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manage permission required.', [], 403, [], $request->getTraceId());
        }

        $this->autoRepo->deleteWebhook($id);
        $this->logAudit($request, $user, 'PM_WEBHOOK_DELETED', 'pm_webhooks', $id, ['target_url' => $webhook['target_url']], null);

        return Response::json(['deleted' => true, 'id' => $id], 'Webhook deleted.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/webhooks/{id}/ping
     */
    public function pingWebhook(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $webhook = $this->autoRepo->findWebhookById($id);
        if ($webhook === null) {
            return Response::error('Webhook not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$webhook['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manage permission required.', [], 403, [], $request->getTraceId());
        }

        $delivery = $this->dispatcher->deliver($webhook, 'webhook.ping', [
            'project_key' => $project['project_key'],
            'pinged_by' => (string)$user['id'],
            'message' => 'Nexus PM webhook connectivity test.',
        ]);

        $this->logAudit($request, $user, 'PM_WEBHOOK_PINGED', 'pm_webhooks', $id, null, [
            'delivery_id' => $delivery['id'],
            'status' => $delivery['status'],
            'http_status' => $delivery['http_status'],
        ]);

        return Response::json(['delivery' => $delivery], 'Webhook test ping dispatched.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/webhooks/{id}/deliveries
     */
    public function listDeliveries(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $webhook = $this->autoRepo->findWebhookById($id);
        if ($webhook === null) {
            return Response::error('Webhook not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$webhook['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: No read access to project.', [], 403, [], $request->getTraceId());
        }

        $limit = max(1, min(100, (int)$request->getString('limit', '30')));
        $deliveries = $this->autoRepo->listDeliveriesByWebhook($id, $limit);
        return Response::json(['deliveries' => $deliveries], 'Webhook deliveries retrieved.', 200, [], $request->getTraceId());
    }

    // ── Automation Rules REST API ────────────────────────────────────────────

    /**
     * GET /api/v1/pm/projects/{projectId}/automations
     */
    public function listRules(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: No read access to project.', [], 403, [], $request->getTraceId());
        }

        $rules = $this->autoRepo->listRulesByProject($projectId);
        return Response::json(['rules' => $rules], 'Automation rules retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/automations
     */
    public function createRule(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manage permission required.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $name = trim((string)($body['name'] ?? ''));
        $trigger = strtolower(trim((string)($body['trigger_event'] ?? '')));
        $conditions = is_array($body['conditions'] ?? null) ? $body['conditions'] : [];
        $actions = is_array($body['actions'] ?? null) ? array_values($body['actions']) : [];

        $errors = [];
        if ($name === '' || mb_strlen($name) > 140) {
            $errors['name'][] = 'Rule name is required (1-140 chars).';
        }
        if (!in_array($trigger, AutomationEngine::VALID_TRIGGERS, true)) {
            $errors['trigger_event'][] = 'Invalid trigger_event. Allowed: ' . implode(', ', AutomationEngine::VALID_TRIGGERS);
        }
        if ($actions === []) {
            $errors['actions'][] = 'At least one action is required.';
        } else {
            foreach ($actions as $idx => $act) {
                $t = is_array($act) ? strtolower(trim((string)($act['type'] ?? ''))) : '';
                if (!in_array($t, AutomationEngine::VALID_ACTIONS, true)) {
                    $errors['actions'][] = "Action #{$idx} has invalid type '{$t}'.";
                }
            }
        }
        if ($errors !== []) {
            return Response::error('Validation failed.', $errors, 422, [], $request->getTraceId());
        }

        $rule = $this->autoRepo->createRule($projectId, [
            'name' => $name,
            'trigger_event' => $trigger,
            'conditions' => $conditions,
            'actions' => $actions,
            'is_active' => !isset($body['is_active']) || (bool)$body['is_active'],
        ], (string)$user['id']);

        $this->logAudit($request, $user, 'PM_AUTOMATION_CREATED', 'pm_automation_rules', (string)$rule['id'], null, [
            'project_id' => $projectId,
            'name' => $rule['name'],
            'trigger_event' => $rule['trigger_event'],
        ]);

        return Response::json(['rule' => $rule], 'Automation rule created.', 201, [], $request->getTraceId());
    }

    /**
     * PATCH /api/v1/pm/automations/{id}
     */
    public function updateRule(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $rule = $this->autoRepo->findRuleById($id);
        if ($rule === null) {
            return Response::error('Automation rule not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$rule['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manage permission required.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        if (!array_key_exists('is_active', $body)) {
            return Response::error('Validation failed.', ['is_active' => ['Boolean is_active field is required.']], 422, [], $request->getTraceId());
        }

        $isActive = (bool)$body['is_active'];
        $this->autoRepo->updateRuleActive($id, $isActive);
        $updated = $this->autoRepo->findRuleById($id);

        $this->logAudit($request, $user, 'PM_AUTOMATION_UPDATED', 'pm_automation_rules', $id, ['is_active' => $rule['is_active']], ['is_active' => $isActive]);

        return Response::json(['rule' => $updated], 'Automation rule updated.', 200, [], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/automations/{id}
     */
    public function deleteRule(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $rule = $this->autoRepo->findRuleById($id);
        if ($rule === null) {
            return Response::error('Automation rule not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$rule['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manage permission required.', [], 403, [], $request->getTraceId());
        }

        $this->autoRepo->deleteRule($id);
        $this->logAudit($request, $user, 'PM_AUTOMATION_DELETED', 'pm_automation_rules', $id, ['name' => $rule['name']], null);

        return Response::json(['deleted' => true, 'id' => $id], 'Automation rule deleted.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/automations/runs
     */
    public function listRuns(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: No read access to project.', [], 403, [], $request->getTraceId());
        }

        $limit = max(1, min(100, (int)$request->getString('limit', '50')));
        $runs = $this->autoRepo->listRunsByProject($projectId, $limit);
        return Response::json(['runs' => $runs], 'Automation runs retrieved.', 200, [], $request->getTraceId());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $webhook
     * @return array<string, mixed>
     */
    private function redactWebhook(array $webhook): array
    {
        unset($webhook['signing_secret'], $webhook['secret_hash']);
        return $webhook;
    }

    /**
     * @param Response|null $errorResponse
     * @return array<string, mixed>|null
     */
    private function requireAuth(Request $request, ?Response &$errorResponse = null): ?array
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            $errorResponse = Response::error('Authentication required.', [], 401, [], $request->getTraceId());
            return null;
        }
        return $user;
    }

    /**
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $request, array $user): ?Response
    {
        if (($user['guard'] ?? '') === 'bearer') {
            return null;
        }
        $this->session->start();
        if (!$this->csrf->verifyRequest($request, $this->session->getId(), false)) {
            return Response::error('CSRF token validation failed.', ['csrf' => ['Invalid or missing CSRF token.']], 419, [], $request->getTraceId());
        }
        return null;
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed>|null $old
     * @param array<string, mixed>|null $new
     */
    private function logAudit(
        Request $request,
        array $user,
        string $action,
        string $table,
        string $recordId,
        ?array $old,
        ?array $new
    ): void {
        try {
            $this->audit->log(
                $request->getTraceId(),
                (string)($user['id'] ?? 'SYSTEM'),
                $action,
                $table,
                $recordId,
                $request->getClientIp(),
                $request->getHeader('user-agent', ''),
                $old,
                $new
            );
        } catch (Throwable) {
        }
    }
}

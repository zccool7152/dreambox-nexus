<?php
declare(strict_types=1);

namespace Nexus\Admin;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\GroupManager;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Auth\UserRepository;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\ServerSecurityAuditor;
use Nexus\View\View;

class AdminController
{
    private Auth $auth;
    private UserRepository $userRepo;
    private RoleManager $roleMgr;
    private GroupManager $groupMgr;
    private ?Database $db;
    private View $view;
    private Csrf $csrf;
    private ?\Nexus\Security\Session $session;

    public function __construct(
        Auth $auth,
        UserRepository $userRepo,
        RoleManager $roleMgr,
        GroupManager $groupMgr,
        ?Database $db,
        View $view,
        Csrf $csrf,
        ?\Nexus\Security\Session $session = null
    ) {
        $this->auth = $auth;
        $this->userRepo = $userRepo;
        $this->roleMgr = $roleMgr;
        $this->groupMgr = $groupMgr;
        $this->db = $db;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
    }

    private function authenticateAdmin(Request $request, string $requiredPermission = 'users.view'): ?array
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return null;
        }

        $fresh = $this->userRepo->findById((string)$user['id']);
        if ($fresh === null || ($fresh['status'] ?? '') !== 'active') {
            $this->auth->logout();
            return null;
        }

        $verified = array_merge(UserRepository::toPublicArray($fresh), ['guard' => $user['guard'] ?? 'session']);
        if (!$this->roleMgr->userHasPermission($verified, $requiredPermission)) {
            return null;
        }

        return $verified;
    }

    private function verifyCsrf(Request $request, ?array $actor = null, string $redirectPath = '/admin/users/'): ?Response
    {
        if ($this->session !== null) {
            $this->session->start();
        }
        $sessionId = $this->session ? $this->session->getId() : '';
        $allowBearer = $actor !== null && ($actor['guard'] ?? '') === 'bearer';
        if (!$this->csrf->verifyRequest($request, $sessionId, $allowBearer)) {
            if ($request->wantsJson()) {
                return Response::error('CSRF token validation failed.', 419, 'CSRF_INVALID', [], $request->getTraceId());
            }
            if ($this->session !== null) {
                $this->session->flash('admin_error', 'Invalid security token (CSRF). Please retry.');
            }
            return Response::redirect(Request::getAppBase() . $redirectPath);
        }
        return null;
    }

    private function authorizeOrRespond(Request $request, string $permission): array
    {
        $appBase = Request::getAppBase();
        $user = $this->auth->user($request);
        if ($user === null) {
            return [
                'user' => null,
                'error' => $request->wantsJson()
                    ? Response::error('Authentication required.', 401, 'UNAUTHORIZED', [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/login/'),
            ];
        }

        $fresh = $this->userRepo->findById((string)$user['id']);
        if ($fresh === null || ($fresh['status'] ?? '') !== 'active') {
            $this->auth->logout();
            return [
                'user' => null,
                'error' => $request->wantsJson()
                    ? Response::error('Authentication required.', 401, 'UNAUTHORIZED', [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/login/'),
            ];
        }

        $verified = array_merge(UserRepository::toPublicArray($fresh), ['guard' => $user['guard'] ?? 'session']);
        if (!empty($verified['must_change_password'])) {
            return [
                'user' => null,
                'error' => $request->wantsJson()
                    ? Response::error('First-time authentication: password rotation required.', 403, 'PASSWORD_CHANGE_REQUIRED', [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/password/change/'),
            ];
        }

        if (!$this->roleMgr->userHasPermission($verified, $permission)) {
            return [
                'user' => null,
                'error' => $request->wantsJson()
                    ? Response::error('Forbidden: ' . $permission . ' permission required.', 403, 'FORBIDDEN', [], $request->getTraceId())
                    : Response::html(
                        '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><p>Insufficient permissions (' . htmlspecialchars($permission, ENT_QUOTES, 'UTF-8') . ' required).</p></body></html>',
                        403
                    ),
            ];
        }

        return ['user' => $verified, 'error' => null];
    }

    private function actorIsSuperAdmin(array $actor): bool
    {
        return in_array('SuperAdmin', (array)($actor['roles'] ?? []), true);
    }

    private function actorCanManageTargetRole(array $actor, array $targetRoles): bool
    {
        if ($this->actorIsSuperAdmin($actor)) {
            return true;
        }
        if (in_array('SuperAdmin', $targetRoles, true)) {
            return false;
        }
        // Reject granting any role that holds permissions the actor does not possess
        foreach ($targetRoles as $roleName) {
            foreach ($this->roleMgr->getRolePermissions((string)$roleName) as $perm) {
                if ($perm === '*' || !$this->roleMgr->userHasPermission($actor, (string)$perm)) {
                    return false;
                }
            }
        }
        return true;
    }

    public function dashboard(Request $request): Response
    {
        return $this->users($request);
    }

    public function users(Request $request): Response
    {
        $currentUser = $this->authenticateAdmin($request, 'users.view');
        if ($currentUser === null) {
            if ($request->wantsJson()) {
                return Response::error('Unauthorized or insufficient permissions.', 403, 'FORBIDDEN');
            }
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        if (!empty($currentUser['must_change_password'])) {
            if ($request->wantsJson()) {
                return Response::error('First-time authentication: password rotation required.', 403, 'PASSWORD_CHANGE_REQUIRED');
            }
            return Response::redirect(Request::getAppBase() . '/auth/password/change/');
        }

        $users = array_map([UserRepository::class, 'toPublicArray'], $this->userRepo->all());
        $roles = $this->roleMgr->getRoles();
        $groups = $this->groupMgr->getGroups();

        if ($request->wantsJson()) {
            return Response::json([
                'users' => $users,
                'total' => count($users),
            ], 200, 'User directory retrieved.');
        }

        if ($this->session !== null) {
            $this->session->start();
        }

        $appBase = Request::getAppBase();
        $html = $this->view->render('admin.users', [
            'appBase' => $appBase,
            'currentUser' => $currentUser,
            'users' => $users,
            'roles' => $roles,
            'groups' => $groups,
            'csrfToken' => $this->csrf->generate($this->session?->getId()),
            'nonce' => \Nexus\Security\Headers::getNonce(),
            'error' => $this->session ? $this->session->getFlash('admin_error') : null,
            'success' => $this->session ? $this->session->getFlash('admin_success') : null,
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function createUser(Request $request): Response
    {
        $currentUser = $this->authenticateAdmin($request, 'users.manage');
        if ($currentUser === null) {
            return Response::error('Unauthorized or insufficient permissions.', 403, 'FORBIDDEN');
        }

        if (!empty($currentUser['must_change_password'])) {
            return $request->wantsJson()
                ? Response::error('First-time authentication: password rotation required.', 403, 'PASSWORD_CHANGE_REQUIRED')
                : Response::redirect(Request::getAppBase() . '/auth/password/change/');
        }

        $csrfErr = $this->verifyCsrf($request, $currentUser);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $email = strtolower(trim($request->getString('email', '')));
        $name = trim($request->getString('name', ''));
        $role = trim($request->getString('role', 'Member'));
        $rawPassword = $request->get('password', '');
        $password = is_string($rawPassword) ? $rawPassword : '';
        $mailAccess = !empty($request->get('mail_access'));
        $mailPermissions = null;
        if ($request->has('mail_perm_internal') || $request->has('mail_perm_external') || $request->has('mail_perm_aliases') || $request->has('mail_perm_catchall')) {
            $mailPermissions = [
                'internal' => !empty($request->get('mail_perm_internal')),
                'external' => !empty($request->get('mail_perm_external')),
                'aliases' => !empty($request->get('mail_perm_aliases')),
                'catchall' => !empty($request->get('mail_perm_catchall')),
            ];
        }
        $appBase = Request::getAppBase();

        if (empty($email) || empty($name) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            if (!$request->wantsJson()) {
                if ($this->session !== null) $this->session->flash('admin_error', 'A valid email address and name are required.');
                return Response::redirect($appBase . '/admin/users/');
            }
            return Response::error('A valid email address and name are required.', 422);
        }

        if (($policyErr = UserRepository::validatePasswordPolicy($password)) !== null) {
            if (!$request->wantsJson()) {
                if ($this->session !== null) $this->session->flash('admin_error', $policyErr);
                return Response::redirect($appBase . '/admin/users/');
            }
            return Response::error($policyErr, 422);
        }

        $definedRoles = $this->roleMgr->getRoles();
        if (!isset($definedRoles[$role])) {
            return $request->wantsJson()
                ? Response::error("Unknown role '{$role}'.", 422)
                : Response::redirect($appBase . '/admin/users/');
        }

        if (!$this->actorCanManageTargetRole($currentUser, [$role])) {
            return $request->wantsJson()
                ? Response::error('Forbidden: You cannot assign roles with higher privileges than your own.', 403, 'FORBIDDEN')
                : Response::redirect($appBase . '/admin/users/');
        }

        $existing = $this->userRepo->findByEmail($email);
        if ($existing !== null) {
            if (!$request->wantsJson()) {
                if ($this->session !== null) $this->session->flash('admin_error', 'A user with this email address already exists.');
                return Response::redirect($appBase . '/admin/users/');
            }
            return Response::error('A user with this email address already exists.', 409);
        }

        $newUser = $this->userRepo->create([
            'email' => $email,
            'name' => $name,
            'password' => $password,
            'auth_provider' => 'email',
            'roles' => [$role],
            'status' => 'active',
            'is_2fa_enabled' => false,
            'must_change_password' => true,
            'mail_access' => $mailAccess,
            'mail_permissions' => $mailPermissions,
        ]);
        $publicNewUser = UserRepository::toPublicArray($newUser);

        $this->recordAudit(
            $request,
            $currentUser['id'],
            'USER_CREATE',
            'users',
            $publicNewUser['id'],
            null,
            ['email' => $email, 'role' => $role]
        );

        if ($request->wantsJson()) {
            return Response::json($publicNewUser, 201, 'User successfully provisioned.');
        }

        if ($this->session !== null) {
            $this->session->flash('admin_success', "User identity {$publicNewUser['email']} successfully provisioned.");
        }

        return Response::redirect($appBase . '/admin/users/');
    }

    public function updateUser(Request $request, string $id): Response
    {
        $currentUser = $this->authenticateAdmin($request, 'users.manage');
        if ($currentUser === null) {
            return Response::error('Unauthorized or insufficient permissions.', 403, 'FORBIDDEN');
        }

        if (!empty($currentUser['must_change_password'])) {
            return $request->wantsJson()
                ? Response::error('First-time authentication: password rotation required.', 403, 'PASSWORD_CHANGE_REQUIRED')
                : Response::redirect(Request::getAppBase() . '/auth/password/change/');
        }

        $csrfErr = $this->verifyCsrf($request, $currentUser);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $appBase = Request::getAppBase();
        $user = $this->userRepo->findById($id);
        if ($user === null) {
            if (!$request->wantsJson()) {
                if ($this->session !== null) $this->session->flash('admin_error', 'User identity not found.');
                return Response::redirect($appBase . '/admin/users/');
            }
            return Response::error('User identity not found.', 404);
        }

        $targetRoles = (array)($user['roles'] ?? ['Member']);
        if (!$this->actorIsSuperAdmin($currentUser) && in_array('SuperAdmin', $targetRoles, true)) {
            return $request->wantsJson()
                ? Response::error('Forbidden: Only SuperAdmin may modify a SuperAdmin account.', 403, 'FORBIDDEN')
                : Response::redirect($appBase . '/admin/users/');
        }

        $fields = [];
        if ($request->has('status')) {
            $status = trim($request->getString('status'));
            if ($status !== '') {
                if (!in_array($status, ['active', 'suspended'], true)) {
                    return Response::error('Invalid status.', 422);
                }
                if ($id === $currentUser['id'] && $status !== 'active') {
                    return Response::error('You cannot suspend your own account.', 400);
                }
                $fields['status'] = $status;
            }
        }

        if ($request->has('role')) {
            $role = trim($request->getString('role'));
            if ($role !== '') {
                $definedRoles = $this->roleMgr->getRoles();
                if (!isset($definedRoles[$role])) {
                    return Response::error("Unknown role '{$role}'.", 422);
                }
                if ($id === $currentUser['id'] || !$this->actorCanManageTargetRole($currentUser, [$role])) {
                    return Response::error('Forbidden role assignment.', 403, 'FORBIDDEN');
                }
                $fields['roles'] = [$role];
            }
        }

        if ($request->has('reset_2fa') && filter_var($request->getString('reset_2fa', '0'), FILTER_VALIDATE_BOOLEAN)) {
            $fields['is_2fa_enabled'] = 0;
            $fields['totp_secret'] = null;
            $fields['recovery_codes'] = [];
        }

        if ($request->has('toggle_mail_access')) {
            $fields['mail_access'] = filter_var($request->getString('toggle_mail_access', '0'), FILTER_VALIDATE_BOOLEAN);
        }

        if ($request->has('update_mail_permissions')) {
            $existingPerms = is_array($user['mail_permissions'] ?? null) ? $user['mail_permissions'] : [];
            $fields['mail_permissions'] = [
                'internal' => $request->has('mail_perm_internal') ? filter_var($request->getString('mail_perm_internal', '0'), FILTER_VALIDATE_BOOLEAN) : (bool)($existingPerms['internal'] ?? true),
                'external' => $request->has('mail_perm_external') ? filter_var($request->getString('mail_perm_external', '0'), FILTER_VALIDATE_BOOLEAN) : (bool)($existingPerms['external'] ?? false),
                'aliases' => $request->has('mail_perm_aliases') ? filter_var($request->getString('mail_perm_aliases', '0'), FILTER_VALIDATE_BOOLEAN) : (bool)($existingPerms['aliases'] ?? false),
                'catchall' => $request->has('mail_perm_catchall') ? filter_var($request->getString('mail_perm_catchall', '0'), FILTER_VALIDATE_BOOLEAN) : (bool)($existingPerms['catchall'] ?? false),
            ];
        }

        if (!empty($fields)) {
            if (isset($fields['status']) || isset($fields['roles']) || isset($fields['is_2fa_enabled']) || array_key_exists('mail_access', $fields)) {
                $fields['session_version'] = max(1, (int)($user['session_version'] ?? 1)) + 1;
            }
            $this->userRepo->update($id, $fields);
            if (($fields['status'] ?? '') === 'suspended' && $this->session !== null) {
                $this->session->destroyUserSessions($id);
            }
            $this->recordAudit(
                $request,
                $currentUser['id'],
                'USER_UPDATE',
                'users',
                $id,
                UserRepository::toPublicArray($user),
                UserRepository::toPublicArray($fields)
            );
        }

        if ($request->wantsJson()) {
            $updated = $this->userRepo->findById($id);
            return Response::json($updated !== null ? UserRepository::toPublicArray($updated) : null, 200, 'User updated.');
        }

        if ($this->session !== null) {
            $msg = 'User identity updated.';
            if (isset($fields['status'])) {
                $msg = "User {$user['email']} status changed to {$fields['status']}.";
            } elseif (isset($fields['is_2fa_enabled']) && $fields['is_2fa_enabled'] === 0) {
                $msg = "Two-factor authentication reset for {$user['email']}.";
            } elseif (array_key_exists('mail_access', $fields)) {
                $msg = $fields['mail_access']
                    ? "Webmail access granted to {$user['email']}."
                    : "Webmail access revoked for {$user['email']}.";
            }
            $this->session->flash('admin_success', $msg);
        }

        return Response::redirect($appBase . '/admin/users/');
    }

    public function deleteUser(Request $request, string $id): Response
    {
        $currentUser = $this->authenticateAdmin($request, 'users.manage');
        if ($currentUser === null) {
            return Response::error('Unauthorized or insufficient permissions.', 403, 'FORBIDDEN');
        }

        if (!empty($currentUser['must_change_password'])) {
            return $request->wantsJson()
                ? Response::error('First-time authentication: password rotation required.', 403, 'PASSWORD_CHANGE_REQUIRED')
                : Response::redirect(Request::getAppBase() . '/auth/password/change/');
        }

        $csrfErr = $this->verifyCsrf($request, $currentUser);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $appBase = Request::getAppBase();

        if ($id === $currentUser['id']) {
            if (!$request->wantsJson()) {
                if ($this->session !== null) {
                    $this->session->flash('admin_error', 'You cannot delete your own administrative identity.');
                }
                return Response::redirect($appBase . '/admin/users/');
            }
            return Response::error('You cannot delete your own administrative identity.', 400);
        }

        $user = $this->userRepo->findById($id);
        if ($user === null) {
            if (!$request->wantsJson()) {
                if ($this->session !== null) {
                    $this->session->flash('admin_error', 'User identity not found.');
                }
                return Response::redirect($appBase . '/admin/users/');
            }
            return Response::error('User identity not found.', 404);
        }

        if (!$this->actorIsSuperAdmin($currentUser) && in_array('SuperAdmin', (array)($user['roles'] ?? []), true)) {
            return $request->wantsJson()
                ? Response::error('Forbidden: Only SuperAdmin may delete a SuperAdmin account.', 403, 'FORBIDDEN')
                : Response::redirect($appBase . '/admin/users/');
        }

        if ($this->session !== null) {
            $this->session->destroyUserSessions($id);
        }
        $this->userRepo->delete($id);

        $this->recordAudit(
            $request,
            $currentUser['id'],
            'USER_DELETE',
            'users',
            $id,
            UserRepository::toPublicArray($user),
            null
        );

        if ($request->wantsJson()) {
            return Response::json([], 200, 'User identity deleted.');
        }

        if ($this->session !== null) {
            $this->session->flash('admin_success', "User identity {$user['email']} successfully deleted.");
        }

        return Response::redirect($appBase . '/admin/users/');
    }

    public function roles(Request $request): Response
    {
        $currentUser = $this->authenticateAdmin($request, 'roles.view');
        if ($currentUser === null) {
            if ($request->wantsJson()) {
                return Response::error('Unauthorized or insufficient permissions.', 403, 'FORBIDDEN');
            }
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        if (!empty($currentUser['must_change_password'])) {
            return Response::redirect(Request::getAppBase() . '/auth/password/change/');
        }

        $roles = $this->roleMgr->getRoles();
        $permissions = $this->roleMgr->getPermissions();

        if ($request->wantsJson()) {
            return Response::json([
                'roles' => $roles,
                'permissions' => $permissions,
            ], 200, 'Roles and permissions retrieved.');
        }

        if ($this->session !== null) {
            $this->session->start();
        }
        $html = $this->view->render('admin.roles', [
            'appBase' => Request::getAppBase(),
            'currentUser' => $currentUser,
            'roles' => $roles,
            'permissions' => $permissions,
            'csrfToken' => $this->csrf->generate($this->session?->getId()),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function groups(Request $request): Response
    {
        $currentUser = $this->authenticateAdmin($request, 'groups.view');
        if ($currentUser === null) {
            if ($request->wantsJson()) {
                return Response::error('Unauthorized or insufficient permissions.', 403, 'FORBIDDEN');
            }
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        if (!empty($currentUser['must_change_password'])) {
            return Response::redirect(Request::getAppBase() . '/auth/password/change/');
        }

        $groups = $this->groupMgr->getGroups();
        $roles = $this->roleMgr->getRoles();

        if ($request->wantsJson()) {
            return Response::json([
                'groups' => $groups,
            ], 200, 'Identity groups retrieved.');
        }

        if ($this->session !== null) {
            $this->session->start();
        }
        $html = $this->view->render('admin.groups', [
            'appBase' => Request::getAppBase(),
            'currentUser' => $currentUser,
            'groups' => $groups,
            'roles' => $roles,
            'csrfToken' => $this->csrf->generate($this->session?->getId()),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function audit(Request $request): Response
    {
        $currentUser = $this->authenticateAdmin($request, 'audit.view');
        if ($currentUser === null) {
            if ($request->wantsJson()) {
                return Response::error('Unauthorized or insufficient permissions.', 403, 'FORBIDDEN');
            }
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        if (!empty($currentUser['must_change_password'])) {
            return Response::redirect(Request::getAppBase() . '/auth/password/change/');
        }

        $logs = $this->fetchAuditLogs();

        if ($request->wantsJson()) {
            return Response::json([
                'logs' => $logs,
                'chain_intact' => $this->verifyChain($logs),
            ], 200, 'Audit trail retrieved.');
        }

        if ($this->session !== null) {
            $this->session->start();
        }
        $html = $this->view->render('admin.audit', [
            'appBase' => Request::getAppBase(),
            'currentUser' => $currentUser,
            'logs' => $logs,
            'chainIntact' => $this->verifyChain($logs),
            'csrfToken' => $this->csrf->generate($this->session?->getId()),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function serverSecurity(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'server.security.view');
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }
        $currentUser = $authCtx['user'];

        $category = trim($request->getString('category', ''));
        if ($category !== '' && !in_array($category, ServerSecurityAuditor::CATEGORIES, true)) {
            return Response::error(
                'Invalid audit category.',
                ['category' => ['Must be one of: ' . implode(', ', ServerSecurityAuditor::CATEGORIES)]],
                422,
                [],
                $request->getTraceId()
            );
        }

        $auditor = new ServerSecurityAuditor(dirname(__DIR__, 2));
        $report = $auditor->audit($category !== '' ? $category : null);

        $wantsJson = $request->wantsJson() || strtolower(trim($request->getString('format', ''))) === 'json';
        if ($wantsJson) {
            return Response::json($report, 'Server security posture audit completed.', 200, [], $request->getTraceId());
        }

        if ($this->session !== null) {
            $this->session->start();
        }

        $recentScans = array_values(array_filter(
            $this->fetchAuditLogs(25),
            static fn(array $l): bool => ($l['action'] ?? '') === 'SERVER_SECURITY_SCAN'
        ));
        $lastScan = $recentScans[0] ?? null;

        $html = $this->view->render('admin.server_security', [
            'appBase' => Request::getAppBase(),
            'currentUser' => $currentUser,
            'report' => $report,
            'lastScan' => $lastScan,
            'csrfToken' => $this->csrf->generate($this->session?->getId()),
            'nonce' => \Nexus\Security\Headers::getNonce(),
            'error' => $this->session ? $this->session->getFlash('admin_error') : null,
            'success' => $this->session ? $this->session->getFlash('admin_success') : null,
        ]);

        return Response::html($html);
    }

    public function runServerSecurityScan(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'server.security.view');
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }
        $currentUser = $authCtx['user'];

        $csrfErr = $this->verifyCsrf($request, $currentUser, '/admin/server-security/');
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $auditor = new ServerSecurityAuditor(dirname(__DIR__, 2));
        $report = $auditor->audit();

        $this->recordAudit(
            $request,
            (string)$currentUser['id'],
            'SERVER_SECURITY_SCAN',
            'server_security',
            (string)($report['host']['hostname'] ?? 'localhost'),
            null,
            [
                'score' => $report['score'],
                'grade' => $report['grade'],
                'status' => $report['status'],
                'passed' => $report['summary']['passed'],
                'warned' => $report['summary']['warned'],
                'failed' => $report['summary']['failed'],
                'critical_failures' => $report['summary']['critical_failures'],
            ]
        );

        if ($request->wantsJson()) {
            return Response::json($report, 'Audited server security scan completed.', 200, [], $request->getTraceId());
        }

        if ($this->session !== null) {
            $this->session->flash(
                'admin_success',
                "Server security posture re-scanned: {$report['score']}% ({$report['grade']}) — {$report['status']}."
            );
        }

        return Response::redirect(Request::getAppBase() . '/admin/server-security/');
    }

    private function recordAudit(
        Request $request,
        string $userId,
        string $action,
        string $resource,
        ?string $resourceId,
        ?array $before,
        ?array $after
    ): void {
        $auditLogger = new AuditLogger($this->db);
        $auditLogger->log(
            $request->getTraceId(),
            $userId,
            $action,
            $resource,
            $resourceId,
            $request->getClientIp(),
            $request->getUserAgent(),
            $before,
            $after
        );
    }

    private function fetchAuditLogs(int $limit = 50): array
    {
        $auditLogger = new AuditLogger($this->db);
        return $auditLogger->getRecentLogs($limit);
    }

    private function verifyChain(array $logs): bool
    {
        $auditLogger = new AuditLogger($this->db);
        $status = $auditLogger->verifyChain();
        return (bool)($status['intact'] ?? false);
    }
}

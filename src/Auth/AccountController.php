<?php
declare(strict_types=1);

namespace Nexus\Auth;

use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\View;

class AccountController
{
    private Auth $auth;
    private UserRepository $userRepo;
    private Hasher $hasher;
    private ?Database $db;
    private View $view;
    private Csrf $csrf;
    private Session $session;

    public function __construct(
        Auth $auth,
        UserRepository $userRepo,
        Hasher $hasher,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session
    ) {
        $this->auth = $auth;
        $this->userRepo = $userRepo;
        $this->hasher = $hasher;
        $this->db = $db;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
    }

    public function show(Request $request): Response
    {
        $sessionUser = $this->auth->user($request);
        if ($sessionUser === null) {
            if ($request->wantsJson()) {
                return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
            }
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        $user = $this->userRepo->findById($sessionUser['id']);
        if ($user === null || ($user['status'] ?? '') !== 'active') {
            $this->auth->logout();
            return $request->wantsJson()
                ? Response::error('Authentication required.', [], 401, [], $request->getTraceId())
                : Response::redirect(Request::getAppBase() . '/auth/login/');
        }
        if (!empty($user['must_change_password'])) {
            return $request->wantsJson()
                ? Response::error('Password rotation required before accessing account profile.', [], 403, [], $request->getTraceId())
                : Response::redirect(Request::getAppBase() . '/auth/password/change/');
        }
        $appBase = Request::getAppBase();

        if ($request->wantsJson()) {
            return Response::json([
                'user' => [
                    'id' => $user['id'],
                    'email' => $user['email'],
                    'name' => $user['name'],
                    'username' => $user['username'] ?? '',
                    'display_preference' => $user['display_preference'] ?? 'name',
                    'roles' => $user['roles'] ?? ['Member'],
                    'groups' => $user['groups'] ?? [],
                    'avatar_url' => $user['avatar_url'] ?? '',
                    'is_2fa_enabled' => !empty($user['is_2fa_enabled']),
                    'created_at' => $user['created_at'] ?? '',
                ]
            ], 'User profile retrieved.', 200, [], $request->getTraceId());
        }

        $this->session->start();
        $html = $this->view->render('account.index', [
            'appBase' => $appBase,
            'user' => $user,
            'csrfToken' => $this->csrf->generate($this->session->getId()),
            'success' => $this->session->getFlash('account_success'),
            'error' => $this->session->getFlash('account_error'),
            'traceId' => $request->getTraceId(),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function updateProfile(Request $request): Response
    {
        $sessionUser = $this->auth->user($request);
        if ($sessionUser === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }

        $freshUser = $this->userRepo->findById($sessionUser['id']);
        if ($freshUser === null || ($freshUser['status'] ?? '') !== 'active') {
            $this->auth->logout();
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        if (!empty($freshUser['must_change_password'])) {
            return Response::error('Password rotation required.', [], 403, [], $request->getTraceId());
        }

        $this->session->start();
        if (!$this->csrf->verifyRequest($request, $this->session->getId(), ($sessionUser['guard'] ?? '') === 'bearer')) {
            if ($request->wantsJson()) {
                return Response::error('CSRF token validation failed.', ['csrf' => ['Invalid or missing CSRF token.']], 419, [], $request->getTraceId());
            }
            $this->session->flash('account_error', 'Invalid security token (CSRF). Please retry.');
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        $name = trim($request->getString('name'));
        $username = strtolower(trim($request->getString('username')));
        $displayPreference = trim($request->getString('display_preference', 'name'));
        $avatarUrl = trim($request->getString('avatar_url', ''));

        if ($avatarUrl !== '') {
            $parsedAvatar = parse_url($avatarUrl);
            $scheme = strtolower((string)($parsedAvatar['scheme'] ?? ''));
            $isSafeRel = str_starts_with($avatarUrl, '/') && !str_starts_with($avatarUrl, '//') && !preg_match('/[\x00-\x1F\x7F"\'<>]/', $avatarUrl);
            $isSafeHttp = in_array($scheme, ['http', 'https'], true) && filter_var($avatarUrl, FILTER_VALIDATE_URL) !== false;
            if (!$isSafeRel && !$isSafeHttp) {
                $msg = 'Avatar URL must use http://, https://, or a safe relative path.';
                if ($request->wantsJson()) {
                    return Response::error('Validation failure.', ['avatar_url' => $msg], 422, [], $request->getTraceId());
                }
                $this->session->flash('account_error', $msg);
                return Response::redirect(Request::getAppBase() . '/account/');
            }
        }

        if ($name === '') {
            if ($request->wantsJson()) {
                return Response::error('Validation failure.', ['name' => 'Name cannot be empty.'], 422, [], $request->getTraceId());
            }
            $this->session->flash('account_error', 'Name cannot be empty.');
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        if ($username !== '' && !preg_match('/^[a-z0-9_\-\.]{3,32}$/', $username)) {
            $msg = 'Username must be between 3 and 32 characters, consisting of lowercase letters, numbers, dots, hyphens, and underscores.';
            if ($request->wantsJson()) {
                return Response::error('Validation failure.', ['username' => $msg], 422, [], $request->getTraceId());
            }
            $this->session->flash('account_error', $msg);
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        if (!in_array($displayPreference, ['name', 'username'], true)) {
            $displayPreference = 'name';
        }

        // Check username uniqueness if changed
        if ($username !== '') {
            $existing = $this->userRepo->findByUsername($username);
            if ($existing !== null && $existing['id'] !== $sessionUser['id']) {
                $msg = "Username '{$username}' is already taken by another account.";
                if ($request->wantsJson()) {
                    return Response::error('Validation failure.', ['username' => $msg], 422, [], $request->getTraceId());
                }
                $this->session->flash('account_error', $msg);
                return Response::redirect(Request::getAppBase() . '/account/');
            }
        }

        $updateFields = [
            'name' => $name,
            'username' => $username,
            'display_preference' => $displayPreference,
        ];
        if ($avatarUrl !== '') {
            $updateFields['avatar_url'] = $avatarUrl;
        }

        $this->userRepo->update($sessionUser['id'], $updateFields);
        $this->auth->updateSessionUser($updateFields);

        // Record Audit Log
        if ($this->db !== null) {
            $auditLogger = new AuditLogger($this->db);
            $auditLogger->log(
                $request->getTraceId(),
                (string)$sessionUser['id'],
                'account.profile_updated',
                'users',
                (string)$sessionUser['id'],
                $request->getClientIp(),
                $request->getUserAgent(),
                null,
                ['updated_fields' => array_keys($updateFields)]
            );
        }

        if ($request->wantsJson()) {
            $updated = $this->userRepo->findById($sessionUser['id']);
            return Response::json([
                'updated' => true,
                'user' => $updated !== null ? UserRepository::toPublicArray($updated) : null,
            ], 'Profile updated successfully.', 200, [], $request->getTraceId());
        }

        $this->session->flash('account_success', 'Your profile details and display preferences have been updated.');
        return Response::redirect(Request::getAppBase() . '/account/');
    }

    public function changePassword(Request $request): Response
    {
        $sessionUser = $this->auth->user($request);
        if ($sessionUser === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }

        $this->session->start();
        if (!$this->csrf->verifyRequest($request, $this->session->getId(), ($sessionUser['guard'] ?? '') === 'bearer')) {
            if ($request->wantsJson()) {
                return Response::error('CSRF token validation failed.', ['csrf' => ['Invalid or missing CSRF token.']], 419, [], $request->getTraceId());
            }
            $this->session->flash('account_error', 'Invalid security token (CSRF). Please retry.');
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        $rawCurrent = $request->get('current_password', '');
        $rawNew = $request->get('new_password', '');
        $rawConfirm = $request->get('new_password_confirmation', $request->get('confirm_password', ''));
        $currentPassword = is_string($rawCurrent) ? $rawCurrent : '';
        $newPassword = is_string($rawNew) ? $rawNew : '';
        $confirmPassword = is_string($rawConfirm) ? $rawConfirm : '';

        $fullUser = $this->userRepo->findById($sessionUser['id']);
        if ($fullUser === null || ($fullUser['status'] ?? '') !== 'active') {
            return Response::error('User identity not found.', [], 404, [], $request->getTraceId());
        }

        $lockout = new AccountLockout($this->db);
        $pwdLockKey = 'pwd:' . $sessionUser['id'];
        if ($lockout->isLocked($pwdLockKey)) {
            $msg = 'Too many incorrect current password attempts. Try again later.';
            if ($request->wantsJson()) {
                return Response::error($msg, ['current_password' => $msg], 423, [], $request->getTraceId());
            }
            $this->session->flash('account_error', $msg);
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        // Verify current password
        $currentValid = false;
        if (!empty($fullUser['password_hash'])) {
            $currentValid = $this->hasher->verify($currentPassword, $fullUser['password_hash']);
        }
        if (!$currentValid) {
            $lockout->recordFailedAttempt($pwdLockKey, $request->getClientIp());
            $msg = 'Current password does not match our records.';
            if ($request->wantsJson()) {
                return Response::error('Validation failure.', ['current_password' => $msg], 401, [], $request->getTraceId());
            }
            $this->session->flash('account_error', $msg);
            return Response::redirect(Request::getAppBase() . '/account/');
        }
        $lockout->resetAttempts($pwdLockKey);

        // Validate new password against PCI-DSS v4.0 Req 8.3.6 & 8.3.7
        if (($policyErr = UserRepository::validatePasswordPolicy($newPassword)) !== null) {
            if ($request->wantsJson()) {
                return Response::error('Validation failure.', ['new_password' => $policyErr], 422, [], $request->getTraceId());
            }
            $this->session->flash('account_error', $policyErr);
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        if ($newPassword === $currentPassword) {
            $msg = 'New password must be different from your current password.';
            if ($request->wantsJson()) {
                return Response::error('Validation failure.', ['new_password' => $msg], 422, [], $request->getTraceId());
            }
            $this->session->flash('account_error', $msg);
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        $existingHistory = (array)($fullUser['password_history'] ?? []);
        if (UserRepository::isPasswordInHistory($newPassword, $existingHistory, $this->hasher)) {
            $msg = 'New password cannot reuse any of your last ' . UserRepository::PASSWORD_HISTORY_LIMIT . ' passwords (PCI-DSS v4.0 Req 8.3.7).';
            if ($request->wantsJson()) {
                return Response::error('Validation failure.', ['new_password' => $msg], 422, [], $request->getTraceId());
            }
            $this->session->flash('account_error', $msg);
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        if ($newPassword !== $confirmPassword) {
            $msg = 'New password and confirmation do not match.';
            if ($request->wantsJson()) {
                return Response::error('Validation failure.', ['new_password_confirmation' => $msg], 422, [], $request->getTraceId());
            }
            $this->session->flash('account_error', $msg);
            return Response::redirect(Request::getAppBase() . '/account/');
        }

        // Update password with Argon2id hash, record password history, and invalidate older sessions/tokens
        $newHash = $this->hasher->hash($newPassword);
        $nextVersion = max(1, (int)($fullUser['session_version'] ?? 1)) + 1;
        $updatedHistory = UserRepository::appendPasswordHistory($existingHistory, (string)($fullUser['password_hash'] ?? ''));
        $this->userRepo->update($sessionUser['id'], [
            'password_hash' => $newHash,
            'password_history' => $updatedHistory,
            'must_change_password' => 0,
            'session_version' => $nextVersion,
        ]);

        $this->session->regenerate();
        $this->session->set('session_version', $nextVersion);
        $this->session->set('must_change_password', false);
        $this->session->destroyUserSessions($sessionUser['id'], $this->session->getId());

        if ($this->db !== null) {
            $auditLogger = new AuditLogger($this->db);
            $auditLogger->log(
                $request->getTraceId(),
                (string)$sessionUser['id'],
                'account.password_changed',
                'users',
                (string)$sessionUser['id'],
                $request->getClientIp(),
                $request->getUserAgent(),
                null,
                ['algorithm' => 'Argon2id']
            );
        }

        if ($request->wantsJson()) {
            return Response::json(['password_changed' => true], 'Password updated successfully.', 200, [], $request->getTraceId());
        }

        $this->session->flash('account_success', 'Your password has been changed successfully.');
        return Response::redirect(Request::getAppBase() . '/account/');
    }
}


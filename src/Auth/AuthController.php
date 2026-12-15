<?php
declare(strict_types=1);

namespace Nexus\Auth;

use Nexus\Auth\OAuth\OAuthManager;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Logger;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\QrCodeGenerator;
use Nexus\View\View;

class AuthController
{
    private Auth $auth;
    private UserRepository $userRepo;
    private Mfa $mfa;
    private AccountLockout $lockout;
    private OAuthManager $oauth;
    private RoleManager $rbac;
    private View $view;
    private Session $session;
    private Csrf $csrf;
    private ?Database $db;
    private Logger $logger;
    private static ?string $dummyPasswordHash = null;

    public function __construct(
        Auth $auth,
        UserRepository $userRepo,
        Mfa $mfa,
        AccountLockout $lockout,
        OAuthManager $oauth,
        RoleManager $rbac,
        View $view,
        Session $session,
        Csrf $csrf,
        ?Database $db = null,
        ?Logger $logger = null
    ) {
        $this->auth = $auth;
        $this->userRepo = $userRepo;
        $this->mfa = $mfa;
        $this->lockout = $lockout;
        $this->oauth = $oauth;
        $this->rbac = $rbac;
        $this->view = $view;
        $this->session = $session;
        $this->csrf = $csrf;
        $this->db = $db;
        $this->logger = $logger ?? new Logger();
    }

    private function logEvent(string $level, string $message, array $context, Request $request): void
    {
        $context['ip'] = $request->getClientIp();
        $this->logger->log($level, $message, $context, $request->getTraceId());
    }

    private function audit(Request $request, ?string $userId, string $action, string $resourceId, ?array $after = null): void
    {
        try {
            (new AuditLogger($this->db))->log(
                $request->getTraceId(),
                $userId,
                $action,
                'auth',
                $resourceId,
                $request->getClientIp(),
                $request->getHeader('user-agent', 'Browser'),
                null,
                $after
            );
        } catch (\Throwable) {}
    }

    private function verifyCsrf(Request $request, string $redirectPath, string $flashKey = 'auth_error'): ?Response
    {
        $this->session->start();
        if (!$this->csrf->verifyRequest($request, $this->session->getId())) {
            $this->logEvent(Logger::WARNING, 'auth.csrf_failed', [
                'path' => $request->getPath(),
                'has_session' => $this->session->getId() !== '',
            ], $request);
            $this->audit($request, null, 'auth.csrf_failed', $request->getPath());
            if ($request->wantsJson()) {
                return Response::error('CSRF token validation failed.', 419, 'CSRF_INVALID');
            }
            $this->session->flash($flashKey, 'Invalid security token (CSRF). Please retry.');
            return Response::redirect(Request::getAppBase() . $redirectPath);
        }
        return null;
    }

    public function showLogin(Request $request): Response
    {
        if ($this->auth->check($request)) {
            return Response::redirect(Request::getAppBase() . '/admin/');
        }

        $this->session->start();
        $appBase = Request::getAppBase();
        $csrfToken = $this->csrf->generate($this->session->getId());
        $error = $this->session->getFlash('auth_error');
        $timeoutExpired = !empty($this->session->get('__timeout_expired'));
        if ($timeoutExpired) {
            $this->session->remove('__timeout_expired');
        }
        if (empty($error) && ($timeoutExpired || $request->getString('expired', '') === '1')) {
            $error = 'Your session expired due to HIPAA inactivity timeout. Please sign in again.';
        }
        $html = $this->view->render('auth.login', [
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'nonce' => \Nexus\Security\Headers::getNonce(),
            'error' => $error,
            'success' => $this->session->getFlash('auth_success'),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function login(Request $request): Response
    {
        $csrfErr = $this->verifyCsrf($request, '/auth/login/', 'auth_error');
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $email = strtolower(trim($request->getString('email', '')));
        $rawPassword = $request->get('password', '');
        $password = is_string($rawPassword) ? $rawPassword : '';
        $ip = $request->getClientIp();
        $appBase = Request::getAppBase();

        if (empty($email) || empty($password)) {
            $this->logEvent(Logger::WARNING, 'auth.login.validation_failed', ['email_present' => $email !== ''], $request);
            if (!$request->wantsJson()) {
                $this->session->flash('auth_error', 'Email and password are required.');
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error('Email and password are required.', 422, 'VALIDATION_ERROR');
        }

        // PCI-DSS Req 8.3.4 Account Lockout Check
        if ($this->lockout->isLocked($email)) {
            $rem = $this->lockout->getLockoutRemainingSeconds($email);
            $mins = ceil($rem / 60);
            $msg = "Account is locked due to repeated failed login attempts. Try again in {$mins} minutes.";
            $this->logEvent(Logger::WARNING, 'auth.login.locked', ['email' => $email, 'remaining_sec' => $rem], $request);
            $this->audit($request, null, 'auth.login.locked', $email);
            if (!$request->wantsJson()) {
                $this->session->flash('auth_error', $msg);
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error($msg, 423, 'ACCOUNT_LOCKED');
        }

        $user = $this->userRepo->findByEmail($email);
        $hasher = new Hasher();

        $validPassword = false;
        if ($user !== null && !empty($user['password_hash'])) {
            $validPassword = $hasher->verify($password, $user['password_hash']);
        } else {
            // Equalize Argon2id verification latency against account enumeration (CWE-208)
            self::$dummyPasswordHash ??= $hasher->hash('nexus_timing_pad_' . bin2hex(random_bytes(8)));
            $hasher->verify($password, self::$dummyPasswordHash);
        }

        if (!$validPassword) {
            $this->lockout->recordFailedAttempt($email, $ip);
            $this->logEvent(Logger::WARNING, 'auth.login.failed', [
                'email' => $email,
                'user_found' => $user !== null,
            ], $request);
            $this->audit($request, $user['id'] ?? null, 'auth.login.failed', $email);
            if (!$request->wantsJson()) {
                $this->session->flash('auth_error', 'Invalid email or password.');
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error('Invalid credentials provided.', 401, 'INVALID_CREDENTIALS');
        }

        if (($user['status'] ?? '') !== 'active') {
            $this->logEvent(Logger::WARNING, 'auth.login.inactive', ['user_id' => $user['id'], 'email' => $email, 'status' => $user['status'] ?? 'unknown'], $request);
            $this->audit($request, $user['id'], 'auth.login.inactive', $user['id'], ['status' => $user['status'] ?? 'unknown']);
            if (!$request->wantsJson()) {
                $this->session->flash('auth_error', 'This account is not active and cannot sign in.');
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error('This account is not active and cannot sign in.', 403, 'ACCOUNT_INACTIVE');
        }

        // Defer lockout reset until full MFA verification completes, and isolate pre-auth session state
        $this->session->start();
        $this->session->regenerate();
        $this->session->remove('pending_auth_user_id');
        $this->session->remove('pending_2fa_setup_user_id');
        $this->session->remove('pending_2fa_challenge_user_id');
        $this->session->remove('pending_totp_secret');
        $this->session->set('pending_mfa_failures', 0);

        $needsSetup = empty($user['is_2fa_enabled']) || empty($user['totp_secret']);
        $this->session->set(
            $needsSetup ? 'pending_2fa_setup_user_id' : 'pending_2fa_challenge_user_id',
            $user['id']
        );

        $this->logEvent(Logger::INFO, 'auth.login.verified', [
            'user_id' => $user['id'],
            'email' => $email,
            'next_step' => $needsSetup ? '2fa_setup' : '2fa_totp',
        ], $request);
        $this->audit($request, $user['id'], 'auth.login.verified', $user['id'], ['next_step' => $needsSetup ? '2fa_setup' : '2fa_totp']);

        if ($needsSetup) {
            // First time email login: Mandate Google Authenticator 2FA Setup
            if (!$request->wantsJson()) {
                return Response::redirect($appBase . '/auth/2fa/setup/');
            }
            return Response::json([
                'requires_2fa_setup' => true,
                'redirect' => $appBase . '/auth/2fa/setup/',
            ], 200, 'Two-factor authentication enrollment required.');
        }

        // Established email login: Prompt for 6-digit TOTP
        if (!$request->wantsJson()) {
            return Response::redirect($appBase . '/auth/2fa/');
        }
        return Response::json([
            'requires_2fa' => true,
            'redirect' => $appBase . '/auth/2fa/',
        ], 200, 'Two-factor authentication challenge required.');
    }

    public function showSetup2fa(Request $request): Response
    {
        $this->session->start();
        $userId = $this->session->get('pending_2fa_setup_user_id');
        if (empty($userId)) {
            if (!empty($this->session->get('pending_2fa_challenge_user_id'))) {
                return Response::redirect(Request::getAppBase() . '/auth/2fa/');
            }
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        $user = $this->userRepo->findById((string)$userId);
        if ($user === null || ($user['status'] ?? '') !== 'active') {
            $this->session->remove('pending_2fa_setup_user_id');
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        if (!empty($user['is_2fa_enabled']) && !empty($user['totp_secret'])) {
            $this->session->remove('pending_2fa_setup_user_id');
            $this->session->remove('pending_totp_secret');
            $this->session->set('pending_2fa_challenge_user_id', $user['id']);
            return Response::redirect(Request::getAppBase() . '/auth/2fa/');
        }

        $secret = $this->session->get('pending_totp_secret');
        if (empty($secret)) {
            $secret = $this->mfa->generateSecret();
            $this->session->set('pending_totp_secret', $secret);
        }

        $appName = 'Dreambox Nexus';
        $otpUri = $this->mfa->getProvisioningUri($user['email'], $secret, $appName);
        $qrSvg = QrCodeGenerator::svg($otpUri, 220);

        $html = $this->view->render('auth.setup_2fa', [
            'appBase' => Request::getAppBase(),
            'user' => UserRepository::toPublicArray($user),
            'secret' => $secret,
            'qrSvg' => $qrSvg,
            'csrfToken' => $this->csrf->generate($this->session->getId()),
            'error' => $this->session->getFlash('mfa_error'),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function processSetup2fa(Request $request): Response
    {
        $csrfErr = $this->verifyCsrf($request, '/auth/2fa/setup/', 'mfa_error');
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $userId = $this->session->get('pending_2fa_setup_user_id');
        $secret = $this->session->get('pending_totp_secret');
        $code = trim($request->getString('code', ''));
        $appBase = Request::getAppBase();

        if (empty($userId) || empty($secret)) {
            $this->logEvent(Logger::WARNING, 'auth.2fa.setup_session_expired', ['has_user' => !empty($userId)], $request);
            if (!$request->wantsJson()) {
                $this->session->flash('mfa_error', 'Session expired or 2FA setup is not permitted. Please log in again.');
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error('Session expired or 2FA setup is not permitted.', 401);
        }

        $user = $this->userRepo->findById((string)$userId);
        if ($user === null || ($user['status'] ?? '') !== 'active') {
            $this->session->remove('pending_2fa_setup_user_id');
            if (!$request->wantsJson()) {
                $this->session->flash('auth_error', 'User identity not found or suspended.');
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error('User identity not found or suspended.', 404);
        }

        if (!empty($user['is_2fa_enabled']) && !empty($user['totp_secret'])) {
            $this->session->remove('pending_2fa_setup_user_id');
            $this->session->remove('pending_totp_secret');
            $this->session->set('pending_2fa_challenge_user_id', $user['id']);
            if (!$request->wantsJson()) {
                $this->session->flash('mfa_error', 'Two-factor authentication is already configured.');
                return Response::redirect($appBase . '/auth/2fa/');
            }
            return Response::error('Two-factor authentication is already enrolled.', 403, 'MFA_ALREADY_ENROLLED');
        }

        if ($this->lockout->isLocked($user['email'])) {
            $rem = $this->lockout->getLockoutRemainingSeconds($user['email']);
            $mins = ceil($rem / 60);
            $msg = "Account is locked due to repeated failed verification attempts. Try again in {$mins} minutes.";
            if (!$request->wantsJson()) {
                $this->session->flash('mfa_error', $msg);
                return Response::redirect($appBase . '/auth/2fa/setup/');
            }
            return Response::error($msg, 423, 'ACCOUNT_LOCKED');
        }

        $acceptedStep = $this->mfa->verifyCodeWithTimeStep((string)$secret, $code, 1, 0);
        if (empty($code) || $acceptedStep === null) {
            $this->lockout->recordFailedAttempt($user['email'], $request->getClientIp());
            $setupFailures = (int)$this->session->get('pending_mfa_failures', 0) + 1;
            $this->session->set('pending_mfa_failures', $setupFailures);
            $this->logEvent(Logger::WARNING, 'auth.2fa.setup_failed', ['user_id' => $userId, 'attempt' => $setupFailures], $request);
            $this->audit($request, (string)$userId, 'auth.2fa.setup_failed', (string)$userId);

            if ($setupFailures >= 5) {
                $this->session->remove('pending_2fa_setup_user_id');
                $this->session->remove('pending_totp_secret');
                $this->session->remove('pending_mfa_failures');
                $msg = 'Too many failed 2FA enrollment attempts. Please sign in again.';
                if (!$request->wantsJson()) {
                    $this->session->flash('auth_error', $msg);
                    return Response::redirect($appBase . '/auth/login/');
                }
                return Response::error($msg, 401, 'MFA_CHALLENGE_EXPIRED');
            }

            if (!$request->wantsJson()) {
                $this->session->flash('mfa_error', 'Invalid verification code from Google Authenticator.');
                return Response::redirect($appBase . '/auth/2fa/setup/');
            }
            return Response::error('Invalid verification code from Google Authenticator.', 422);
        }

        $this->lockout->resetAttempts($user['email']);

        $recoveryCodes = $this->mfa->generateRecoveryCodes(8);
        $this->userRepo->update((string)$userId, [
            'is_2fa_enabled' => 1,
            'totp_secret' => $secret,
            'recovery_codes' => $recoveryCodes,
            'last_used_timestep' => $acceptedStep,
        ]);

        $user = $this->userRepo->findById((string)$userId);
        $this->session->remove('pending_2fa_setup_user_id');
        $this->session->remove('pending_totp_secret');
        $this->session->remove('pending_mfa_failures');

        $mustChange = !empty($user['must_change_password']);
        $this->auth->loginWithSession(
            $user['id'],
            $user['email'],
            $user['name'],
            $user['roles'] ?? ['Member'],
            $user['avatar_url'] ?? '',
            $user['auth_provider'] ?? 'email',
            $mustChange,
            $user['username'] ?? '',
            $user['display_preference'] ?? 'name',
            $user['groups'] ?? [],
            !empty($user['mail_access']),
            $user['mailbox_address'] ?? null,
            (int)($user['session_version'] ?? 1)
        );
        $this->logEvent(Logger::INFO, 'auth.2fa.setup_succeeded', ['user_id' => $user['id'], 'must_change_password' => $mustChange], $request);
        $this->audit($request, $user['id'], 'auth.2fa.setup_succeeded', $user['id']);

        $redirectUrl = $mustChange ? ($appBase . '/auth/password/change/') : ($appBase . '/admin/');

        if (!$request->wantsJson()) {
            return Response::redirect($redirectUrl);
        }

        return Response::json([
            'authenticated' => true,
            'recovery_codes' => $recoveryCodes,
            'must_change_password' => $mustChange,
            'redirect' => $redirectUrl,
        ], 200, 'Two-factor authentication successfully enabled.');
    }

    public function showTotp(Request $request): Response
    {
        $this->session->start();
        $userId = $this->session->get('pending_2fa_challenge_user_id');
        if (empty($userId)) {
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        $user = $this->userRepo->findById((string)$userId);
        if ($user === null || ($user['status'] ?? '') !== 'active') {
            $this->session->remove('pending_2fa_challenge_user_id');
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        $html = $this->view->render('auth.totp', [
            'appBase' => Request::getAppBase(),
            'user' => UserRepository::toPublicArray($user),
            'csrfToken' => $this->csrf->generate($this->session->getId()),
            'error' => $this->session->getFlash('mfa_error'),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function verifyTotp(Request $request): Response
    {
        $csrfErr = $this->verifyCsrf($request, '/auth/2fa/', 'mfa_error');
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $userId = $this->session->get('pending_2fa_challenge_user_id');
        $code = trim($request->getString('code', ''));
        $appBase = Request::getAppBase();

        if (empty($userId)) {
            if (!$request->wantsJson()) {
                $this->session->flash('mfa_error', 'Authentication challenge session expired.');
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error('Authentication challenge session expired.', 401);
        }

        $user = $this->userRepo->findById((string)$userId);
        if ($user === null || ($user['status'] ?? '') !== 'active') {
            $this->session->remove('pending_2fa_challenge_user_id');
            if (!$request->wantsJson()) {
                $this->session->flash('auth_error', 'User identity not found or suspended.');
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error('User identity not found or suspended.', 404);
        }

        if ($this->lockout->isLocked($user['email'])) {
            $rem = $this->lockout->getLockoutRemainingSeconds($user['email']);
            $mins = ceil($rem / 60);
            $msg = "Account is locked due to repeated failed verification attempts. Try again in {$mins} minutes.";
            if (!$request->wantsJson()) {
                $this->session->flash('mfa_error', $msg);
                return Response::redirect($appBase . '/auth/2fa/');
            }
            return Response::error($msg, 423, 'ACCOUNT_LOCKED');
        }

        $secret = (string)($user['totp_secret'] ?? '');
        $lastUsedStep = (int)($user['last_used_timestep'] ?? 0);
        $verified = false;
        $acceptedStep = null;

        if ($secret !== '') {
            $acceptedStep = $this->mfa->verifyCodeWithTimeStep($secret, $code, 1, $lastUsedStep);
            if ($acceptedStep !== null) {
                // Atomic conditional timestep advance to prevent concurrent TOTP replay within the same 30s window
                $consumed = false;
                if ($this->db !== null && $this->db->isAlive()) {
                    try {
                        if (!$this->db->isSql()) {
                            $mod = $this->db->mongoUpdate(
                                'users',
                                [
                                    'id' => $user['id'],
                                    '$or' => [
                                        ['last_used_timestep' => ['$lt' => $acceptedStep]],
                                        ['last_used_timestep' => ['$exists' => false]],
                                        ['last_used_timestep' => null],
                                    ],
                                ],
                                ['$set' => ['last_used_timestep' => $acceptedStep]]
                            );
                            $consumed = $mod > 0;
                        } else {
                            $mod = $this->db->execute(
                                'UPDATE user_mfa SET last_used_timestamp = ? WHERE user_id = ? AND (last_used_timestamp IS NULL OR last_used_timestamp < ?)',
                                [$acceptedStep, $user['id'], $acceptedStep]
                            );
                            $consumed = $mod > 0;
                        }
                    } catch (\Throwable) {
                        $consumed = false;
                    }
                } else {
                    $this->userRepo->update($user['id'], ['last_used_timestep' => $acceptedStep]);
                    $consumed = true;
                }
                if ($consumed) {
                    $verified = true;
                }
            }
        }

        if (!$verified) {
            $remainingCodes = $this->userRepo->verifyRecoveryCode($user['id'], $code, (array)($user['recovery_codes'] ?? []));
            if ($remainingCodes !== null) {
                $verified = true;
                $this->userRepo->update($user['id'], ['recovery_codes' => $remainingCodes]);
            }
        }

        if (!$verified) {
            $this->lockout->recordFailedAttempt($user['email'], $request->getClientIp());
            $mfaFailures = (int)$this->session->get('pending_mfa_failures', 0) + 1;
            $this->session->set('pending_mfa_failures', $mfaFailures);
            $this->logEvent(Logger::WARNING, 'auth.2fa.failed', ['user_id' => $user['id']], $request);
            $this->audit($request, $user['id'], 'auth.2fa.failed', $user['id']);

            if ($mfaFailures >= 5) {
                $this->session->remove('pending_2fa_challenge_user_id');
                $this->session->remove('pending_mfa_failures');
                $msg = 'Too many failed MFA attempts. Please sign in again.';
                if (!$request->wantsJson()) {
                    $this->session->flash('auth_error', $msg);
                    return Response::redirect($appBase . '/auth/login/');
                }
                return Response::error($msg, 401, 'MFA_CHALLENGE_EXPIRED');
            }

            if (!$request->wantsJson()) {
                $this->session->flash('mfa_error', 'Invalid Google Authenticator verification code.');
                return Response::redirect($appBase . '/auth/2fa/');
            }
            return Response::error('Invalid Google Authenticator verification code.', 401);
        }

        $this->lockout->resetAttempts($user['email']);

        $this->session->remove('pending_2fa_challenge_user_id');
        $this->session->remove('pending_mfa_failures');
        $mustChange = !empty($user['must_change_password']);
        $this->auth->loginWithSession(
            $user['id'],
            $user['email'],
            $user['name'],
            $user['roles'] ?? ['Member'],
            $user['avatar_url'] ?? '',
            $user['auth_provider'] ?? 'email',
            $mustChange,
            $user['username'] ?? '',
            $user['display_preference'] ?? 'name',
            $user['groups'] ?? [],
            !empty($user['mail_access']),
            $user['mailbox_address'] ?? null,
            (int)($user['session_version'] ?? 1)
        );
        $this->logEvent(Logger::INFO, 'auth.2fa.verified', ['user_id' => $user['id'], 'email' => $user['email']], $request);
        $this->audit($request, $user['id'], 'auth.2fa.verified', $user['id']);

        $redirectUrl = $mustChange ? ($appBase . '/auth/password/change/') : ($appBase . '/admin/');

        if (!$request->wantsJson()) {
            return Response::redirect($redirectUrl);
        }

        return Response::json([
            'authenticated' => true,
            'must_change_password' => $mustChange,
            'redirect' => $redirectUrl,
        ], 200, 'Authentication complete.');
    }

    public function showChangePassword(Request $request): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        $this->session->start();
        $html = $this->view->render('auth.change_password', [
            'appBase' => Request::getAppBase(),
            'user' => $user,
            'csrfToken' => $this->csrf->generate($this->session->getId()),
            'error' => $this->session->getFlash('pwd_error'),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    public function changePassword(Request $request): Response
    {
        $csrfErr = $this->verifyCsrf($request, '/auth/password/change/', 'pwd_error');
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();

        if ($user === null) {
            if (!$request->wantsJson()) {
                return Response::redirect($appBase . '/auth/login/');
            }
            return Response::error('Unauthorized session.', 401);
        }

        $rawCurrent = $request->get('current_password', '');
        $rawNew = $request->get('new_password', '');
        $rawConfirm = $request->get('confirm_password', '');
        $currentPassword = is_string($rawCurrent) ? $rawCurrent : '';
        $newPassword = is_string($rawNew) ? $rawNew : '';
        $confirmPassword = is_string($rawConfirm) ? $rawConfirm : '';

        $err = null;
        if ($currentPassword === '' || $newPassword === '') {
            $err = 'Current password and new password are required.';
        } elseif ($newPassword !== $confirmPassword) {
            $err = 'New password and confirmation do not match.';
        } elseif (($policyErr = UserRepository::validatePasswordPolicy($newPassword)) !== null) {
            $err = $policyErr;
        } elseif ($newPassword === $currentPassword) {
            $err = 'New password cannot be identical to the temporary initial password.';
        }

        if ($err !== null) {
            $this->logEvent(Logger::WARNING, 'auth.password.validation_failed', ['user_id' => $user['id'], 'reason' => $err], $request);
            if (!$request->wantsJson()) {
                $this->session->flash('pwd_error', $err);
                return Response::redirect($appBase . '/auth/password/change/');
            }
            return Response::error($err, 422);
        }

        $pwdLockKey = 'pwd:' . $user['id'];
        if ($this->lockout->isLocked($pwdLockKey)) {
            $err = 'Too many incorrect current password attempts. Try again later.';
            if (!$request->wantsJson()) {
                $this->session->flash('pwd_error', $err);
                return Response::redirect($appBase . '/auth/password/change/');
            }
            return Response::error($err, 423, 'ACCOUNT_LOCKED');
        }

        $fullUser = $this->userRepo->findById($user['id']);
        $hasher = new Hasher();
        if ($fullUser === null || empty($fullUser['password_hash']) || !$hasher->verify($currentPassword, $fullUser['password_hash'])) {
            $this->lockout->recordFailedAttempt($pwdLockKey, $request->getClientIp());
            $err = 'Current password verification failed.';
            $this->logEvent(Logger::WARNING, 'auth.password.failed', ['user_id' => $user['id']], $request);
            $this->audit($request, $user['id'], 'auth.password.failed', $user['id']);
            if (!$request->wantsJson()) {
                $this->session->flash('pwd_error', $err);
                return Response::redirect($appBase . '/auth/password/change/');
            }
            return Response::error($err, 401);
        }

        $this->lockout->resetAttempts($pwdLockKey);

        $existingHistory = (array)($fullUser['password_history'] ?? []);
        if (UserRepository::isPasswordInHistory($newPassword, $existingHistory, $hasher)) {
            $err = 'New password cannot reuse any of your last ' . UserRepository::PASSWORD_HISTORY_LIMIT . ' passwords (PCI-DSS v4.0 Req 8.3.7).';
            $this->logEvent(Logger::WARNING, 'auth.password.history_reuse', ['user_id' => $user['id']], $request);
            if (!$request->wantsJson()) {
                $this->session->flash('pwd_error', $err);
                return Response::redirect($appBase . '/auth/password/change/');
            }
            return Response::error($err, 422, 'PASSWORD_HISTORY_REUSE');
        }

        $nextVersion = max(1, (int)($fullUser['session_version'] ?? 1)) + 1;
        $updatedHistory = UserRepository::appendPasswordHistory($existingHistory, (string)($fullUser['password_hash'] ?? ''));
        $this->userRepo->update($user['id'], [
            'password_hash' => $hasher->hash($newPassword),
            'password_history' => $updatedHistory,
            'must_change_password' => 0,
            'session_version' => $nextVersion,
        ]);

        $this->session->regenerate();
        $this->session->set('session_version', $nextVersion);
        $this->session->set('must_change_password', false);
        $this->session->destroyUserSessions($user['id'], $this->session->getId());
        $this->logEvent(Logger::INFO, 'auth.password.changed', ['user_id' => $user['id']], $request);
        $this->audit($request, $user['id'], 'auth.password.changed', $user['id']);

        if (!$request->wantsJson()) {
            return Response::redirect($appBase . '/admin/');
        }

        return Response::json([
            'success' => true,
            'redirect' => $appBase . '/admin/',
        ], 200, 'Password successfully updated.');
    }

    public function redirectToOAuth(Request $request, string $provider): Response
    {
        try {
            $state = $this->oauth->generateState();
            $codeVerifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
            $codeChallenge = rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');
            $nonce = bin2hex(random_bytes(16));
            $this->session->set('oauth_pkce_verifier', $codeVerifier);
            $this->session->set('oauth_nonce', $nonce);

            $oauthProvider = $this->oauth->getProvider($provider);
            $url = $oauthProvider->getAuthorizationUrl($state, $codeChallenge, $nonce);
            $this->logEvent(Logger::INFO, 'auth.oauth.redirect', [
                'provider' => $provider,
                'has_session' => $this->session->getId() !== '',
            ], $request);
            return Response::redirect($url);
        } catch (\Throwable $e) {
            $this->logEvent(Logger::ERROR, 'auth.oauth.redirect_failed', [
                'provider' => $provider,
                'error' => $e->getMessage(),
            ], $request);
            $this->session->flash('auth_error', 'OAuth sign-in is currently unavailable for this provider. Please try another method.');
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }
    }

    public function handleOAuthCallback(Request $request, string $provider): Response
    {
        $error = $request->getString('error', '');
        if ($error !== '') {
            $errorDesc = $request->getString('error_description', $error);
            $this->logEvent(Logger::WARNING, 'auth.oauth.declined', [
                'provider' => $provider,
                'error' => $error,
            ], $request);
            $this->session->flash('auth_error', 'OAuth authorization was cancelled or declined: ' . $errorDesc);
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        $code = $request->getString('code', '');
        $state = $request->getString('state', '');

        if (!$this->oauth->validateState($state)) {
            $this->logEvent(Logger::WARNING, 'auth.oauth.state_mismatch', [
                'provider' => $provider,
                'inbound_state_present' => $state !== '',
                'session_id_present' => $this->session->getId() !== '',
            ], $request);
            $this->audit($request, null, 'auth.oauth.state_mismatch', $provider);
            $this->session->flash('auth_error', 'Invalid OAuth state parameter (CSRF detected). Please try again.');
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }

        try {
            $codeVerifier = (string)($this->session->get('oauth_pkce_verifier') ?? '');
            $this->session->remove('oauth_pkce_verifier');
            $this->session->remove('oauth_nonce');

            $oauthProvider = $this->oauth->getProvider($provider);
            $profile = $oauthProvider->handleCallback($code, $codeVerifier !== '' ? $codeVerifier : null);

            $email = strtolower(trim((string)($profile['email'] ?? '')));
            if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                throw new \RuntimeException('OAuth provider did not return a verified email address.');
            }

            // Find or provision user without silently hijacking existing password/other-provider accounts
            $user = $this->userRepo->findByOAuth($profile['provider'], $profile['provider_id']);
            if ($user === null) {
                $existingByEmail = $this->userRepo->findByEmail($email);
                if ($existingByEmail !== null) {
                    if (($existingByEmail['auth_provider'] ?? 'email') !== $profile['provider']) {
                        throw new \RuntimeException(
                            'An account with this email already exists using another sign-in method. Authenticate with your primary method first.'
                        );
                    }
                    $this->userRepo->update($existingByEmail['id'], [
                        'provider_id' => $profile['provider_id'],
                        'avatar_url' => $profile['avatar_url'],
                    ]);
                    $user = $this->userRepo->findById($existingByEmail['id']);
                } else {
                    $emailParts = explode('@', $email);
                    $baseUsername = strtolower(preg_replace('/[^a-zA-Z0-9_]/', '', $emailParts[0] ?? 'user'));
                    $user = $this->userRepo->create([
                        'email' => $email,
                        'name' => $profile['name'],
                        'username' => $baseUsername !== '' ? $baseUsername : 'oauth_user',
                        'display_preference' => 'name',
                        'auth_provider' => $profile['provider'],
                        'provider_id' => $profile['provider_id'],
                        'avatar_url' => $profile['avatar_url'],
                        'status' => 'active',
                        'roles' => ['Member'],
                        'is_2fa_enabled' => false,
                    ]);
                }
            }

            if (($user['status'] ?? '') !== 'active') {
                $this->session->flash('auth_error', 'Your account is not active and cannot sign in.');
                return Response::redirect(Request::getAppBase() . '/auth/login/');
            }

            if (!empty($user['is_2fa_enabled']) && !empty($user['totp_secret'])) {
                $this->session->start();
                $this->session->regenerate();
                $this->session->remove('pending_2fa_setup_user_id');
                $this->session->set('pending_2fa_challenge_user_id', $user['id']);
                $this->session->set('pending_mfa_failures', 0);
                return Response::redirect(Request::getAppBase() . '/auth/2fa/');
            }

            $mustChange = !empty($user['must_change_password']);
            $this->auth->loginWithSession(
                $user['id'],
                $user['email'],
                $user['name'],
                $user['roles'] ?? ['Member'],
                $user['avatar_url'] ?? '',
                $user['auth_provider'] ?? 'email',
                $mustChange,
                $user['username'] ?? '',
                $user['display_preference'] ?? 'name',
                $user['groups'] ?? [],
                !empty($user['mail_access']),
                $user['mailbox_address'] ?? null,
                (int)($user['session_version'] ?? 1)
            );
            $this->logEvent(Logger::INFO, 'auth.oauth.succeeded', [
                'provider' => $provider,
                'user_id' => $user['id'],
                'email' => $user['email'],
            ], $request);
            $this->audit($request, $user['id'], 'auth.oauth.succeeded', $provider, ['email' => $user['email']]);

            $roles = (array)($user['roles'] ?? ['Member']);
            $isAdmin = in_array('SuperAdmin', $roles, true) || in_array('Admin', $roles, true) || in_array('SecurityOfficer', $roles, true);
            $destination = $mustChange ? '/auth/password/change/' : ($isAdmin ? '/admin/' : '/account/');

            return Response::redirect(Request::getAppBase() . $destination);
        } catch (\Throwable $e) {
            $this->logEvent(Logger::ERROR, 'auth.oauth.failed', [
                'provider' => $provider,
                'error' => $e->getMessage(),
            ], $request);
            $this->audit($request, null, 'auth.oauth.failed', $provider, ['error' => $e->getMessage()]);
            $this->session->flash('auth_error', 'OAuth authentication failed. Please verify your provider account and try again.');
            return Response::redirect(Request::getAppBase() . '/auth/login/');
        }
    }

    public function logout(Request $request): Response
    {
        $user = $this->auth->user($request);
        $this->session->start();
        $isBearer = $user !== null && ($user['guard'] ?? '') === 'bearer';
        if (!$this->csrf->verifyRequest($request, $this->session->getId(), $isBearer)) {
            if ($request->wantsJson()) {
                return Response::error('CSRF token validation failed.', 419, 'CSRF_INVALID');
            }
            $this->session->flash('auth_error', 'Invalid security token (CSRF). Please retry logout.');
            return Response::redirect(Request::getAppBase() . '/');
        }

        $reason = $request->getString('reason', '') === 'idle_timeout' ? 'idle_timeout' : 'manual';
        $this->logEvent(Logger::INFO, 'auth.logout', ['user_id' => $user['id'] ?? null, 'reason' => $reason], $request);
        if ($user !== null) {
            $this->audit($request, $user['id'], 'auth.logout', $user['id'], ['reason' => $reason]);
        }
        $rawBearer = $isBearer ? $request->getBearerToken() : null;
        $this->auth->logout($rawBearer);
        if ($request->wantsJson()) {
            return Response::json([], 200, 'Successfully logged out.');
        }
        return Response::redirect(Request::getAppBase() . '/auth/login/');
    }
}

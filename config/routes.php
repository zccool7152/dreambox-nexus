<?php
declare(strict_types=1);

use Nexus\Core\HealthCheck;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Core\Router;
use Nexus\Database\Database;
use Nexus\Monitor\CspReporter;
use Nexus\Monitor\MonitorController;
use Nexus\Security\Csrf;
use Nexus\Compliance\ConsentManager;
use Nexus\Compliance\GdprManager;
use Nexus\Security\MonitorAccessMiddleware;
use Nexus\Storage\Storage;
use Nexus\View\View;

/** @var Router $router */

// ── Health Probes ────────────────────────────────────────────────────────────
$router->get('/health', function (Request $req) use ($app) {
    return (new HealthCheck())->liveness($req, $app->getBasePath());
}, [], 'health.liveness');

$router->get('/health/ready', function (Request $req) use ($app) {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    return (new HealthCheck())->readiness($req, $db, $app->getBasePath() . '/storage');
}, [], 'health.readiness');

// ── Compliance Matrix & Regulatory Verification ──────────────────────────────
$router->get('/compliance', function (Request $req) use ($app) {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $controller = new \Nexus\Compliance\ComplianceController($db, $app->getBasePath());
    return $controller->index($req);
}, [], 'compliance.index');

$docsHandler = function (Request $req) use ($app) {
    $file = $app->getBasePath() . '/docs/openapi.yaml';
    if (!file_exists($file)) {
        return Response::error('OpenAPI specification not found.', [], 404, [], $req->getTraceId());
    }
    $yaml = (string)file_get_contents($file);

    $accept = $req->getHeader('accept', '');
    $format = $req->getString('format');
    $wantsYaml = str_contains($accept, 'text/yaml') || str_contains($accept, 'application/x-yaml') || $format === 'yaml';

    if (!$wantsYaml && (str_contains($accept, 'text/html') || $req->getPath() === '/docs' || empty($accept))) {
        /** @var Database $db */
        $db = $app->getContainer()->make(Database::class);
        $session = new \Nexus\Security\Session($db);
        $hasher = new \Nexus\Crypto\Hasher();
        $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
        $user = $auth->user($req);

        $session->start();
        $csrfSecret = (string)\Nexus\Core\Env::get('APP_KEY', '');
        $csrfToken = '';
        if (strlen($csrfSecret) >= 16 && $session->getId() !== '') {
            try {
                $csrfToken = (new Csrf($csrfSecret))->generate($session->getId());
            } catch (\Throwable) {}
        }

        $specMeta = \Nexus\Core\OpenApiInspector::parse($yaml);
        $view = new View($app->getBasePath() . '/resources/views');
        $html = $view->render('docs', [
            'rawYaml' => $yaml,
            'specMeta' => $specMeta,
            'traceId' => $req->getTraceId(),
            'user' => $user,
            'currentUser' => $user,
            'appBase' => Request::getAppBase(),
            'csrfToken' => $csrfToken,
        ]);
        return Response::html($html);
    }

    return new Response($yaml, 200, [
        'Content-Type' => 'text/yaml; charset=utf-8',
    ]);
};

$router->get('/docs', $docsHandler, [], 'docs.index');
$router->get('/docs/openapi.yaml', $docsHandler, [], 'docs.openapi');

// ── Security & CSRF ──────────────────────────────────────────────────────────
$router->get('/api/v1/security/csrf-token', function (Request $req) use ($app) {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $session->start();
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $token = $csrf->generate($session->getId());
    return Response::json(['csrf_token' => $token], 'CSRF token generated.', 200, [], $req->getTraceId());
}, [], 'security.csrf');

$router->post('/api/v1/security/csp-reports', function (Request $req) use ($app) {
    $reporter = new CspReporter($app->getBasePath() . '/storage/logs/csp_violations.log');
    return $reporter->ingest($req);
}, [new \Nexus\Security\RateLimiter($app->getContainer()->make(Database::class), 30, 60)], 'security.csp_reports');

// ── CIA Triad Authentication & Multi-Provider IAM ─────────────────────────────
$getAuthController = function () use ($app): \Nexus\Auth\AuthController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $userRepo = new \Nexus\Auth\UserRepository($db, $hasher);
    $mfa = new \Nexus\Auth\Mfa();
    $lockout = new \Nexus\Auth\AccountLockout($db);
    $authConfig = file_exists($app->getBasePath() . '/config/auth.php')
        ? require $app->getBasePath() . '/config/auth.php'
        : [];
    $oauth = new \Nexus\Auth\OAuth\OAuthManager($authConfig['oauth'] ?? [], $session);
    $rbac = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    return new \Nexus\Auth\AuthController(
        $auth, $userRepo, $mfa, $lockout, $oauth, $rbac, $view, $session, $csrf, $db
    );
};

$getAdminController = function () use ($app): \Nexus\Admin\AdminController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $userRepo = new \Nexus\Auth\UserRepository($db, $hasher);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $groupMgr = new \Nexus\Auth\Rbac\GroupManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    return new \Nexus\Admin\AdminController(
        $auth, $userRepo, $roleMgr, $groupMgr, $db, $view, $csrf, $session
    );
};

$getSecondBrainController = function () use ($app): \Nexus\Admin\SecondBrainController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $userRepo = new \Nexus\Auth\UserRepository($db, $hasher);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    return new \Nexus\Admin\SecondBrainController(
        $auth, $userRepo, $roleMgr, $db, $view, $csrf, $session
    );
};

$getAccountController = function () use ($app): \Nexus\Auth\AccountController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $userRepo = new \Nexus\Auth\UserRepository($db, $hasher);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    return new \Nexus\Auth\AccountController(
        $auth, $userRepo, $hasher, $db, $view, $csrf, $session
    );
};

$getMailController = function () use ($app): \Nexus\Mail\MailController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $userRepo = new \Nexus\Auth\UserRepository($db, $hasher);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $mailRepo = new \Nexus\Mail\MailRepository($db, $app->getBasePath() . '/storage/app/private/mail');
    $scanner = new \Nexus\Mail\MailScanner();
    $jail = new \Nexus\Mail\MailJail($app->getBasePath() . '/storage/cache/jails');
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    return new \Nexus\Mail\MailController(
        $auth, $userRepo, $roleMgr, $mailRepo, $scanner, $jail, $db, $view, $csrf, $session
    );
};

$getInquiryController = function () use ($app): \Nexus\Inquiry\InquiryController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $userRepo = new \Nexus\Auth\UserRepository($db, $hasher);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $inquiryRepo = new \Nexus\Inquiry\InquiryRepository($db, $app->getBasePath() . '/storage/app/private/inquiries');
    $mailRepo = new \Nexus\Mail\MailRepository($db, $app->getBasePath() . '/storage/app/private/mail');
    $scanner = new \Nexus\Mail\MailScanner();
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    return new \Nexus\Inquiry\InquiryController(
        $inquiryRepo,
        $auth,
        $userRepo,
        $roleMgr,
        $db,
        $view,
        $csrf,
        $session,
        $scanner,
        $mailRepo,
        $app->getBasePath() . '/storage/cache'
    );
};

// Auth Views & Actions (with tighter brute-force rate limiting on credential & 2FA submission routes)
$authStrictRateLimit = [new \Nexus\Security\RateLimiter($app->getContainer()->make(Database::class), 30, 60)];

$router->get('/auth/login', function (Request $req) use ($getAuthController) {
    return $getAuthController()->showLogin($req);
}, [], 'auth.show_login');

$router->get('/login', function (Request $req) use ($getAuthController) {
    return $getAuthController()->showLogin($req);
}, [], 'auth.login_alias');

$router->post('/auth/login', function (Request $req) use ($getAuthController) {
    return $getAuthController()->login($req);
}, $authStrictRateLimit, 'auth.post_login');

$router->post('/login', function (Request $req) use ($getAuthController) {
    return $getAuthController()->login($req);
}, $authStrictRateLimit, 'auth.post_login_alias');

$router->post('/api/v1/auth/login', function (Request $req) use ($getAuthController) {
    return $getAuthController()->login($req);
}, $authStrictRateLimit, 'auth.login');

$router->get('/auth/2fa/setup', function (Request $req) use ($getAuthController) {
    return $getAuthController()->showSetup2fa($req);
}, [], 'auth.show_setup_2fa');

$router->post('/auth/2fa/setup', function (Request $req) use ($getAuthController) {
    return $getAuthController()->processSetup2fa($req);
}, $authStrictRateLimit, 'auth.post_setup_2fa');

$router->post('/api/v1/auth/2fa/setup', function (Request $req) use ($getAuthController) {
    return $getAuthController()->processSetup2fa($req);
}, $authStrictRateLimit, 'auth.process_setup_2fa');

$router->get('/auth/2fa', function (Request $req) use ($getAuthController) {
    return $getAuthController()->showTotp($req);
}, [], 'auth.show_2fa');

$router->post('/auth/2fa', function (Request $req) use ($getAuthController) {
    return $getAuthController()->verifyTotp($req);
}, $authStrictRateLimit, 'auth.post_verify_2fa');

$router->post('/api/v1/auth/2fa/verify', function (Request $req) use ($getAuthController) {
    return $getAuthController()->verifyTotp($req);
}, $authStrictRateLimit, 'auth.verify_2fa');

$router->get('/auth/password/change', function (Request $req) use ($getAuthController) {
    return $getAuthController()->showChangePassword($req);
}, [], 'auth.show_change_password');

$router->post('/auth/password/change', function (Request $req) use ($getAuthController) {
    return $getAuthController()->changePassword($req);
}, [], 'auth.post_change_password');

$router->post('/api/v1/auth/password/change', function (Request $req) use ($getAuthController) {
    return $getAuthController()->changePassword($req);
}, [], 'auth.change_password');

$router->get('/auth/oauth/{provider}', function (Request $req, string $provider) use ($getAuthController) {
    return $getAuthController()->redirectToOAuth($req, $provider);
}, [], 'auth.oauth_redirect');

$router->get('/auth/oauth/{provider}/callback', function (Request $req, string $provider) use ($getAuthController) {
    return $getAuthController()->handleOAuthCallback($req, $provider);
}, [], 'auth.oauth_callback');

$router->get('/auth/{provider}/callback', function (Request $req, string $provider) use ($getAuthController) {
    return $getAuthController()->handleOAuthCallback($req, $provider);
}, [], 'auth.oauth_callback_short');

$router->post('/auth/logout', function (Request $req) use ($getAuthController) {
    return $getAuthController()->logout($req);
}, [], 'auth.post_logout');

$router->post('/logout', function (Request $req) use ($getAuthController) {
    return $getAuthController()->logout($req);
}, [], 'auth.post_logout_alias');

$router->post('/api/v1/auth/logout', function (Request $req) use ($getAuthController) {
    return $getAuthController()->logout($req);
}, [], 'auth.logout');

// ── User Self-Service Account Management ─────────────────────────────────────
$router->get('/account', function (Request $req) use ($getAccountController) {
    return $getAccountController()->show($req);
}, [], 'account.show');

$router->post('/account', function (Request $req) use ($getAccountController) {
    $action = $req->getString('_action', '');
    if ($action === 'password') {
        return $getAccountController()->changePassword($req);
    }
    return $getAccountController()->updateProfile($req);
}, [], 'account.post_handler');

$router->post('/account/profile', function (Request $req) use ($getAccountController) {
    return $getAccountController()->updateProfile($req);
}, [], 'account.post_profile');

$router->put('/api/v1/account/profile', function (Request $req) use ($getAccountController) {
    return $getAccountController()->updateProfile($req);
}, [], 'account.api_profile');

$router->post('/account/password', function (Request $req) use ($getAccountController) {
    return $getAccountController()->changePassword($req);
}, [], 'account.post_password');

$router->post('/api/v1/account/password', function (Request $req) use ($getAccountController) {
    return $getAccountController()->changePassword($req);
}, [], 'account.api_password');

$router->get('/api/v1/account', function (Request $req) use ($getAccountController) {
    return $getAccountController()->show($req);
}, [], 'account.api_get');

// ── Nexus Gmail-Style Webmail, Virus Scanner & Controlled Reader Jail ────────
$router->get('/mail', function (Request $req) use ($getMailController) {
    if ($req->getString('_action') === 'jail_asset') {
        return $getMailController()->serveJailAsset($req, $req->getString('jail_id'), $req->getString('asset_id'));
    }
    return $getMailController()->index($req);
}, [], 'mail.index');

$router->get('/webmail', function (Request $req) {
    $configured = trim((string)\Nexus\Core\Env::get('DBPANEL_ROUNDCUBE_URL', ''));
    $userEmail = trim($req->getString('_user', ''));
    if (
        $configured !== ''
        && preg_match('#^https://#i', $configured) === 1
        && stripos($configured, '/webmail') === false
    ) {
        $target = $configured;
        if ($userEmail !== '') {
            $sep = str_contains($target, '?') ? '&' : '?';
            $target .= $sep . '_task=login&_user=' . rawurlencode($userEmail);
        }
        return Response::redirect($target);
    }

    $target = Request::getAppBase() . '/mail/';
    if ($userEmail !== '') {
        $target .= '?email=' . rawurlencode($userEmail);
    }
    return Response::redirect($target);
}, [], 'mail.webmail_redirect');

$router->post('/mail', function (Request $req) use ($getMailController) {
    $action = strtolower(trim($req->getString('_action', '')));
    return match ($action) {
        'claim' => $getMailController()->claim($req),
        'send', 'draft' => $getMailController()->send($req),
        'open_jail' => $getMailController()->openJail($req, $req->getString('message_id')),
        'load_jail_images' => $getMailController()->loadJailImages($req, $req->getString('jail_id')),
        'close_jail' => $getMailController()->closeJail($req, $req->getString('jail_id')),
        'toggle_star', 'mark_read', 'mark_unread', 'archive', 'unarchive', 'move_folder', 'add_tag', 'remove_tag', 'set_tags', 'trash', 'restore', 'delete_forever' => $getMailController()->mutateMessage($req, $req->getString('message_id')),
        'bulk_mutate' => $getMailController()->bulkMutate($req),
        'save_settings' => $getMailController()->saveSettings($req),
        'create_alias' => $getMailController()->createAlias($req),
        'toggle_alias' => $getMailController()->toggleAlias($req, $req->getString('alias_id')),
        'delete_alias' => $getMailController()->deleteAlias($req, $req->getString('alias_id')),
        'save_catchall' => $getMailController()->saveCatchAll($req),
        'save_folder', 'create_folder', 'rename_folder' => $getMailController()->saveFolder($req),
        'delete_folder' => $getMailController()->deleteFolder($req, $req->getString('folder_id')),
        'save_tag', 'create_tag', 'update_tag' => $getMailController()->saveTag($req),
        'delete_tag' => $getMailController()->deleteTag($req, $req->getString('tag_id')),
        'save_filter' => $getMailController()->saveFilter($req),
        'toggle_filter' => $getMailController()->toggleFilter($req, $req->getString('filter_id')),
        'delete_filter' => $getMailController()->deleteFilter($req, $req->getString('filter_id')),
        'run_filters' => $getMailController()->runFilters($req),
        'save_account' => $getMailController()->saveAccount($req),
        'delete_account' => $getMailController()->deleteAccount($req, $req->getString('account_id')),
        'test_account' => $getMailController()->testAccount($req, $req->getString('account_id')),
        'sync_account' => $getMailController()->syncAccount($req, $req->getString('account_id')),
        'sync_all_accounts' => $getMailController()->syncAllAccounts($req),
        'list_trusted_senders' => $getMailController()->listTrustedSenders($req),
        'add_trusted_sender' => $getMailController()->addTrustedSender($req),
        'remove_trusted_sender' => $getMailController()->removeTrustedSender($req, $req->getString('rule_id')),
        default => Response::error('Unknown mail action.', ['_action' => ['Unsupported mail action.']], 422, [], $req->getTraceId()),
    };
}, [], 'mail.post_dispatch');

$router->post('/mail/claim', function (Request $req) use ($getMailController) {
    return $getMailController()->claim($req);
}, [], 'mail.claim');

$router->post('/mail/send', function (Request $req) use ($getMailController) {
    return $getMailController()->send($req);
}, [], 'mail.send');

$router->post('/mail/messages/{id}', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->mutateMessage($req, $id);
}, [], 'mail.message_mutate');

$router->get('/mail/jail/{jail_id}', function (Request $req, string $jailId) use ($getMailController) {
    return $getMailController()->serveJailFrame($req, $jailId);
}, [], 'mail.jail_frame');

$router->post('/mail/jail/{jail_id}/close', function (Request $req, string $jailId) use ($getMailController) {
    return $getMailController()->closeJail($req, $jailId);
}, [], 'mail.jail_close_web');

$router->post('/mail/jail/{jail_id}/images', function (Request $req, string $jailId) use ($getMailController) {
    return $getMailController()->loadJailImages($req, $jailId);
}, [], 'mail.jail_images_web');

$router->get('/mail/jail/{jail_id}/asset/{asset_id}', function (Request $req, string $jailId, string $assetId) use ($getMailController) {
    return $getMailController()->serveJailAsset($req, $jailId, $assetId);
}, [], 'mail.jail_asset_web');

$router->get('/api/v1/mail/messages', function (Request $req) use ($getMailController) {
    return $getMailController()->listMessages($req);
}, [], 'mail.api_messages');

$router->post('/api/v1/mail/claim', function (Request $req) use ($getMailController) {
    return $getMailController()->claim($req);
}, [], 'mail.api_claim');

$router->post('/api/v1/mail/send', function (Request $req) use ($getMailController) {
    return $getMailController()->send($req);
}, [], 'mail.api_send');

$router->get('/api/v1/mail/settings', fn(Request $req) => $getMailController()->getSettings($req), [], 'mail.api_settings_get');
$router->post('/api/v1/mail/settings', fn(Request $req) => $getMailController()->saveSettings($req), [], 'mail.api_settings_save');
$router->get('/api/v1/mail/aliases', fn(Request $req) => $getMailController()->listAliases($req), [], 'mail.api_aliases_list');
$router->post('/api/v1/mail/aliases', fn(Request $req) => $getMailController()->createAlias($req), [], 'mail.api_aliases_create');
$router->delete('/api/v1/mail/aliases/{id}', fn(Request $req, string $id) => $getMailController()->deleteAlias($req, $id), [], 'mail.api_aliases_delete');
$router->get('/api/v1/mail/catchall', fn(Request $req) => $getMailController()->getCatchAll($req), [], 'mail.api_catchall_get');
$router->post('/api/v1/mail/catchall', fn(Request $req) => $getMailController()->saveCatchAll($req), [], 'mail.api_catchall_save');
$router->get('/api/v1/mail/folders', fn(Request $req) => $getMailController()->listFolders($req), [], 'mail.api_folders_list');
$router->post('/api/v1/mail/folders', fn(Request $req) => $getMailController()->saveFolder($req), [], 'mail.api_folders_save');
$router->delete('/api/v1/mail/folders/{id}', fn(Request $req, string $id) => $getMailController()->deleteFolder($req, $id), [], 'mail.api_folders_delete');
$router->get('/api/v1/mail/tags', fn(Request $req) => $getMailController()->listTags($req), [], 'mail.api_tags_list');
$router->post('/api/v1/mail/tags', fn(Request $req) => $getMailController()->saveTag($req), [], 'mail.api_tags_save');
$router->delete('/api/v1/mail/tags/{id}', fn(Request $req, string $id) => $getMailController()->deleteTag($req, $id), [], 'mail.api_tags_delete');
$router->get('/api/v1/mail/filters', fn(Request $req) => $getMailController()->listFilters($req), [], 'mail.api_filters_list');
$router->post('/api/v1/mail/filters', fn(Request $req) => $getMailController()->saveFilter($req), [], 'mail.api_filters_save');
$router->delete('/api/v1/mail/filters/{id}', fn(Request $req, string $id) => $getMailController()->deleteFilter($req, $id), [], 'mail.api_filters_delete');
$router->post('/api/v1/mail/filters/run', fn(Request $req) => $getMailController()->runFilters($req), [], 'mail.api_filters_run');
$router->post('/api/v1/mail/messages/{id}', fn(Request $req, string $id) => $getMailController()->mutateMessage($req, $id), [], 'mail.api_message_mutate');

$router->post('/api/v1/mail/messages/{id}/open-jail', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->openJail($req, $id);
}, [], 'mail.api_open_jail');

$router->post('/api/v1/mail/messages/{id}', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->mutateMessage($req, $id);
}, [], 'mail.api_mutate');

$router->post('/api/v1/mail/jail/{jail_id}/close', function (Request $req, string $jailId) use ($getMailController) {
    return $getMailController()->closeJail($req, $jailId);
}, [], 'mail.api_close_jail');

$router->get('/api/v1/mail/accounts', function (Request $req) use ($getMailController) {
    return $getMailController()->listAccounts($req);
}, [], 'mail.api_accounts_list');

$router->post('/api/v1/mail/accounts', function (Request $req) use ($getMailController) {
    return $getMailController()->saveAccount($req);
}, [], 'mail.api_accounts_save');

$router->delete('/api/v1/mail/accounts/{id}', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->deleteAccount($req, $id);
}, [], 'mail.api_accounts_delete');

$router->post('/api/v1/mail/accounts/{id}/test', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->testAccount($req, $id);
}, [], 'mail.api_accounts_test');

$router->post('/api/v1/mail/accounts/test', function (Request $req) use ($getMailController) {
    return $getMailController()->testAccount($req, null);
}, [], 'mail.api_accounts_test_adhoc');

$router->post('/api/v1/mail/accounts/sync-all', function (Request $req) use ($getMailController) {
    return $getMailController()->syncAllAccounts($req);
}, [], 'mail.api_accounts_sync_all');

$router->post('/api/v1/mail/accounts/{id}/sync', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->syncAccount($req, $id);
}, [], 'mail.api_accounts_sync');

$router->post('/api/v1/mail/jail/{jail_id}/images', function (Request $req, string $jailId) use ($getMailController) {
    return $getMailController()->loadJailImages($req, $jailId);
}, [], 'mail.api_jail_images');

$router->get('/api/v1/mail/jail/{jail_id}/asset/{asset_id}', function (Request $req, string $jailId, string $assetId) use ($getMailController) {
    return $getMailController()->serveJailAsset($req, $jailId, $assetId);
}, [], 'mail.api_jail_asset');

$router->get('/api/v1/mail/trusted-senders', function (Request $req) use ($getMailController) {
    return $getMailController()->listTrustedSenders($req);
}, [], 'mail.api_trusted_list');

$router->post('/api/v1/mail/trusted-senders', function (Request $req) use ($getMailController) {
    return $getMailController()->addTrustedSender($req);
}, [], 'mail.api_trusted_add');

$router->delete('/api/v1/mail/trusted-senders/{id}', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->removeTrustedSender($req, $id);
}, [], 'mail.api_trusted_delete');

// ── Admin Area & IAM Management Console ──────────────────────────────────────
$router->get('/admin', function (Request $req) use ($getAdminController) {
    return $getAdminController()->dashboard($req);
}, [], 'admin.dashboard');

$router->get('/admin/users', function (Request $req) use ($getAdminController) {
    return $getAdminController()->users($req);
}, [], 'admin.users');

$router->post('/admin/users', function (Request $req) use ($getAdminController) {
    $action = $req->getString('_action', '');
    $userId = $req->getString('user_id', '');

    if ($action === 'delete' && $userId !== '') {
        return $getAdminController()->deleteUser($req, $userId);
    }

    if ($action === 'update' && $userId !== '') {
        return $getAdminController()->updateUser($req, $userId);
    }

    return $getAdminController()->createUser($req);
}, [], 'admin.users_post_handler');

$router->post('/api/v1/admin/users', function (Request $req) use ($getAdminController) {
    return $getAdminController()->createUser($req);
}, [], 'admin.users_create_api');

$router->post('/admin/users/{id}/update', function (Request $req, string $id) use ($getAdminController) {
    return $getAdminController()->updateUser($req, $id);
}, [], 'admin.users_update_form');

$router->put('/api/v1/admin/users/{id}', function (Request $req, string $id) use ($getAdminController) {
    return $getAdminController()->updateUser($req, $id);
}, [], 'admin.users_update_api');

$router->post('/admin/users/{id}/delete', function (Request $req, string $id) use ($getAdminController) {
    return $getAdminController()->deleteUser($req, $id);
}, [], 'admin.users_delete_form');

$router->delete('/api/v1/admin/users/{id}', function (Request $req, string $id) use ($getAdminController) {
    return $getAdminController()->deleteUser($req, $id);
}, [], 'admin.users_delete_api');

$router->get('/admin/roles', function (Request $req) use ($getAdminController) {
    return $getAdminController()->roles($req);
}, [], 'admin.roles');

$router->get('/api/v1/admin/roles', function (Request $req) use ($getAdminController) {
    return $getAdminController()->roles($req);
}, [], 'admin.roles_api');

$router->get('/admin/groups', function (Request $req) use ($getAdminController) {
    return $getAdminController()->groups($req);
}, [], 'admin.groups');

$router->get('/api/v1/admin/groups', function (Request $req) use ($getAdminController) {
    return $getAdminController()->groups($req);
}, [], 'admin.groups_api');

$router->get('/admin/audit', function (Request $req) use ($getAdminController) {
    return $getAdminController()->audit($req);
}, [], 'admin.audit');

$router->get('/api/v1/admin/audit', function (Request $req) use ($getAdminController) {
    return $getAdminController()->audit($req);
}, [], 'admin.audit_api');

$router->get('/admin/server-security', function (Request $req) use ($getAdminController) {
    return $getAdminController()->serverSecurity($req);
}, [], 'admin.server_security');

$router->post('/admin/server-security', function (Request $req) use ($getAdminController) {
    return $getAdminController()->runServerSecurityScan($req);
}, [], 'admin.server_security_scan');

$router->get('/api/v1/admin/server-security', function (Request $req) use ($getAdminController) {
    return $getAdminController()->serverSecurity($req);
}, [], 'admin.server_security_api');

$router->post('/api/v1/admin/server-security/scan', function (Request $req) use ($getAdminController) {
    return $getAdminController()->runServerSecurityScan($req);
}, [], 'admin.server_security_scan_api');

// ── Second Brain Database Monitor & Manager (Admin Console) ──────────────────
$router->get('/admin/second-brain', function (Request $req) use ($getSecondBrainController) {
    return $getSecondBrainController()->index($req);
}, [], 'admin.second_brain');

$router->get('/api/v1/admin/second-brain/overview', function (Request $req) use ($getSecondBrainController) {
    return $getSecondBrainController()->overview($req);
}, [], 'admin.second_brain_overview_api');

$router->get('/api/v1/admin/second-brain/docs', function (Request $req) use ($getSecondBrainController) {
    return $getSecondBrainController()->listDocs($req);
}, [], 'admin.second_brain_docs_list_api');

$router->post('/api/v1/admin/second-brain/docs', function (Request $req) use ($getSecondBrainController) {
    return $getSecondBrainController()->saveDoc($req);
}, [], 'admin.second_brain_docs_save_api');

$router->get('/api/v1/admin/second-brain/docs/{id}', function (Request $req, string $id) use ($getSecondBrainController) {
    return $getSecondBrainController()->showDoc($req, $id);
}, [], 'admin.second_brain_docs_show_api');

$router->delete('/api/v1/admin/second-brain/docs/{id}', function (Request $req, string $id) use ($getSecondBrainController) {
    return $getSecondBrainController()->deleteDoc($req, $id);
}, [], 'admin.second_brain_docs_delete_api');

$router->get('/api/v1/admin/second-brain/state', function (Request $req) use ($getSecondBrainController) {
    return $getSecondBrainController()->listState($req);
}, [], 'admin.second_brain_state_list_api');

$router->post('/api/v1/admin/second-brain/state', function (Request $req) use ($getSecondBrainController) {
    return $getSecondBrainController()->saveState($req);
}, [], 'admin.second_brain_state_save_api');

$router->delete('/api/v1/admin/second-brain/state', function (Request $req) use ($getSecondBrainController) {
    return $getSecondBrainController()->deleteState($req);
}, [], 'admin.second_brain_state_delete_api');

$router->post('/api/v1/admin/second-brain/search', function (Request $req) use ($getSecondBrainController) {
    return $getSecondBrainController()->search($req);
}, [], 'admin.second_brain_search_api');

// ── Zero-Trust Executive Briefing Vault & Interactive Security Sandbox ───────
$router->post('/api/v1/inquiries', function (Request $req) use ($getInquiryController) {
    return $getInquiryController()->submit($req);
}, [], 'inquiries.submit');

$router->post('/api/v1/sandbox/inspect', function (Request $req) use ($getInquiryController) {
    return $getInquiryController()->inspectSandbox($req);
}, [], 'sandbox.inspect');

$router->get('/admin/inquiries', function (Request $req) use ($getInquiryController) {
    return $getInquiryController()->adminIndex($req);
}, [], 'admin.inquiries');

$router->post('/admin/inquiries', function (Request $req) use ($getInquiryController) {
    return $getInquiryController()->adminUpdateStatus($req);
}, [], 'admin.inquiries_post');

$router->get('/api/v1/admin/inquiries', function (Request $req) use ($getInquiryController) {
    return $getInquiryController()->adminIndex($req);
}, [], 'admin.inquiries_api');

$router->post('/admin/inquiries/{id}/status', function (Request $req, string $id) use ($getInquiryController) {
    return $getInquiryController()->adminUpdateStatus($req, $id);
}, [], 'admin.inquiries_status_web');

$router->post('/api/v1/admin/inquiries/{id}/status', function (Request $req, string $id) use ($getInquiryController) {
    return $getInquiryController()->adminUpdateStatus($req, $id);
}, [], 'admin.inquiries_status_api');

$router->get('/nexus/admin', function (Request $req) use ($getAdminController) {
    return $getAdminController()->dashboard($req);
}, [], 'admin.nexus_alias');

// ── GDPR & Data Subject Rights ───────────────────────────────────────────────
$authorizeGdpr = function (Request $req) use ($app): array {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $user = $auth->user($req);

    if ($user === null) {
        return ['db' => $db, 'error' => Response::error('Authentication required.', [], 401, [], $req->getTraceId())];
    }

    if (!empty($user['is_agent'])) {
        return ['db' => $db, 'error' => Response::error('Forbidden: Scoped AI agent tokens are not permitted on GDPR endpoints.', [], 403, [], $req->getTraceId())];
    }

    if (($user['guard'] ?? '') !== 'bearer') {
        $session->start();
        $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
        if (!$csrf->verifyRequest($req, $session->getId(), false)) {
            return ['db' => $db, 'error' => Response::error('CSRF token validation failed.', [], 419, [], $req->getTraceId())];
        }
    }

    if (!empty($user['must_change_password'])) {
        return ['db' => $db, 'error' => Response::error('Password rotation required before performing GDPR actions.', [], 403, [], $req->getTraceId())];
    }

    $targetUserId = $req->getString('user_id', (string)$user['id']);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $isPrivileged = $roleMgr->userHasPermission($user, 'compliance.manage');

    if ($targetUserId !== (string)$user['id'] && !$isPrivileged) {
        return ['db' => $db, 'error' => Response::error('Forbidden: You may only manage GDPR data for your own identity.', [], 403, [], $req->getTraceId())];
    }

    return ['db' => $db, 'user_id' => $targetUserId, 'error' => null];
};

$router->post('/api/v1/gdpr/consent', function (Request $req) use ($authorizeGdpr) {
    $ctx = $authorizeGdpr($req);
    if ($ctx['error'] !== null) {
        return $ctx['error'];
    }
    $consentMgr = new ConsentManager($ctx['db']);
    $consentMgr->recordConsent($ctx['user_id'], $req->getString('purpose', 'analytics'), $req->getString('version', 'v1.0'), $req);
    return Response::json(['consent_logged' => true], 'Consent recorded.', 200, [], $req->getTraceId());
}, [], 'gdpr.consent');

$router->post('/api/v1/gdpr/export', function (Request $req) use ($authorizeGdpr, $app) {
    $ctx = $authorizeGdpr($req);
    if ($ctx['error'] !== null) {
        return $ctx['error'];
    }
    $storage = new Storage($app->getBasePath() . '/storage/app');
    $gdpr = new GdprManager($ctx['db'], $storage);
    $data = $gdpr->exportData($ctx['user_id']);
    return Response::json($data, 'Data portability export generated.', 200, [], $req->getTraceId());
}, [], 'gdpr.export');

$router->post('/api/v1/gdpr/erase', function (Request $req) use ($authorizeGdpr, $app) {
    $ctx = $authorizeGdpr($req);
    if ($ctx['error'] !== null) {
        return $ctx['error'];
    }
    $storage = new Storage($app->getBasePath() . '/storage/app');
    $gdpr = new GdprManager($ctx['db'], $storage);
    $gdpr->eraseData($ctx['user_id']);
    return Response::json(['erased' => true], 'Right to be forgotten completed (data shredded).', 200, [], $req->getTraceId());
}, [], 'gdpr.erase');

// ── Nexus UI Component Framework & Interactive Showcase ──────────────────────
$router->get('/ui', function (Request $req) use ($app): Response {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $user = $auth->user($req);

    $view = new View($app->getBasePath() . '/resources/views');
    $html = $view->render('ui.showcase', [
        'user' => $user,
        'currentUser' => $user,
        'appBase' => Request::getAppBase(),
        'traceId' => $req->getTraceId(),
    ]);
    return Response::html($html);
}, [], 'ui.showcase');

$router->get('/framework', function (Request $req) use ($app): Response {
    return Response::redirect(Request::getAppBase() . '/ui/');
}, [], 'framework.redirect');

// ── Public Apps & Projects Showcase ───────────────────────────────────────────
$router->get('/apps', function (Request $req) use ($app): Response {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $user = $auth->user($req);

    $appsConfigPath = $app->getBasePath() . '/config/apps_showcase.php';
    $apps = is_file($appsConfigPath) ? (array)(require $appsConfigPath) : [];

    $view = new View($app->getBasePath() . '/resources/views');
    $html = $view->render('apps.showcase', [
        'user' => $user,
        'currentUser' => $user,
        'appBase' => Request::getAppBase(),
        'traceId' => $req->getTraceId(),
        'apps' => $apps,
    ]);
    return Response::html($html);
}, [], 'apps.showcase');

// ── Public Gateway ────────────────────────────────────────────────────────────
$router->get('/', function (Request $req) use ($app): Response {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $user = $auth->user($req);

    $session->start();
    $csrfSecret = (string)\Nexus\Core\Env::get('APP_KEY', '');
    $csrfToken = '';
    if (strlen($csrfSecret) >= 16 && $session->getId() !== '') {
        try {
            $csrfToken = (new Csrf($csrfSecret))->generate($session->getId());
        } catch (\Throwable) {}
    }

    $view = new View($app->getBasePath() . '/resources/views');
    $html = $view->render('welcome', [
        'user' => $user,
        'currentUser' => $user,
        'appBase' => Request::getAppBase(),
        'csrfToken' => $csrfToken,
    ]);
    return Response::html($html);
}, [], 'home');

// ── Secured Cyber-Noir Telemetry Cockpit (HTML) ──────────────────────────────
$router->get('/nexus/monitor', function (Request $req) use ($app) {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $user = $auth->user($req);

    $session->start();
    $csrfSecret = (string)\Nexus\Core\Env::get('APP_KEY', '');
    $csrfToken = '';
    if (strlen($csrfSecret) >= 16 && $session->getId() !== '') {
        try {
            $csrfToken = (new \Nexus\Security\Csrf($csrfSecret))->generate($session->getId());
        } catch (\Throwable) {}
    }

    $view = new View($app->getBasePath() . '/resources/views');
    $profiler = new \Nexus\Monitor\SystemProfiler();
    $vitals = $profiler->getMetrics();
    $html = $view->render('monitor.dashboard', [
        'vitals' => $vitals,
        'user' => $user,
        'currentUser' => $user,
        'appBase' => Request::getAppBase(),
        'csrfToken' => $csrfToken,
    ]);
    return Response::html($html);
}, [MonitorAccessMiddleware::class], 'nexus.monitor');

// ── 360° Monitor Dashboard Telemetry API ─────────────────────────────────────
$router->group([
    'prefix' => '/api/v1/monitor',
    'middleware' => [MonitorAccessMiddleware::class],
], function (Router $r) use ($app) {
    $handler = function (string $method) use ($app) {
        return function (Request $req) use ($app, $method) {
            /** @var Database $db */
            $db = $app->getContainer()->make(Database::class);
            $controller = new MonitorController($db, $app->getRouter());
            return $controller->$method($req);
        };
    };

    $r->get('/overview', $handler('overview'), [], 'monitor.overview');
    $r->get('/security', $handler('security'), [], 'monitor.security');
    $r->get('/traffic', $handler('traffic'), [], 'monitor.traffic');
    $r->get('/database', $handler('database'), [], 'monitor.database');
    $r->get('/queue', $handler('queue'), [], 'monitor.queue');
    $r->post('/queue/retry', $handler('retryJob'), [], 'monitor.queue_retry');
    $r->get('/scheduler', $handler('scheduler'), [], 'monitor.scheduler');
    $r->get('/cache', $handler('cache'), [], 'monitor.cache');
    $r->delete('/cache', $handler('flushCache'), [], 'monitor.cache_flush');
    $r->get('/audit', $handler('audit'), [], 'monitor.audit');
    $r->get('/routes', $handler('routes'), [], 'monitor.routes');
});

// ── Nexus PM: AI-Agent-Native Project Management System (Sprint 1) ───────────
$getPmProjectController = function () use ($app): \Nexus\Pm\ProjectController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $repo = new \Nexus\Pm\ProjectRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\ProjectController($repo, $auth, $roleMgr, $db, $view, $csrf, $session, $audit);
};

$router->get('/projects', function (Request $req) use ($getPmProjectController) {
    return $getPmProjectController()->page($req);
}, [], 'pm.projects.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmProjectController) {
    $r->get('/projects', function (Request $req) use ($getPmProjectController) {
        return $getPmProjectController()->index($req);
    }, [], 'api.pm.projects.index');

    $r->post('/projects', function (Request $req) use ($getPmProjectController) {
        return $getPmProjectController()->store($req);
    }, [], 'api.pm.projects.store');

    $r->get('/projects/{id}', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->show($req, $id);
    }, [], 'api.pm.projects.show');

    $r->patch('/projects/{id}', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->update($req, $id);
    }, [], 'api.pm.projects.update');

    $r->delete('/projects/{id}', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->destroy($req, $id);
    }, [], 'api.pm.projects.destroy');

    $r->get('/projects/{id}/members', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->members($req, $id);
    }, [], 'api.pm.projects.members.index');

    $r->post('/projects/{id}/members', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->upsertMember($req, $id);
    }, [], 'api.pm.projects.members.upsert');

    $r->delete('/projects/{id}/members/{userId}', function (Request $req, string $id, string $userId) use ($getPmProjectController) {
        return $getPmProjectController()->removeMember($req, $id, $userId);
    }, [], 'api.pm.projects.members.remove');

    $r->get('/directory', function (Request $req) use ($getPmProjectController) {
        return $getPmProjectController()->directory($req);
    }, [], 'api.pm.directory');

    $r->get('/projects/{id}/statuses', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->statuses($req, $id);
    }, [], 'api.pm.projects.statuses.index');

    $r->post('/projects/{id}/statuses', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->createStatus($req, $id);
    }, [], 'api.pm.projects.statuses.create');

    $r->post('/projects/{id}/statuses/reorder', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->reorderStatuses($req, $id);
    }, [], 'api.pm.projects.statuses.reorder');

    $r->patch('/projects/{id}/statuses/{statusId}', function (Request $req, string $id, string $statusId) use ($getPmProjectController) {
        return $getPmProjectController()->updateStatus($req, $id, $statusId);
    }, [], 'api.pm.projects.statuses.update');

    $r->delete('/projects/{id}/statuses/{statusId}', function (Request $req, string $id, string $statusId) use ($getPmProjectController) {
        return $getPmProjectController()->deleteStatus($req, $id, $statusId);
    }, [], 'api.pm.projects.statuses.delete');

    $r->get('/projects/{id}/custom-fields', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->listCustomFields($req, $id);
    }, [], 'api.pm.projects.custom_fields.index');

    $r->post('/projects/{id}/custom-fields', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->saveCustomFields($req, $id);
    }, [], 'api.pm.projects.custom_fields.save');

    $r->get('/projects/{id}/recurring', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->listRecurring($req, $id);
    }, [], 'api.pm.projects.recurring.index');

    $r->post('/projects/{id}/recurring', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->createRecurring($req, $id);
    }, [], 'api.pm.projects.recurring.create');

    $r->delete('/projects/{id}/recurring/{ruleId}', function (Request $req, string $id, string $ruleId) use ($getPmProjectController) {
        return $getPmProjectController()->deleteRecurring($req, $id, $ruleId);
    }, [], 'api.pm.projects.recurring.delete');

    $r->post('/projects/{id}/recurring/run', function (Request $req, string $id) use ($getPmProjectController) {
        return $getPmProjectController()->runRecurring($req, $id);
    }, [], 'api.pm.projects.recurring.run');
});

// ── Nexus PM (Sprint 2): Work Items, Dependencies & Kanban Board ─────────────
$getPmTaskController = function () use ($app): \Nexus\Pm\TaskController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\TaskController($projectRepo, $taskRepo, $auth, $roleMgr, $db, $view, $csrf, $session, $audit);
};

$getPmBulkViewsController = function () use ($app): \Nexus\Pm\BulkAndViewsController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\BulkAndViewsController($projectRepo, $taskRepo, $auth, $roleMgr, $db, $csrf, $session, $audit);
};

$router->get('/projects/issues', function (Request $req) use ($getPmTaskController) {
    return $getPmTaskController()->issuesPage($req);
}, [], 'pm.issues.page');

$router->get('/projects/{projectId}/board', function (Request $req, string $projectId) use ($getPmTaskController) {
    return $getPmTaskController()->boardPage($req, $projectId);
}, [], 'pm.board.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmTaskController, $getPmBulkViewsController) {
    $r->get('/projects/{projectId}/tasks', function (Request $req, string $projectId) use ($getPmTaskController) {
        return $getPmTaskController()->index($req, $projectId);
    }, [], 'api.pm.tasks.index');

    $r->post('/projects/{projectId}/tasks', function (Request $req, string $projectId) use ($getPmTaskController) {
        return $getPmTaskController()->store($req, $projectId);
    }, [], 'api.pm.tasks.store');

    $r->post('/projects/{projectId}/tasks/bulk', function (Request $req, string $projectId) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->bulkUpdateTasks($req, $projectId);
    }, [], 'api.pm.tasks.bulk');

    $r->get('/issues/mine', function (Request $req) use ($getPmTaskController) {
        return $getPmTaskController()->myIssues($req);
    }, [], 'api.pm.issues.mine');

    $r->post('/issues', function (Request $req) use ($getPmTaskController) {
        return $getPmTaskController()->reportIssue($req);
    }, [], 'api.pm.issues.report');

    $r->post('/tasks/{id}/vet', function (Request $req, string $id) use ($getPmTaskController) {
        return $getPmTaskController()->vetTask($req, $id);
    }, [], 'api.pm.tasks.vet');

    $r->get('/tasks/{id}', function (Request $req, string $id) use ($getPmTaskController) {
        return $getPmTaskController()->show($req, $id);
    }, [], 'api.pm.tasks.show');

    $r->patch('/tasks/{id}', function (Request $req, string $id) use ($getPmTaskController) {
        return $getPmTaskController()->update($req, $id);
    }, [], 'api.pm.tasks.update');

    $r->delete('/tasks/{id}', function (Request $req, string $id) use ($getPmTaskController) {
        return $getPmTaskController()->destroy($req, $id);
    }, [], 'api.pm.tasks.destroy');

    $r->post('/tasks/{id}/branch', function (Request $req, string $id) use ($getPmTaskController) {
        return $getPmTaskController()->createBranch($req, $id);
    }, [], 'api.pm.tasks.branch.create');

    $r->post('/tasks/{id}/dependencies', function (Request $req, string $id) use ($getPmTaskController) {
        return $getPmTaskController()->addDependency($req, $id);
    }, [], 'api.pm.tasks.deps.add');

    $r->delete('/tasks/{id}/dependencies/{depId}', function (Request $req, string $id, string $depId) use ($getPmTaskController) {
        return $getPmTaskController()->removeDependency($req, $id, $depId);
    }, [], 'api.pm.tasks.deps.remove');
});

// ── Nexus PM (Sprint 3): AI Agents, Scoped Tokens, Task Leases & Context ─────
$getPmAgentController = function () use ($app): \Nexus\Pm\AgentController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $agentRepo = new \Nexus\Pm\AgentRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\AgentController($projectRepo, $taskRepo, $agentRepo, $auth, $roleMgr, $db, $view, $csrf, $session, $audit);
};

$router->get('/projects/agents', function (Request $req) use ($getPmAgentController) {
    return $getPmAgentController()->page($req);
}, [], 'pm.agents.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmAgentController) {
    $r->get('/agents', function (Request $req) use ($getPmAgentController) {
        return $getPmAgentController()->listAgents($req);
    }, [], 'api.pm.agents.index');

    $r->post('/agents', function (Request $req) use ($getPmAgentController) {
        return $getPmAgentController()->createAgent($req);
    }, [], 'api.pm.agents.create');

    $r->get('/tokens', function (Request $req) use ($getPmAgentController) {
        return $getPmAgentController()->listTokens($req);
    }, [], 'api.pm.tokens.index');

    $r->post('/tokens', function (Request $req) use ($getPmAgentController) {
        return $getPmAgentController()->mintToken($req);
    }, [], 'api.pm.tokens.mint');

    $r->delete('/tokens/{id}', function (Request $req, string $id) use ($getPmAgentController) {
        return $getPmAgentController()->revokeToken($req, $id);
    }, [], 'api.pm.tokens.revoke');

    $r->get('/projects/{projectId}/ready-tasks', function (Request $req, string $projectId) use ($getPmAgentController) {
        return $getPmAgentController()->readyTasks($req, $projectId);
    }, [], 'api.pm.projects.ready_tasks');

    $r->post('/tasks/{id}/claim', function (Request $req, string $id) use ($getPmAgentController) {
        return $getPmAgentController()->claim($req, $id);
    }, [], 'api.pm.tasks.claim');

    $r->post('/tasks/{id}/heartbeat', function (Request $req, string $id) use ($getPmAgentController) {
        return $getPmAgentController()->heartbeat($req, $id);
    }, [], 'api.pm.tasks.heartbeat');

    $r->post('/tasks/{id}/release', function (Request $req, string $id) use ($getPmAgentController) {
        return $getPmAgentController()->release($req, $id);
    }, [], 'api.pm.tasks.release');

    $r->get('/tasks/{id}/context', function (Request $req, string $id) use ($getPmAgentController) {
        return $getPmAgentController()->context($req, $id);
    }, [], 'api.pm.tasks.context');

    $r->get('/tasks/{id}/handoffs', function (Request $req, string $id) use ($getPmAgentController) {
        return $getPmAgentController()->listHandoffs($req, $id);
    }, [], 'api.pm.tasks.handoffs.index');

    $r->post('/tasks/{id}/handoffs', function (Request $req, string $id) use ($getPmAgentController) {
        return $getPmAgentController()->addHandoff($req, $id);
    }, [], 'api.pm.tasks.handoffs.add');
});

// ── Nexus PM (Sprint 4): Sprints, Backlog, Burndown, Milestones & Roadmap ────
$getPmSprintController = function () use ($app): \Nexus\Pm\SprintController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $sprintRepo = new \Nexus\Pm\SprintRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\SprintController($projectRepo, $taskRepo, $sprintRepo, $auth, $roleMgr, $db, $view, $csrf, $session, $audit);
};

$router->get('/projects/{projectId}/backlog', function (Request $req, string $projectId) use ($getPmSprintController) {
    return $getPmSprintController()->backlogPage($req, $projectId);
}, [], 'pm.backlog.page');

$router->get('/projects/{projectId}/roadmap', function (Request $req, string $projectId) use ($getPmSprintController) {
    return $getPmSprintController()->roadmapPage($req, $projectId);
}, [], 'pm.roadmap.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmSprintController) {
    $r->get('/projects/{projectId}/sprints', function (Request $req, string $projectId) use ($getPmSprintController) {
        return $getPmSprintController()->listSprints($req, $projectId);
    }, [], 'api.pm.sprints.index');

    $r->post('/projects/{projectId}/sprints', function (Request $req, string $projectId) use ($getPmSprintController) {
        return $getPmSprintController()->createSprint($req, $projectId);
    }, [], 'api.pm.sprints.create');

    $r->patch('/sprints/{id}', function (Request $req, string $id) use ($getPmSprintController) {
        return $getPmSprintController()->updateSprint($req, $id);
    }, [], 'api.pm.sprints.update');

    $r->delete('/sprints/{id}', function (Request $req, string $id) use ($getPmSprintController) {
        return $getPmSprintController()->deleteSprint($req, $id);
    }, [], 'api.pm.sprints.delete');

    $r->post('/sprints/{id}/start', function (Request $req, string $id) use ($getPmSprintController) {
        return $getPmSprintController()->startSprint($req, $id);
    }, [], 'api.pm.sprints.start');

    $r->post('/sprints/{id}/complete', function (Request $req, string $id) use ($getPmSprintController) {
        return $getPmSprintController()->completeSprint($req, $id);
    }, [], 'api.pm.sprints.complete');

    $r->get('/sprints/{id}/burndown', function (Request $req, string $id) use ($getPmSprintController) {
        return $getPmSprintController()->burndown($req, $id);
    }, [], 'api.pm.sprints.burndown');

    $r->get('/projects/{projectId}/backlog', function (Request $req, string $projectId) use ($getPmSprintController) {
        return $getPmSprintController()->backlog($req, $projectId);
    }, [], 'api.pm.projects.backlog');

    $r->get('/projects/{projectId}/milestones', function (Request $req, string $projectId) use ($getPmSprintController) {
        return $getPmSprintController()->listMilestones($req, $projectId);
    }, [], 'api.pm.milestones.index');

    $r->post('/projects/{projectId}/milestones', function (Request $req, string $projectId) use ($getPmSprintController) {
        return $getPmSprintController()->createMilestone($req, $projectId);
    }, [], 'api.pm.milestones.create');

    $r->patch('/milestones/{id}', function (Request $req, string $id) use ($getPmSprintController) {
        return $getPmSprintController()->updateMilestone($req, $id);
    }, [], 'api.pm.milestones.update');

    $r->delete('/milestones/{id}', function (Request $req, string $id) use ($getPmSprintController) {
        return $getPmSprintController()->deleteMilestone($req, $id);
    }, [], 'api.pm.milestones.delete');

    $r->get('/projects/{projectId}/roadmap', function (Request $req, string $projectId) use ($getPmSprintController) {
        return $getPmSprintController()->roadmap($req, $projectId);
    }, [], 'api.pm.projects.roadmap');
});

// ── Nexus PM (Sprint 5): Collaboration, Comments, Attachments & Notifications ─
$getPmCollabController = function () use ($app): \Nexus\Pm\CollaborationController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $collabRepo = new \Nexus\Pm\CollaborationRepository($db);
    $agentRepo = new \Nexus\Pm\AgentRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\CollaborationController($projectRepo, $taskRepo, $collabRepo, $agentRepo, $auth, $roleMgr, $csrf, $session, $audit);
};

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmCollabController) {
    $r->get('/tasks/{id}/comments', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->listComments($req, $id);
    }, [], 'api.pm.comments.index');

    $r->post('/tasks/{id}/comments', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->postComment($req, $id);
    }, [], 'api.pm.comments.store');

    $r->patch('/comments/{id}', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->updateComment($req, $id);
    }, [], 'api.pm.comments.update');

    $r->delete('/comments/{id}', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->deleteComment($req, $id);
    }, [], 'api.pm.comments.delete');

    $r->get('/tasks/{id}/watchers', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->listWatchers($req, $id);
    }, [], 'api.pm.tasks.watchers.index');

    $r->post('/tasks/{id}/watchers', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->addWatcher($req, $id);
    }, [], 'api.pm.tasks.watchers.add');

    $r->delete('/tasks/{id}/watchers/{userId}', function (Request $req, string $id, string $userId) use ($getPmCollabController) {
        return $getPmCollabController()->removeWatcher($req, $id, $userId);
    }, [], 'api.pm.tasks.watchers.remove');

    $r->get('/tasks/{id}/attachments', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->listAttachments($req, $id);
    }, [], 'api.pm.attachments.index');

    $r->post('/tasks/{id}/attachments', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->uploadAttachment($req, $id);
    }, [], 'api.pm.attachments.upload');

    $r->get('/attachments/{id}', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->downloadAttachment($req, $id);
    }, [], 'api.pm.attachments.download');

    $r->delete('/attachments/{id}', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->deleteAttachment($req, $id);
    }, [], 'api.pm.attachments.delete');

    $r->get('/tasks/{id}/activity', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->taskActivity($req, $id);
    }, [], 'api.pm.tasks.activity');

    $r->get('/projects/{projectId}/activity', function (Request $req, string $projectId) use ($getPmCollabController) {
        return $getPmCollabController()->projectActivity($req, $projectId);
    }, [], 'api.pm.projects.activity');

    $r->get('/notifications', function (Request $req) use ($getPmCollabController) {
        return $getPmCollabController()->listNotifications($req);
    }, [], 'api.pm.notifications.index');

    $r->post('/notifications/read-all', function (Request $req) use ($getPmCollabController) {
        return $getPmCollabController()->markAllNotificationsRead($req);
    }, [], 'api.pm.notifications.read_all');

    $r->post('/notifications/{id}/read', function (Request $req, string $id) use ($getPmCollabController) {
        return $getPmCollabController()->markNotificationRead($req, $id);
    }, [], 'api.pm.notifications.read');
});

// ── Nexus PM (Sprint 6): Native MCP Server, Outbound Webhooks & Automations ──
$getPmMcpController = function () use ($app): \Nexus\Pm\Mcp\McpServerController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $agentRepo = new \Nexus\Pm\AgentRepository($db);
    $collabRepo = new \Nexus\Pm\CollaborationRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\Mcp\McpServerController($projectRepo, $taskRepo, $agentRepo, $collabRepo, $auth, $roleMgr, $db, $audit);
};

$getPmAutomationController = function () use ($app): \Nexus\Pm\AutomationController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $autoRepo = new \Nexus\Pm\AutomationRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\AutomationController($projectRepo, $autoRepo, $auth, $roleMgr, $view, $csrf, $session, $audit);
};

$router->get('/projects/{projectId}/automations', function (Request $req, string $projectId) use ($getPmAutomationController) {
    return $getPmAutomationController()->page($req, $projectId);
}, [], 'pm.automations.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmMcpController, $getPmAutomationController) {
    $r->post('/mcp', function (Request $req) use ($getPmMcpController) {
        return $getPmMcpController()->handle($req);
    }, [], 'api.pm.mcp');

    $r->get('/webhooks', function (Request $req) use ($getPmAutomationController) {
        return $getPmAutomationController()->listWebhooks($req);
    }, [], 'api.pm.webhooks.index');

    $r->post('/webhooks', function (Request $req) use ($getPmAutomationController) {
        return $getPmAutomationController()->createWebhook($req);
    }, [], 'api.pm.webhooks.create');

    $r->delete('/webhooks/{id}', function (Request $req, string $id) use ($getPmAutomationController) {
        return $getPmAutomationController()->deleteWebhook($req, $id);
    }, [], 'api.pm.webhooks.delete');

    $r->post('/webhooks/{id}/ping', function (Request $req, string $id) use ($getPmAutomationController) {
        return $getPmAutomationController()->pingWebhook($req, $id);
    }, [], 'api.pm.webhooks.ping');

    $r->get('/webhooks/{id}/deliveries', function (Request $req, string $id) use ($getPmAutomationController) {
        return $getPmAutomationController()->listDeliveries($req, $id);
    }, [], 'api.pm.webhooks.deliveries');

    $r->get('/projects/{projectId}/automations', function (Request $req, string $projectId) use ($getPmAutomationController) {
        return $getPmAutomationController()->listRules($req, $projectId);
    }, [], 'api.pm.automations.index');

    $r->post('/projects/{projectId}/automations', function (Request $req, string $projectId) use ($getPmAutomationController) {
        return $getPmAutomationController()->createRule($req, $projectId);
    }, [], 'api.pm.automations.create');

    $r->patch('/automations/{id}', function (Request $req, string $id) use ($getPmAutomationController) {
        return $getPmAutomationController()->updateRule($req, $id);
    }, [], 'api.pm.automations.update');

    $r->delete('/automations/{id}', function (Request $req, string $id) use ($getPmAutomationController) {
        return $getPmAutomationController()->deleteRule($req, $id);
    }, [], 'api.pm.automations.delete');

    $r->get('/projects/{projectId}/automations/runs', function (Request $req, string $projectId) use ($getPmAutomationController) {
        return $getPmAutomationController()->listRuns($req, $projectId);
    }, [], 'api.pm.automations.runs');
});

// ── Nexus PM (Sprint 7): HITL Approvals, Time & AI Cost Ledger ───────────────
$getPmGovController = function () use ($app): \Nexus\Pm\GovernanceController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $govRepo = new \Nexus\Pm\GovernanceRepository($db);
    $collabRepo = new \Nexus\Pm\CollaborationRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\GovernanceController($projectRepo, $taskRepo, $govRepo, $collabRepo, $auth, $roleMgr, $view, $csrf, $session, $audit);
};

$router->get('/projects/{projectId}/approvals', function (Request $req, string $projectId) use ($getPmGovController) {
    return $getPmGovController()->page($req, $projectId);
}, [], 'pm.approvals.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmGovController) {
    $r->get('/projects/{projectId}/approvals', function (Request $req, string $projectId) use ($getPmGovController) {
        return $getPmGovController()->listApprovals($req, $projectId);
    }, [], 'api.pm.approvals.index');

    $r->post('/projects/{projectId}/approvals', function (Request $req, string $projectId) use ($getPmGovController) {
        return $getPmGovController()->requestApproval($req, $projectId);
    }, [], 'api.pm.approvals.request');

    $r->post('/approvals/{id}/approve', function (Request $req, string $id) use ($getPmGovController) {
        return $getPmGovController()->approve($req, $id);
    }, [], 'api.pm.approvals.approve');

    $r->post('/approvals/{id}/reject', function (Request $req, string $id) use ($getPmGovController) {
        return $getPmGovController()->reject($req, $id);
    }, [], 'api.pm.approvals.reject');

    $r->get('/tasks/{id}/time-entries', function (Request $req, string $id) use ($getPmGovController) {
        return $getPmGovController()->listTimeEntries($req, $id);
    }, [], 'api.pm.time_entries.index');

    $r->post('/tasks/{id}/time-entries', function (Request $req, string $id) use ($getPmGovController) {
        return $getPmGovController()->logTimeEntry($req, $id);
    }, [], 'api.pm.time_entries.store');

    $r->patch('/time-entries/{id}', function (Request $req, string $id) use ($getPmGovController) {
        return $getPmGovController()->updateTimeEntry($req, $id);
    }, [], 'api.pm.time_entries.update');

    $r->delete('/time-entries/{id}', function (Request $req, string $id) use ($getPmGovController) {
        return $getPmGovController()->deleteTimeEntry($req, $id);
    }, [], 'api.pm.time_entries.delete');

    $r->get('/tasks/{id}/agent-usage', function (Request $req, string $id) use ($getPmGovController) {
        return $getPmGovController()->listAgentUsage($req, $id);
    }, [], 'api.pm.agent_usage.index');

    $r->post('/tasks/{id}/agent-usage', function (Request $req, string $id) use ($getPmGovController) {
        return $getPmGovController()->logAgentUsage($req, $id);
    }, [], 'api.pm.agent_usage.store');

    $r->get('/projects/{projectId}/ledger', function (Request $req, string $projectId) use ($getPmGovController) {
        return $getPmGovController()->projectLedger($req, $projectId);
    }, [], 'api.pm.projects.ledger');
});

// ── Nexus PM (Sprint 8): Executive Dashboard, Templates & Portability ────────
$getPmExecController = function () use ($app): \Nexus\Pm\ExecutiveController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $govRepo = new \Nexus\Pm\GovernanceRepository($db);
    $vtRepo = new \Nexus\Pm\ViewsAndTemplatesRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\ExecutiveController($projectRepo, $taskRepo, $govRepo, $vtRepo, $auth, $roleMgr, $view, $csrf, $session, $audit);
};

$router->get('/projects/dashboard', function (Request $req) use ($getPmExecController) {
    return $getPmExecController()->dashboardPage($req);
}, [], 'pm.dashboard.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmExecController) {
    $r->get('/analytics/overview', function (Request $req) use ($getPmExecController) {
        return $getPmExecController()->analyticsOverview($req);
    }, [], 'api.pm.analytics.overview');

    $r->get('/saved-views', function (Request $req) use ($getPmExecController) {
        return $getPmExecController()->listSavedViews($req);
    }, [], 'api.pm.saved_views.index');

    $r->post('/saved-views', function (Request $req) use ($getPmExecController) {
        return $getPmExecController()->createSavedView($req);
    }, [], 'api.pm.saved_views.create');

    $r->delete('/saved-views/{id}', function (Request $req, string $id) use ($getPmExecController) {
        return $getPmExecController()->deleteSavedView($req, $id);
    }, [], 'api.pm.saved_views.delete');

    $r->get('/templates', function (Request $req) use ($getPmExecController) {
        return $getPmExecController()->listTemplates($req);
    }, [], 'api.pm.templates.index');

    $r->post('/templates/{id}/instantiate', function (Request $req, string $id) use ($getPmExecController) {
        return $getPmExecController()->instantiateTemplate($req, $id);
    }, [], 'api.pm.templates.instantiate');

    $r->get('/projects/{projectId}/export', function (Request $req, string $projectId) use ($getPmExecController) {
        return $getPmExecController()->exportProject($req, $projectId);
    }, [], 'api.pm.projects.export');

    $r->post('/projects/{projectId}/import', function (Request $req, string $projectId) use ($getPmExecController) {
        return $getPmExecController()->importProject($req, $projectId);
    }, [], 'api.pm.projects.import');
});


// ── Nexus PM: ProjectManager.com Parity (Gantt, Workload, Timesheets & Portfolio) ──
$getPmPlanningController = function () use ($app): \Nexus\Pm\PlanningController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $govRepo = new \Nexus\Pm\GovernanceRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\PlanningController($projectRepo, $taskRepo, $govRepo, $auth, $roleMgr, $db, $view, $csrf, $session, $audit);
};

$router->get('/projects/portfolio', function (Request $req) use ($getPmPlanningController) {
    return $getPmPlanningController()->portfolioPage($req);
}, [], 'pm.portfolio.page');

$router->get('/projects/{projectId}/workload', function (Request $req, string $projectId) use ($getPmPlanningController) {
    return $getPmPlanningController()->workloadPage($req, $projectId);
}, [], 'pm.workload.page');

$router->get('/projects/{projectId}/timesheets', function (Request $req, string $projectId) use ($getPmPlanningController) {
    return $getPmPlanningController()->timesheetsPage($req, $projectId);
}, [], 'pm.timesheets.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmPlanningController) {
    $r->get('/projects/{projectId}/gantt', function (Request $req, string $projectId) use ($getPmPlanningController) {
        return $getPmPlanningController()->ganttData($req, $projectId);
    }, [], 'api.pm.projects.gantt');

    $r->post('/projects/{projectId}/gantt/baseline', function (Request $req, string $projectId) use ($getPmPlanningController) {
        return $getPmPlanningController()->captureBaseline($req, $projectId);
    }, [], 'api.pm.projects.gantt.baseline');

    $r->get('/projects/{projectId}/workload', function (Request $req, string $projectId) use ($getPmPlanningController) {
        return $getPmPlanningController()->workloadApi($req, $projectId);
    }, [], 'api.pm.projects.workload');

    $r->get('/projects/{projectId}/timesheets', function (Request $req, string $projectId) use ($getPmPlanningController) {
        return $getPmPlanningController()->timesheetApi($req, $projectId);
    }, [], 'api.pm.projects.timesheets');

    $r->post('/projects/{projectId}/timesheets/log', function (Request $req, string $projectId) use ($getPmPlanningController) {
        return $getPmPlanningController()->logTimesheetEntry($req, $projectId);
    }, [], 'api.pm.projects.timesheets.log');

    $r->get('/portfolio', function (Request $req) use ($getPmPlanningController) {
        return $getPmPlanningController()->portfolioApi($req);
    }, [], 'api.pm.portfolio.overview');

    $r->get('/portfolio/report', function (Request $req) use ($getPmPlanningController) {
        return $getPmPlanningController()->portfolioReport($req);
    }, [], 'api.pm.portfolio.report');
});

// ── Nexus PM: Pillar 1 (Agent Mission Control & 1-Click Agent Briefs) ────────
$getPmMissionController = function () use ($app): \Nexus\Pm\AgentMissionController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $agentRepo = new \Nexus\Pm\AgentRepository($db);
    $govRepo = new \Nexus\Pm\GovernanceRepository($db);
    $collabRepo = new \Nexus\Pm\CollaborationRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\AgentMissionController(
        $projectRepo, $taskRepo, $agentRepo, $govRepo, $auth, $roleMgr, $db, $view, $csrf, $session, $audit, $collabRepo, $app->getBasePath() . '/storage/cache'
    );
};

$router->get('/projects/{projectId}/mission-control', function (Request $req, string $projectId) use ($getPmMissionController) {
    return $getPmMissionController()->missionControlPage($req, $projectId);
}, [], 'pm.mission_control.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmMissionController) {
    $r->get('/projects/{projectId}/mission-control', function (Request $req, string $projectId) use ($getPmMissionController) {
        return $getPmMissionController()->missionControlData($req, $projectId);
    }, [], 'api.pm.mission_control.data');

    $r->post('/projects/{projectId}/mission-control/leases/{taskId}/revoke', function (Request $req, string $projectId, string $taskId) use ($getPmMissionController) {
        return $getPmMissionController()->revokeLease($req, $projectId, $taskId);
    }, [], 'api.pm.mission_control.revoke_lease');

    $r->post('/projects/{projectId}/tasks/{taskId}/lease/revoke', function (Request $req, string $projectId, string $taskId) use ($getPmMissionController) {
        return $getPmMissionController()->revokeLease($req, $projectId, $taskId);
    }, [], 'api.pm.tasks.lease.revoke');

    $r->post('/projects/{projectId}/mission-control/approvals/{approvalId}/decide', function (Request $req, string $projectId, string $approvalId) use ($getPmMissionController) {
        return $getPmMissionController()->decideApproval($req, $projectId, $approvalId);
    }, [], 'api.pm.mission_control.decide_approval');

    $r->post('/projects/{projectId}/approvals/{approvalId}/decide', function (Request $req, string $projectId, string $approvalId) use ($getPmMissionController) {
        return $getPmMissionController()->decideApproval($req, $projectId, $approvalId);
    }, [], 'api.pm.approvals.decide');

    $r->get('/projects/{projectId}/tasks/{taskId}/agent-brief', function (Request $req, string $projectId, string $taskId) use ($getPmMissionController) {
        return $getPmMissionController()->taskAgentBrief($req, $projectId, $taskId);
    }, [], 'api.pm.tasks.agent_brief');
});

// ── Nexus PM: Pillar 2 (Power UX — Search, Bulk, Saved Views, Drag Reschedule) ──
$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmBulkViewsController) {
    $r->get('/search', function (Request $req) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->globalSearch($req);
    }, [], 'api.pm.search');

    $r->get('/projects/{projectId}/views', function (Request $req, string $projectId) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->listSavedViews($req, $projectId);
    }, [], 'api.pm.projects.views.index');

    $r->post('/projects/{projectId}/views', function (Request $req, string $projectId) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->createSavedView($req, $projectId);
    }, [], 'api.pm.projects.views.create');

    $r->delete('/projects/{projectId}/views/{viewId}', function (Request $req, string $projectId, string $viewId) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->deleteSavedView($req, $projectId, $viewId);
    }, [], 'api.pm.projects.views.delete');

    $r->get('/projects/{projectId}/saved-views', function (Request $req, string $projectId) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->listSavedViews($req, $projectId);
    }, [], 'api.pm.projects.saved_views.index');

    $r->post('/projects/{projectId}/saved-views', function (Request $req, string $projectId) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->createSavedView($req, $projectId);
    }, [], 'api.pm.projects.saved_views.create');

    $r->delete('/projects/{projectId}/saved-views/{viewId}', function (Request $req, string $projectId, string $viewId) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->deleteSavedView($req, $projectId, $viewId);
    }, [], 'api.pm.projects.saved_views.delete');

    $r->post('/projects/{projectId}/gantt/reschedule', function (Request $req, string $projectId) use ($getPmBulkViewsController) {
        return $getPmBulkViewsController()->rescheduleTask($req, $projectId);
    }, [], 'api.pm.projects.gantt.reschedule');
});

// ── Nexus PM: Pillar 3 (Portfolio Analytics, Unit Economics & Automations) ──
$getPmPortfolioIntelController = function () use ($app): \Nexus\Pm\PortfolioIntelController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $govRepo = new \Nexus\Pm\GovernanceRepository($db);
    $sprintRepo = new \Nexus\Pm\SprintRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\PortfolioIntelController($projectRepo, $taskRepo, $govRepo, $sprintRepo, $auth, $roleMgr, $db, $csrf, $session, $audit);
};

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmPortfolioIntelController) {
    $r->get('/portfolio/analytics', function (Request $req) use ($getPmPortfolioIntelController) {
        return $getPmPortfolioIntelController()->analyticsData($req);
    }, [], 'api.pm.portfolio.analytics');

    $r->get('/portfolio/projects/{projectId}/automations', function (Request $req, string $projectId) use ($getPmPortfolioIntelController) {
        return $getPmPortfolioIntelController()->listAutomations($req, $projectId);
    }, [], 'api.pm.portfolio.automations.list');

    $r->post('/portfolio/projects/{projectId}/automations', function (Request $req, string $projectId) use ($getPmPortfolioIntelController) {
        return $getPmPortfolioIntelController()->createAutomation($req, $projectId);
    }, [], 'api.pm.portfolio.automations.create');

    $r->patch('/portfolio/projects/{projectId}/automations/{ruleId}/toggle', function (Request $req, string $projectId, string $ruleId) use ($getPmPortfolioIntelController) {
        return $getPmPortfolioIntelController()->toggleAutomation($req, $projectId, $ruleId);
    }, [], 'api.pm.portfolio.automations.toggle');

    $r->delete('/portfolio/projects/{projectId}/automations/{ruleId}', function (Request $req, string $projectId, string $ruleId) use ($getPmPortfolioIntelController) {
        return $getPmPortfolioIntelController()->deleteAutomation($req, $projectId, $ruleId);
    }, [], 'api.pm.portfolio.automations.delete');
});

// ── Nexus PM: Pillar 4 (External Share Links, Notifications & Weekly Digest) ──
$getPmShareNotifyController = function () use ($app): \Nexus\Pm\ShareAndNotifyController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $govRepo = new \Nexus\Pm\GovernanceRepository($db);
    $sprintRepo = new \Nexus\Pm\SprintRepository($db);
    $shareService = new \Nexus\Pm\ShareAndNotifyService($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\ShareAndNotifyController($projectRepo, $taskRepo, $govRepo, $sprintRepo, $shareService, $auth, $roleMgr, $db, $view, $csrf, $session, $audit);
};

$router->get('/projects/shared/{token}', function (Request $req, string $token) use ($getPmShareNotifyController) {
    return $getPmShareNotifyController()->publicSharedView($req, $token);
}, [], 'pm.shared.view');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmShareNotifyController) {
    $r->get('/projects/{projectId}/shares', function (Request $req, string $projectId) use ($getPmShareNotifyController) {
        return $getPmShareNotifyController()->listShares($req, $projectId);
    }, [], 'api.pm.projects.shares.index');

    $r->post('/projects/{projectId}/shares', function (Request $req, string $projectId) use ($getPmShareNotifyController) {
        return $getPmShareNotifyController()->createShare($req, $projectId);
    }, [], 'api.pm.projects.shares.create');

    $r->delete('/projects/{projectId}/shares/{shareId}', function (Request $req, string $projectId, string $shareId) use ($getPmShareNotifyController) {
        return $getPmShareNotifyController()->revokeShare($req, $projectId, $shareId);
    }, [], 'api.pm.projects.shares.revoke');

    $r->post('/notifications/read', function (Request $req) use ($getPmShareNotifyController) {
        return $getPmShareNotifyController()->markNotificationsRead($req);
    }, [], 'api.pm.notifications.mark_read');

    $r->get('/portfolio/digest', function (Request $req) use ($getPmShareNotifyController) {
        return $getPmShareNotifyController()->weeklyDigest($req);
    }, [], 'api.pm.portfolio.digest');
});

// ── Nexus PM: Executive & Operational Reporting Studio ───────────────────────
$getPmReportController = function () use ($app): \Nexus\Pm\ReportController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $govRepo = new \Nexus\Pm\GovernanceRepository($db);
    $audit = new \Nexus\Events\AuditLogger($db);

    return new \Nexus\Pm\ReportController($projectRepo, $taskRepo, $govRepo, $auth, $roleMgr, $db, $view, $csrf, $session, $audit);
};

$router->get('/projects/reports', function (Request $req) use ($getPmReportController) {
    return $getPmReportController()->page($req);
}, [], 'pm.reports.page');

$router->group(['prefix' => '/api/v1/pm'], function (Router $r) use ($getPmReportController) {
    $r->get('/reports/generate', function (Request $req) use ($getPmReportController) {
        return $getPmReportController()->generate($req);
    }, [], 'api.pm.reports.generate');

    $r->get('/reports/export', function (Request $req) use ($getPmReportController) {
        return $getPmReportController()->export($req);
    }, [], 'api.pm.reports.export');
});

// ── Dreambox Nexus Git Front End (Multi-Provider Connections & Mirrors) ──────
$getGitController = function () use ($app): \Nexus\Git\GitController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $audit = new \Nexus\Events\AuditLogger($db);
    $store = new \Nexus\Git\GitRepositoryStore($db, null, $audit);
    $mirror = new \Nexus\Git\GitMirrorService($app->getBasePath() . '/storage/app/private/git_mirrors');
    $providers = new \Nexus\Git\Providers\ProviderRegistry(
        new \Nexus\Git\Providers\GitHubProvider(),
        new \Nexus\Git\Providers\GenericGitProvider($mirror)
    );

    return new \Nexus\Git\GitController($store, $mirror, $providers, $auth, $roleMgr, $view, $csrf, $session, $audit);
};

$router->get('/git', function (Request $req) use ($getGitController) {
    return $getGitController()->index($req);
}, [], 'git.index');

$router->group(['prefix' => '/api/v1/git'], function (Router $r) use ($getGitController) {
    // Connections
    $r->get('/connections', function (Request $req) use ($getGitController) {
        return $getGitController()->listConnections($req);
    }, [], 'api.git.connections.index');

    $r->post('/connections', function (Request $req) use ($getGitController) {
        return $getGitController()->createConnection($req);
    }, [], 'api.git.connections.create');

    $r->put('/connections/{id}', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->updateConnection($req, $id);
    }, [], 'api.git.connections.update');

    $r->delete('/connections/{id}', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->deleteConnection($req, $id);
    }, [], 'api.git.connections.delete');

    $r->post('/connections/{id}/verify', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->verifyConnection($req, $id);
    }, [], 'api.git.connections.verify');

    $r->get('/connections/{id}/remote-repos', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->listRemoteRepos($req, $id);
    }, [], 'api.git.connections.remote_repos');

    // Repositories & Mirror Inspector
    $r->get('/repositories', function (Request $req) use ($getGitController) {
        return $getGitController()->listRepositories($req);
    }, [], 'api.git.repositories.index');

    $r->post('/repositories', function (Request $req) use ($getGitController) {
        return $getGitController()->createRepository($req);
    }, [], 'api.git.repositories.create');

    $r->put('/repositories/reorder', function (Request $req) use ($getGitController) {
        return $getGitController()->reorderRepositories($req);
    }, [], 'api.git.repositories.reorder');

    $r->delete('/repositories/{id}', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->deleteRepository($req, $id);
    }, [], 'api.git.repositories.delete');

    $r->post('/repositories/{id}/sync', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->syncRepository($req, $id);
    }, [], 'api.git.repositories.sync');

    $r->get('/repositories/{id}/refs', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->listRefs($req, $id);
    }, [], 'api.git.repositories.refs');

    $r->get('/repositories/{id}/commits', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->listCommits($req, $id);
    }, [], 'api.git.repositories.commits');

    $r->get('/repositories/{id}/tree', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->getTree($req, $id);
    }, [], 'api.git.repositories.tree');

    $r->get('/repositories/{id}/blob', function (Request $req, string $id) use ($getGitController) {
        return $getGitController()->getBlob($req, $id);
    }, [], 'api.git.repositories.blob');

    $r->get('/repositories/{id}/commits/{sha}/diff', function (Request $req, string $id, string $sha) use ($getGitController) {
        return $getGitController()->getCommitDiff($req, $id, $sha);
    }, [], 'api.git.repositories.commit_diff');
});


// ── Dreambox Nexus Asset Manager (Unified Vault, Telemetry, ACLs & One-Time Shares) ──
$getAssetController = function () use ($app): \Nexus\Assets\AssetController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $view = new View($app->getBasePath() . '/resources/views');
    $csrf = new Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));
    $audit = new \Nexus\Events\AuditLogger($db);

    $privateRoot = $app->getBasePath() . '/storage/app/private';
    $repo = new \Nexus\Assets\AssetRepository($db, $privateRoot . '/assets');
    $extRegistry = new \Nexus\Assets\Providers\ExternalStorageRegistry();
    $storage = new \Nexus\Assets\AssetStorageService($privateRoot, null, $repo, $extRegistry);
    $perms = new \Nexus\Assets\AssetPermissionService($repo, $roleMgr);
    $shares = new \Nexus\Assets\AssetShareService($repo, $privateRoot . '/assets');
    $telemetry = new \Nexus\Assets\AssetDiskTelemetryService($repo, $storage);
    $pmSync = new \Nexus\Assets\AssetPmSyncService($repo, $storage);

    return new \Nexus\Assets\AssetController(
        $repo,
        $storage,
        $perms,
        $shares,
        $telemetry,
        $pmSync,
        $auth,
        $roleMgr,
        $view,
        $csrf,
        $session,
        $audit,
        $extRegistry
    );
};

$router->get('/assets', function (Request $req) use ($getAssetController) {
    return $getAssetController()->index($req);
}, [], 'assets.index');

$router->get('/s/{token}', function (Request $req, string $token) use ($getAssetController) {
    return $getAssetController()->shareLanding($req, $token);
}, [], 'assets.share.landing');

$router->group(['prefix' => '/api/v1/assets'], function (Router $r) use ($getAssetController) {
    // Telemetry & Vaults (registered before /{id})
    $r->get('/telemetry', function (Request $req) use ($getAssetController) {
        return $getAssetController()->getTelemetry($req);
    }, [], 'api.assets.telemetry');

    $r->get('/vaults', function (Request $req) use ($getAssetController) {
        return $getAssetController()->listVaults($req);
    }, [], 'api.assets.vaults.index');

    $r->post('/vaults', function (Request $req) use ($getAssetController) {
        return $getAssetController()->createVault($req);
    }, [], 'api.assets.vaults.create');

    $r->patch('/vaults/{id}/mount', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->mountVaultStorage($req, $id);
    }, [], 'api.assets.vaults.mount');

    // External Storage Provider Connections (AWS S3, Google Drive, Azure Blob, WebDAV, SFTP)
    $r->get('/connections', function (Request $req) use ($getAssetController) {
        return $getAssetController()->listConnections($req);
    }, [], 'api.assets.connections.index');

    $r->post('/connections', function (Request $req) use ($getAssetController) {
        return $getAssetController()->createConnection($req);
    }, [], 'api.assets.connections.create');

    $r->put('/connections/{id}', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->updateConnection($req, $id);
    }, [], 'api.assets.connections.update');

    $r->delete('/connections/{id}', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->deleteConnection($req, $id);
    }, [], 'api.assets.connections.delete');

    $r->post('/connections/{id}/verify', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->verifyConnection($req, $id);
    }, [], 'api.assets.connections.verify');

    $r->get('/connections/{id}/browse', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->browseConnection($req, $id);
    }, [], 'api.assets.connections.browse');

    $r->post('/connections/{id}/import', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->importFromConnection($req, $id);
    }, [], 'api.assets.connections.import');

    $r->post('/sync-pm', function (Request $req) use ($getAssetController) {
        return $getAssetController()->syncPmAttachments($req);
    }, [], 'api.assets.sync_pm');

    $r->get('/logs', function (Request $req) use ($getAssetController) {
        return $getAssetController()->listGlobalLogs($req);
    }, [], 'api.assets.logs.global');

    // Public Share Inspection & Atomic Redemption
    $r->get('/share/{token}', function (Request $req, string $token) use ($getAssetController) {
        return $getAssetController()->inspectPublicShare($req, $token);
    }, [], 'api.assets.share.inspect');

    $r->post('/share/{token}/redeem', function (Request $req, string $token) use ($getAssetController) {
        return $getAssetController()->redeemPublicShare($req, $token);
    }, [], 'api.assets.share.redeem');

    // Unified Asset Catalog
    $r->get('', function (Request $req) use ($getAssetController) {
        return $getAssetController()->listAssets($req);
    }, [], 'api.assets.index');

    $r->post('', function (Request $req) use ($getAssetController) {
        return $getAssetController()->uploadAsset($req);
    }, [], 'api.assets.upload');

    // Individual Asset Operations
    $r->get('/{id}', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->getAsset($req, $id);
    }, [], 'api.assets.show');

    $r->patch('/{id}', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->updateAsset($req, $id);
    }, [], 'api.assets.update');

    $r->delete('/{id}', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->shredAsset($req, $id);
    }, [], 'api.assets.shred');

    $r->get('/{id}/download', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->downloadAsset($req, $id);
    }, [], 'api.assets.download');

    $r->post('/{id}/verify', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->verifyAsset($req, $id);
    }, [], 'api.assets.verify');

    $r->post('/{id}/mirror', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->mirrorAsset($req, $id);
    }, [], 'api.assets.mirror');

    // Granular ACL Permissions
    $r->get('/{id}/permissions', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->listPermissions($req, $id);
    }, [], 'api.assets.permissions.index');

    $r->post('/{id}/permissions', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->grantPermission($req, $id);
    }, [], 'api.assets.permissions.grant');

    $r->delete('/{id}/permissions/{permId}', function (Request $req, string $id, string $permId) use ($getAssetController) {
        return $getAssetController()->revokePermission($req, $id, $permId);
    }, [], 'api.assets.permissions.revoke');

    // One-Time & Expiring Share Links
    $r->get('/{id}/shares', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->listShares($req, $id);
    }, [], 'api.assets.shares.index');

    $r->post('/{id}/shares', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->createShare($req, $id);
    }, [], 'api.assets.shares.create');

    $r->delete('/{id}/shares/{shareId}', function (Request $req, string $id, string $shareId) use ($getAssetController) {
        return $getAssetController()->revokeShare($req, $id, $shareId);
    }, [], 'api.assets.shares.revoke');

    // Per-Asset Audit Timeline
    $r->get('/{id}/logs', function (Request $req, string $id) use ($getAssetController) {
        return $getAssetController()->listAssetLogs($req, $id);
    }, [], 'api.assets.logs.asset');
});

// ── Contribution Activity Heatmap API (NEXUS-52) ─────────────────────────────
$getHeatmapController = function () use ($app): \Nexus\Analytics\ContributionHeatmapController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $audit = new \Nexus\Events\AuditLogger($db);
    $crypto = null;
    try {
        $crypto = \Nexus\Git\GitRepositoryStore::createDefaultCrypto();
    } catch (\Throwable) {
        $crypto = null;
    }
    $gitStore = $crypto !== null ? new \Nexus\Git\GitRepositoryStore($db, $crypto, $audit) : null;
    $gitMirror = new \Nexus\Git\GitMirrorService();
    $projectRepo = new \Nexus\Pm\ProjectRepository($db);
    $taskRepo = new \Nexus\Pm\TaskRepository($db);
    $collabRepo = new \Nexus\Pm\CollaborationRepository($db);
    $govRepo = new \Nexus\Pm\GovernanceRepository($db);
    $cache = new \Nexus\Cache\Cache($db);

    $service = new \Nexus\Analytics\ContributionHeatmapService(
        $gitStore,
        $gitMirror,
        $projectRepo,
        $taskRepo,
        $collabRepo,
        $govRepo,
        $cache
    );

    return new \Nexus\Analytics\ContributionHeatmapController($service, $auth, $roleMgr);
};

$router->get('/api/v1/portfolio/activity/heatmap', function (Request $req) use ($getHeatmapController) {
    return $getHeatmapController()->portfolioHeatmap($req);
}, [], 'api.portfolio.activity.heatmap');

$router->get('/api/v1/git/activity/heatmap', function (Request $req) use ($getHeatmapController) {
    return $getHeatmapController()->gitHeatmap($req);
}, [], 'api.git.activity.heatmap');

$router->get('/api/v1/pm/analytics/heatmap', function (Request $req) use ($getHeatmapController) {
    return $getHeatmapController()->pmHeatmap($req);
}, [], 'api.pm.analytics.heatmap');

$router->get('/api/v1/account/activity/heatmap', function (Request $req) use ($getHeatmapController) {
    return $getHeatmapController()->accountHeatmap($req);
}, [], 'api.account.activity.heatmap');

// ── DBPanel Tier 0 Baseline & Auth/Context API (DBPANEL-7, DBPANEL-9) ────────
$getPanelController = function () use ($app): \Nexus\Panel\PanelController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $checker = new \Nexus\Panel\PanelEnvironmentChecker($basePath, $panelDb, $panelConfig);
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $vault = new \Nexus\Panel\SecretsVault($panelDb, null, $audit);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();
    $mfa = new \Nexus\Auth\Mfa();
    $view = new \Nexus\View\View($basePath . '/resources/views');
    $domainRepo = new \Nexus\Panel\DomainRepository($panelDb);
    $vhostRepo = new \Nexus\Panel\VhostRepository($panelDb);
    $sslRepo = new \Nexus\Panel\SslCertificateRepository($panelDb);
    $cfDnsRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsRepository($panelDb);
    $cfTunnelRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelRepository($panelDb);
    $cfTokenVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
    $appRepo = new \Nexus\Panel\Runtime\AppRuntimeRepository($panelDb);
    $scalingRepo = new \Nexus\Panel\Edge\Cloudflare\ScalingPolicyRepository($panelDb);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $gitDeploySvc = new \Nexus\Panel\DevTools\GitDeployService($panelDb, $vault, $audit);
    $stagingSvc = new \Nexus\Panel\DevTools\StagingService($panelDb, $broker, $audit);
    $cronSvc = new \Nexus\Panel\DevTools\CronService($panelDb, $audit);
    $dbManager = new \Nexus\Panel\Databases\DatabaseManager($panelDb, $audit);
    $sftpSvc = new \Nexus\Panel\Files\SftpAccountService($panelDb, $audit);
    $mailSvc = new \Nexus\Panel\Mail\MailStackService($panelDb, $vault, $broker, $cfDnsRepo, $audit);
    $tenantRepo = new \Nexus\Panel\TenantRepository($panelDb);
    $tenantsBaseDir = (string)($panelConfig['tenants_base_dir'] ?? \Nexus\Panel\Broker\TenantActionHandler::TENANTS_BASE_DIR);
    $metricsReader = new \Nexus\Panel\Telemetry\MetricsReader($tenantRepo, $cfTunnelRepo, $appRepo, '/proc', '/sys/fs/cgroup', $tenantsBaseDir);
    $logViewer = new \Nexus\Panel\Telemetry\ScopedLogViewer('/var/log/nginx', $tenantsBaseDir);
    $securitySvc = new \Nexus\Panel\Security\SecurityCenterService($panelDb, $broker, $audit);
    $backupEngine = new \Nexus\Panel\Backups\BackupEngine($panelDb, $vault, $audit, $dbManager, $vhostRepo, $cfDnsRepo, $mailSvc, $tenantsBaseDir);
    $migrationEngine = new \Nexus\Panel\Migration\MigrationEngine($panelDb, $audit, $broker, $domainRepo, $tenantsBaseDir);
    $inventorySvc = new \Nexus\Panel\Discovery\HostInventoryService($panelDb, $db, $broker, $domainRepo, $dbManager);

    return new \Nexus\Panel\PanelController(
        $auth,
        $roleMgr,
        $panelDb,
        $checker,
        $panelConfig,
        $csrf,
        $session,
        $contextMgr,
        $jwtService,
        $audit,
        $vault,
        $mfa,
        $view,
        $domainRepo,
        $vhostRepo,
        $sslRepo,
        $cfDnsRepo,
        $cfTunnelRepo,
        $cfTokenVault,
        $appRepo,
        $scalingRepo,
        $gitDeploySvc,
        $stagingSvc,
        $cronSvc,
        $dbManager,
        $sftpSvc,
        $mailSvc,
        $metricsReader,
        $logViewer,
        $securitySvc,
        $backupEngine,
        $migrationEngine,
        $inventorySvc
    );
};

$router->get('/panel', function (Request $req) use ($getPanelController) {
    return $getPanelController()->index($req);
}, [], 'panel.index');

$router->get('/api/v1/panel/search', function (Request $req) use ($getPanelController) {
    return $getPanelController()->search($req);
}, [], 'api.panel.search');

$router->get('/api/v1/panel/health', function (Request $req) use ($getPanelController) {
    return $getPanelController()->health($req);
}, [], 'api.panel.health');

$router->post('/api/v1/panel/auth/jwt', function (Request $req) use ($getPanelController) {
    return $getPanelController()->issueJwt($req);
}, [], 'api.panel.auth.jwt');

$router->get('/api/v1/panel/contexts', function (Request $req) use ($getPanelController) {
    return $getPanelController()->listContexts($req);
}, [], 'api.panel.contexts.index');

$router->post('/api/v1/panel/contexts/switch', function (Request $req) use ($getPanelController) {
    return $getPanelController()->switchContext($req);
}, [], 'api.panel.contexts.switch');

$router->post('/api/v1/panel/contexts/grant', function (Request $req) use ($getPanelController) {
    return $getPanelController()->grantContext($req);
}, [], 'api.panel.contexts.grant');

$router->get('/api/v1/panel/audit', function (Request $req) use ($getPanelController) {
    return $getPanelController()->listAudit($req);
}, [], 'api.panel.audit.index');

$router->get('/api/v1/panel/secrets', function (Request $req) use ($getPanelController) {
    return $getPanelController()->listSecrets($req);
}, [], 'api.panel.secrets.index');

$router->post('/api/v1/panel/secrets', function (Request $req) use ($getPanelController) {
    return $getPanelController()->storeSecret($req);
}, [], 'api.panel.secrets.store');

// ── DBPanel Tenant Provisioning & Quota API (DBPANEL-12) ─────────────────────
$getTenantController = function () use ($app): \Nexus\Panel\TenantController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $repo = new \Nexus\Panel\TenantRepository($panelDb);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\TenantController($auth, $repo, $contextMgr, $broker, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/tenants', function (Request $req) use ($getTenantController) {
    return $getTenantController()->index($req);
}, [], 'api.panel.tenants.index');

$router->post('/api/v1/panel/tenants', function (Request $req) use ($getTenantController) {
    return $getTenantController()->store($req);
}, [], 'api.panel.tenants.store');

$router->patch('/api/v1/panel/tenants/{id}/quota', function (Request $req, string $id) use ($getTenantController) {
    return $getTenantController()->updateQuota($req, $id);
}, [], 'api.panel.tenants.quota');

// ── DBPanel Declarative Vhost & Atomic Reload API (DBPANEL-13) ───────────────
$getVhostController = function () use ($app): \Nexus\Panel\VhostController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $repo = new \Nexus\Panel\VhostRepository($panelDb);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\VhostController($auth, $repo, $contextMgr, $broker, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/vhosts', function (Request $req) use ($getVhostController) {
    return $getVhostController()->index($req);
}, [], 'api.panel.vhosts.index');

$router->post('/api/v1/panel/vhosts/preview', function (Request $req) use ($getVhostController) {
    return $getVhostController()->preview($req);
}, [], 'api.panel.vhosts.preview');

$router->post('/api/v1/panel/vhosts', function (Request $req) use ($getVhostController) {
    return $getVhostController()->apply($req);
}, [], 'api.panel.vhosts.apply');

// ── DBPanel Domains & AutoSSL / Manual SSL API (DBPANEL-14) ──────────────────
$getDomainSslController = function () use ($app): \Nexus\Panel\DomainSslController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $domainRepo = new \Nexus\Panel\DomainRepository($panelDb);
    $sslRepo = new \Nexus\Panel\SslCertificateRepository($panelDb);
    $vhostRepo = new \Nexus\Panel\VhostRepository($panelDb);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\DomainSslController(
        $auth,
        $domainRepo,
        $sslRepo,
        $vhostRepo,
        $contextMgr,
        $broker,
        $audit,
        $jwtService,
        $csrf,
        $session
    );
};

$router->get('/api/v1/panel/domains/dns-check', function (Request $req) use ($getDomainSslController) {
    return $getDomainSslController()->dnsCheck($req);
}, [], 'api.panel.domains.dns_check');

$router->get('/api/v1/panel/domains', function (Request $req) use ($getDomainSslController) {
    return $getDomainSslController()->listDomains($req);
}, [], 'api.panel.domains.index');

$router->post('/api/v1/panel/domains', function (Request $req) use ($getDomainSslController) {
    return $getDomainSslController()->saveDomain($req);
}, [], 'api.panel.domains.store');

$router->delete('/api/v1/panel/domains/{id}', function (Request $req, string $id) use ($getDomainSslController) {
    return $getDomainSslController()->deleteDomain($req, $id);
}, [], 'api.panel.domains.delete');

$router->get('/api/v1/panel/ssl', function (Request $req) use ($getDomainSslController) {
    return $getDomainSslController()->listSsl($req);
}, [], 'api.panel.ssl.index');

$router->post('/api/v1/panel/ssl/issue', function (Request $req) use ($getDomainSslController) {
    return $getDomainSslController()->issueSsl($req);
}, [], 'api.panel.ssl.issue');

// ── DBPanel Cloudflare v4 Scoped Bearer Token Vault API (DBPANEL-15) ─────────
$getCloudflareTokenController = function () use ($app): \Nexus\Panel\Edge\Cloudflare\CloudflareTokenController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $vault = new \Nexus\Panel\SecretsVault($panelDb, null, $audit);
    $cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenController(
        $auth,
        $cfVault,
        $contextMgr,
        $audit,
        $jwtService,
        $csrf,
        $session
    );
};

$router->get('/api/v1/edge/cloudflare/tokens', function (Request $req) use ($getCloudflareTokenController) {
    return $getCloudflareTokenController()->index($req);
}, [], 'api.edge.cloudflare.tokens.index');

$router->post('/api/v1/edge/cloudflare/tokens', function (Request $req) use ($getCloudflareTokenController) {
    return $getCloudflareTokenController()->store($req);
}, [], 'api.edge.cloudflare.tokens.store');

$router->post('/api/v1/edge/cloudflare/tokens/{id}/verify', function (Request $req, string $id) use ($getCloudflareTokenController) {
    return $getCloudflareTokenController()->verify($req, $id);
}, [], 'api.edge.cloudflare.tokens.verify');

$router->post('/api/v1/edge/cloudflare/tokens/{id}/rotate', function (Request $req, string $id) use ($getCloudflareTokenController) {
    return $getCloudflareTokenController()->rotate($req, $id);
}, [], 'api.edge.cloudflare.tokens.rotate');

$router->delete('/api/v1/edge/cloudflare/tokens/{id}', function (Request $req, string $id) use ($getCloudflareTokenController) {
    return $getCloudflareTokenController()->revoke($req, $id);
}, [], 'api.edge.cloudflare.tokens.revoke');

// ── DBPanel Cloudflare Tunnel Provisioning & Routing API (DBPANEL-16) ────────
$getCloudflareTunnelController = function () use ($app): \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $vault = new \Nexus\Panel\SecretsVault($panelDb, null, $audit);
    $cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
    $tunnelRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelRepository($panelDb);
    $tunnelSvc = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelService($cfVault, $tunnelRepo, $audit);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelController(
        $auth,
        $tunnelSvc,
        $tunnelRepo,
        $contextMgr,
        $jwtService,
        $csrf,
        $session
    );
};

$router->get('/api/v1/edge/cloudflare/tunnels', function (Request $req) use ($getCloudflareTunnelController) {
    return $getCloudflareTunnelController()->index($req);
}, [], 'api.edge.cloudflare.tunnels.index');

$router->post('/api/v1/edge/cloudflare/tunnels', function (Request $req) use ($getCloudflareTunnelController) {
    return $getCloudflareTunnelController()->store($req);
}, [], 'api.edge.cloudflare.tunnels.store');

$router->get('/api/v1/edge/cloudflare/tunnels/preflight', function (Request $req) use ($getCloudflareTunnelController) {
    return $getCloudflareTunnelController()->preflight($req);
}, [], 'api.edge.cloudflare.tunnels.preflight');

$router->get('/api/v1/edge/cloudflare/tunnels/{id}', function (Request $req, string $id) use ($getCloudflareTunnelController) {
    return $getCloudflareTunnelController()->show($req, $id);
}, [], 'api.edge.cloudflare.tunnels.show');

$router->put('/api/v1/edge/cloudflare/tunnels/{id}/routes', function (Request $req, string $id) use ($getCloudflareTunnelController) {
    return $getCloudflareTunnelController()->updateRoutes($req, $id);
}, [], 'api.edge.cloudflare.tunnels.routes');

$router->delete('/api/v1/edge/cloudflare/tunnels/{id}', function (Request $req, string $id) use ($getCloudflareTunnelController) {
    return $getCloudflareTunnelController()->destroy($req, $id);
}, [], 'api.edge.cloudflare.tunnels.delete');

// ── DBPanel Cloudflare Idempotent DNS Sync & DDNS API (DBPANEL-17) ───────────
$getCloudflareDnsController = function () use ($app): \Nexus\Panel\Edge\Cloudflare\CloudflareDnsController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $vault = new \Nexus\Panel\SecretsVault($panelDb, null, $audit);
    $cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
    $dnsRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsRepository($panelDb);
    $dnsSvc = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsService($cfVault, $dnsRepo, $audit);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsController(
        $auth,
        $dnsSvc,
        $dnsRepo,
        $contextMgr,
        $jwtService,
        $csrf,
        $session
    );
};

$router->get('/api/v1/edge/cloudflare/dns/records', function (Request $req) use ($getCloudflareDnsController) {
    return $getCloudflareDnsController()->index($req);
}, [], 'api.edge.cloudflare.dns.records');

$router->post('/api/v1/edge/cloudflare/dns/sync', function (Request $req) use ($getCloudflareDnsController) {
    return $getCloudflareDnsController()->sync($req);
}, [], 'api.edge.cloudflare.dns.sync');

$router->post('/api/v1/edge/cloudflare/dns/ddns', function (Request $req) use ($getCloudflareDnsController) {
    return $getCloudflareDnsController()->ddns($req);
}, [], 'api.edge.cloudflare.dns.ddns');

// ── DBPanel Tier 1 User-Space App Runtime & Multi-PHP API (DBPANEL-18) ───────
$getAppRuntimeController = function () use ($app): \Nexus\Panel\Runtime\AppRuntimeController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $appRepo = new \Nexus\Panel\Runtime\AppRuntimeRepository($panelDb);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Runtime\AppRuntimeController(
        $auth,
        $appRepo,
        $contextMgr,
        $audit,
        $jwtService,
        $csrf,
        $session
    );
};

$router->get('/api/v1/panel/apps', function (Request $req) use ($getAppRuntimeController) {
    return $getAppRuntimeController()->index($req);
}, [], 'api.panel.apps.index');

$router->post('/api/v1/panel/apps', function (Request $req) use ($getAppRuntimeController) {
    return $getAppRuntimeController()->store($req);
}, [], 'api.panel.apps.store');

$router->patch('/api/v1/panel/apps/{id}/php-ini', function (Request $req, string $id) use ($getAppRuntimeController) {
    return $getAppRuntimeController()->updatePhpIni($req, $id);
}, [], 'api.panel.apps.php_ini');

$router->post('/api/v1/panel/apps/{id}/action', function (Request $req, string $id) use ($getAppRuntimeController) {
    return $getAppRuntimeController()->lifecycleAction($req, $id);
}, [], 'api.panel.apps.action');

$router->delete('/api/v1/panel/apps/{id}', function (Request $req, string $id) use ($getAppRuntimeController) {
    return $getAppRuntimeController()->destroy($req, $id);
}, [], 'api.panel.apps.delete');

// ── DBPanel Horizontal Auto-Scaling & Cloudflare LB Pool API (DBPANEL-19) ────
$getPoolScalerController = function () use ($app): \Nexus\Panel\Edge\Cloudflare\PoolScalerController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $vault = new \Nexus\Panel\SecretsVault($panelDb, null, $audit);
    $cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
    $scalingRepo = new \Nexus\Panel\Edge\Cloudflare\ScalingPolicyRepository($panelDb);
    $scaler = new \Nexus\Panel\Edge\Cloudflare\PoolScaler($cfVault, $scalingRepo, $audit);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Edge\Cloudflare\PoolScalerController(
        $auth,
        $scaler,
        $scalingRepo,
        $contextMgr,
        $jwtService,
        $csrf,
        $session
    );
};

$router->get('/api/v1/edge/cloudflare/pools', function (Request $req) use ($getPoolScalerController) {
    return $getPoolScalerController()->index($req);
}, [], 'api.edge.cloudflare.pools.index');

$router->post('/api/v1/edge/cloudflare/pools/policies', function (Request $req) use ($getPoolScalerController) {
    return $getPoolScalerController()->savePolicy($req);
}, [], 'api.edge.cloudflare.pools.policies');

$router->post('/api/v1/edge/cloudflare/pools/scale', function (Request $req) use ($getPoolScalerController) {
    return $getPoolScalerController()->scale($req);
}, [], 'api.edge.cloudflare.pools.scale');

// ── DBPanel Git Deploys, Staging & Cron Manager API (DBPANEL-20) ─────────────
$getDevToolsController = function () use ($app): \Nexus\Panel\DevTools\DevToolsController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $vault = new \Nexus\Panel\SecretsVault($panelDb, null, $audit);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $gitSvc = new \Nexus\Panel\DevTools\GitDeployService($panelDb, $vault, $audit);
    $stagingSvc = new \Nexus\Panel\DevTools\StagingService($panelDb, $broker, $audit);
    $cronSvc = new \Nexus\Panel\DevTools\CronService($panelDb, $audit);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\DevTools\DevToolsController(
        $auth,
        $gitSvc,
        $stagingSvc,
        $cronSvc,
        $contextMgr,
        $jwtService,
        $csrf,
        $session
    );
};

$router->get('/api/v1/panel/devtools', function (Request $req) use ($getDevToolsController) {
    return $getDevToolsController()->index($req);
}, [], 'api.panel.devtools.index');

$router->post('/api/v1/panel/devtools/git', function (Request $req) use ($getDevToolsController) {
    return $getDevToolsController()->saveGit($req);
}, [], 'api.panel.devtools.git.save');

$router->post('/api/v1/panel/devtools/git/{id}/deploy', function (Request $req, string $id) use ($getDevToolsController) {
    return $getDevToolsController()->deployGit($req, $id);
}, [], 'api.panel.devtools.git.deploy');

$router->post('/api/v1/panel/devtools/git/{id}/rollback', function (Request $req, string $id) use ($getDevToolsController) {
    return $getDevToolsController()->rollbackGit($req, $id);
}, [], 'api.panel.devtools.git.rollback');

$router->post('/api/v1/panel/devtools/git/{id}/webhook', function (Request $req, string $id) use ($getDevToolsController) {
    return $getDevToolsController()->webhook($req, $id);
}, [], 'api.panel.devtools.git.webhook');

$router->post('/api/v1/panel/devtools/staging', function (Request $req) use ($getDevToolsController) {
    return $getDevToolsController()->createStaging($req);
}, [], 'api.panel.devtools.staging.create');

$router->post('/api/v1/panel/devtools/staging/{id}/promote', function (Request $req, string $id) use ($getDevToolsController) {
    return $getDevToolsController()->promoteStaging($req, $id);
}, [], 'api.panel.devtools.staging.promote');

$router->post('/api/v1/panel/devtools/cron', function (Request $req) use ($getDevToolsController) {
    return $getDevToolsController()->saveCron($req);
}, [], 'api.panel.devtools.cron.save');

$router->delete('/api/v1/panel/devtools/cron/{id}', function (Request $req, string $id) use ($getDevToolsController) {
    return $getDevToolsController()->deleteCron($req, $id);
}, [], 'api.panel.devtools.cron.delete');

// ── DBPanel Database Management Suite API (DBPANEL-21) ───────────────────────
$getDatabaseController = function () use ($app): \Nexus\Panel\Databases\DatabaseController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $mgr = new \Nexus\Panel\Databases\DatabaseManager($panelDb, $audit);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Databases\DatabaseController($auth, $mgr, $contextMgr, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/databases', function (Request $req) use ($getDatabaseController) {
    return $getDatabaseController()->index($req);
}, [], 'api.panel.databases.index');

$router->post('/api/v1/panel/databases', function (Request $req) use ($getDatabaseController) {
    return $getDatabaseController()->store($req);
}, [], 'api.panel.databases.store');

$router->patch('/api/v1/panel/databases/{id}/allowlist', function (Request $req, string $id) use ($getDatabaseController) {
    return $getDatabaseController()->updateAllowlist($req, $id);
}, [], 'api.panel.databases.allowlist');

$router->post('/api/v1/panel/databases/{id}/rotate-password', function (Request $req, string $id) use ($getDatabaseController) {
    return $getDatabaseController()->rotatePassword($req, $id);
}, [], 'api.panel.databases.rotate_password');

$router->post('/api/v1/panel/databases/{id}/dump', function (Request $req, string $id) use ($getDatabaseController) {
    return $getDatabaseController()->dump($req, $id);
}, [], 'api.panel.databases.dump');

$router->post('/api/v1/panel/databases/{id}/restore', function (Request $req, string $id) use ($getDatabaseController) {
    return $getDatabaseController()->restore($req, $id);
}, [], 'api.panel.databases.restore');

$router->delete('/api/v1/panel/databases/{id}', function (Request $req, string $id) use ($getDatabaseController) {
    return $getDatabaseController()->destroy($req, $id);
}, [], 'api.panel.databases.delete');

// ── DBPanel Scoped File Manager, Trash, Disk Usage & SFTP API (DBPANEL-22) ───
$getFileManagerController = function () use ($app): \Nexus\Panel\Files\FileManagerController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $tenantsBaseDir = (string)($panelConfig['tenants_base_dir'] ?? \Nexus\Panel\Broker\TenantActionHandler::TENANTS_BASE_DIR);
    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $tenantRepo = new \Nexus\Panel\TenantRepository($panelDb);
    $fm = new \Nexus\Panel\Files\ScopedFileManager($tenantsBaseDir, $tenantRepo, $audit);
    $sftp = new \Nexus\Panel\Files\SftpAccountService($panelDb, $audit, null, $tenantsBaseDir);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Files\FileManagerController($auth, $fm, $sftp, $contextMgr, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/files', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->listFiles($req);
}, [], 'api.panel.files.index');

$router->get('/api/v1/panel/files/read', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->readFile($req);
}, [], 'api.panel.files.read');

$router->post('/api/v1/panel/files/write', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->writeFile($req);
}, [], 'api.panel.files.write');

$router->post('/api/v1/panel/files/rename', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->renamePath($req);
}, [], 'api.panel.files.rename');

$router->post('/api/v1/panel/files/chmod', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->chmodPath($req);
}, [], 'api.panel.files.chmod');

$router->get('/api/v1/panel/files/trash', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->listTrash($req);
}, [], 'api.panel.files.trash.index');

$router->post('/api/v1/panel/files/trash', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->moveToTrash($req);
}, [], 'api.panel.files.trash.move');

$router->post('/api/v1/panel/files/trash/restore', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->restoreTrash($req);
}, [], 'api.panel.files.trash.restore');

$router->post('/api/v1/panel/files/trash/empty', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->emptyTrash($req);
}, [], 'api.panel.files.trash.empty');

$router->get('/api/v1/panel/files/disk-usage', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->diskUsage($req);
}, [], 'api.panel.files.disk_usage');

$router->get('/api/v1/panel/sftp', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->listSftp($req);
}, [], 'api.panel.sftp.index');

$router->post('/api/v1/panel/sftp', function (Request $req) use ($getFileManagerController) {
    return $getFileManagerController()->createSftp($req);
}, [], 'api.panel.sftp.create');

$router->patch('/api/v1/panel/sftp/{id}', function (Request $req, string $id) use ($getFileManagerController) {
    return $getFileManagerController()->updateSftpStatus($req, $id);
}, [], 'api.panel.sftp.status');

$router->post('/api/v1/panel/sftp/{id}/rotate', function (Request $req, string $id) use ($getFileManagerController) {
    return $getFileManagerController()->rotateSftp($req, $id);
}, [], 'api.panel.sftp.rotate');

$router->delete('/api/v1/panel/sftp/{id}', function (Request $req, string $id) use ($getFileManagerController) {
    return $getFileManagerController()->deleteSftp($req, $id);
}, [], 'api.panel.sftp.delete');

// ── DBPanel Tier 2 Mail Stack API (DBPANEL-23) ───────────────────────────────
$getMailController = function () use ($app): \Nexus\Panel\Mail\MailController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $vault = new \Nexus\Panel\SecretsVault($panelDb, null, $audit);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $cfDnsRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsRepository($panelDb);
    $mailSvc = new \Nexus\Panel\Mail\MailStackService($panelDb, $vault, $broker, $cfDnsRepo, $audit);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Mail\MailController($auth, $mailSvc, $contextMgr, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/mail', function (Request $req) use ($getMailController) {
    return $getMailController()->index($req);
}, [], 'api.panel.mail.index');

$router->post('/api/v1/panel/mail/mailboxes', function (Request $req) use ($getMailController) {
    return $getMailController()->createMailbox($req);
}, [], 'api.panel.mail.mailboxes.create');

$router->patch('/api/v1/panel/mail/mailboxes/{id}', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->updateMailbox($req, $id);
}, [], 'api.panel.mail.mailboxes.update');

$router->delete('/api/v1/panel/mail/mailboxes/{id}', function (Request $req, string $id) use ($getMailController) {
    return $getMailController()->deleteMailbox($req, $id);
}, [], 'api.panel.mail.mailboxes.delete');

$router->put('/api/v1/panel/mail/domains/{domain}/policy', function (Request $req, string $domain) use ($getMailController) {
    return $getMailController()->saveDomainPolicy($req, $domain);
}, [], 'api.panel.mail.domains.policy');

$router->post('/api/v1/panel/mail/domains/{domain}/dns-plan', function (Request $req, string $domain) use ($getMailController) {
    return $getMailController()->generateDnsPlan($req, $domain);
}, [], 'api.panel.mail.domains.dns_plan');

$router->get('/api/v1/panel/mail/domains/{domain}/dns-verify', function (Request $req, string $domain) use ($getMailController) {
    return $getMailController()->verifyDns($req, $domain);
}, [], 'api.panel.mail.domains.dns_verify');

// ── DBPanel Tier 0 Telemetry & Scoped Log Viewer API (DBPANEL-24) ────────────
$getTelemetryController = function () use ($app): \Nexus\Panel\Telemetry\TelemetryController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $tenantsBaseDir = (string)($panelConfig['tenants_base_dir'] ?? \Nexus\Panel\Broker\TenantActionHandler::TENANTS_BASE_DIR);
    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $tenantRepo = new \Nexus\Panel\TenantRepository($panelDb);
    $tunnelRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelRepository($panelDb);
    $appRepo = new \Nexus\Panel\Runtime\AppRuntimeRepository($panelDb);
    $metrics = new \Nexus\Panel\Telemetry\MetricsReader($tenantRepo, $tunnelRepo, $appRepo, '/proc', '/sys/fs/cgroup', $tenantsBaseDir);
    $logs = new \Nexus\Panel\Telemetry\ScopedLogViewer('/var/log/nginx', $tenantsBaseDir);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Telemetry\TelemetryController($auth, $metrics, $logs, $contextMgr, $jwtService, $session);
};

$router->get('/api/v1/panel/telemetry/metrics', function (Request $req) use ($getTelemetryController) {
    return $getTelemetryController()->metrics($req);
}, [], 'api.panel.telemetry.metrics');

$router->get('/api/v1/panel/telemetry/logs', function (Request $req) use ($getTelemetryController) {
    return $getTelemetryController()->logs($req);
}, [], 'api.panel.telemetry.logs');

$router->get('/api/v1/panel/telemetry/sources', function (Request $req) use ($getTelemetryController) {
    return $getTelemetryController()->sources($req);
}, [], 'api.panel.telemetry.sources');

// ── DBPanel Security Center & Admin-Only Host Controls (DBPANEL-25) ──────────
$getSecurityController = function () use ($app): \Nexus\Panel\Security\SecurityController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $secSvc = new \Nexus\Panel\Security\SecurityCenterService($panelDb, $broker, $audit);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Security\SecurityController($auth, $secSvc, $contextMgr, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/security', function (Request $req) use ($getSecurityController) {
    return $getSecurityController()->index($req);
}, [], 'api.panel.security.index');

$router->put('/api/v1/panel/security/domains/{domain}/rules', function (Request $req, string $domain) use ($getSecurityController) {
    return $getSecurityController()->saveDomainRules($req, $domain);
}, [], 'api.panel.security.domain_rules');

$router->post('/api/v1/panel/security/ssh-keys', function (Request $req) use ($getSecurityController) {
    return $getSecurityController()->addSshKey($req);
}, [], 'api.panel.security.ssh_keys.add');

$router->delete('/api/v1/panel/security/ssh-keys/{id}', function (Request $req, string $id) use ($getSecurityController) {
    return $getSecurityController()->revokeSshKey($req, $id);
}, [], 'api.panel.security.ssh_keys.revoke');

$router->post('/api/v1/panel/security/fail2ban', function (Request $req) use ($getSecurityController) {
    return $getSecurityController()->fail2ban($req);
}, [], 'api.panel.security.fail2ban');

$router->post('/api/v1/panel/security/host/firewall', function (Request $req) use ($getSecurityController) {
    return $getSecurityController()->hostFirewall($req);
}, [], 'api.panel.security.host.firewall');

$router->post('/api/v1/panel/security/host/sysctl', function (Request $req) use ($getSecurityController) {
    return $getSecurityController()->hostSysctl($req);
}, [], 'api.panel.security.host.sysctl');

$router->post('/api/v1/panel/security/host/packages', function (Request $req) use ($getSecurityController) {
    return $getSecurityController()->hostPackages($req);
}, [], 'api.panel.security.host.packages');

// ── DBPanel Incremental Backup & Guided Restore Engine (DBPANEL-26) ──────────
$getBackupController = function () use ($app): \Nexus\Panel\Backups\BackupController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $tenantsBaseDir = (string)($panelConfig['tenants_base_dir'] ?? \Nexus\Panel\Broker\TenantActionHandler::TENANTS_BASE_DIR);
    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $vault = new \Nexus\Panel\SecretsVault($panelDb, null, $audit);
    $dbManager = new \Nexus\Panel\Databases\DatabaseManager($panelDb, $audit);
    $vhostRepo = new \Nexus\Panel\VhostRepository($panelDb);
    $cfDnsRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsRepository($panelDb);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $mailSvc = new \Nexus\Panel\Mail\MailStackService($panelDb, $vault, $broker, $cfDnsRepo, $audit);
    $engine = new \Nexus\Panel\Backups\BackupEngine($panelDb, $vault, $audit, $dbManager, $vhostRepo, $cfDnsRepo, $mailSvc, $tenantsBaseDir);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Backups\BackupController($auth, $engine, $contextMgr, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/backups', function (Request $req) use ($getBackupController) {
    return $getBackupController()->index($req);
}, [], 'api.panel.backups.index');

$router->post('/api/v1/panel/backups', function (Request $req) use ($getBackupController) {
    return $getBackupController()->create($req);
}, [], 'api.panel.backups.create');

$router->post('/api/v1/panel/backups/targets', function (Request $req) use ($getBackupController) {
    return $getBackupController()->saveTarget($req);
}, [], 'api.panel.backups.targets');

$router->post('/api/v1/panel/backups/schedules', function (Request $req) use ($getBackupController) {
    return $getBackupController()->saveSchedule($req);
}, [], 'api.panel.backups.schedules');

$router->post('/api/v1/panel/backups/{id}/verify', function (Request $req, string $id) use ($getBackupController) {
    return $getBackupController()->verify($req, $id);
}, [], 'api.panel.backups.verify');

$router->post('/api/v1/panel/backups/{id}/restore', function (Request $req, string $id) use ($getBackupController) {
    return $getBackupController()->restore($req, $id);
}, [], 'api.panel.backups.restore');

// ── DBPanel cPanel / DirectAdmin / Plesk Migration Importer (DBPANEL-27) ─────
$getMigrationController = function () use ($app): \Nexus\Panel\Migration\MigrationController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $tenantsBaseDir = (string)($panelConfig['tenants_base_dir'] ?? \Nexus\Panel\Broker\TenantActionHandler::TENANTS_BASE_DIR);
    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $domainRepo = new \Nexus\Panel\DomainRepository($panelDb);
    $engine = new \Nexus\Panel\Migration\MigrationEngine($panelDb, $audit, $broker, $domainRepo, $tenantsBaseDir);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Migration\MigrationController($auth, $engine, $contextMgr, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/migrations', function (Request $req) use ($getMigrationController) {
    return $getMigrationController()->index($req);
}, [], 'api.panel.migrations.index');

$router->post('/api/v1/panel/migrations/analyze', function (Request $req) use ($getMigrationController) {
    return $getMigrationController()->analyze($req);
}, [], 'api.panel.migrations.analyze');

$router->post('/api/v1/panel/migrations/{id}/execute', function (Request $req, string $id) use ($getMigrationController) {
    return $getMigrationController()->execute($req, $id);
}, [], 'api.panel.migrations.execute');

// ── DBPanel Live Host Inventory Discovery API (DBPANEL-30) ───────────────────
$getDiscoveryController = function () use ($app): \Nexus\Panel\Discovery\DiscoveryController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $domainRepo = new \Nexus\Panel\DomainRepository($panelDb);
    $dbManager = new \Nexus\Panel\Databases\DatabaseManager($panelDb, $audit);
    $inventorySvc = new \Nexus\Panel\Discovery\HostInventoryService($panelDb, $db, $broker, $domainRepo, $dbManager);
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();

    return new \Nexus\Panel\Discovery\DiscoveryController($auth, $inventorySvc, $contextMgr, $jwtService, $session);
};

$router->get('/api/v1/panel/discovery', function (Request $req) use ($getDiscoveryController) {
    return $getDiscoveryController()->index($req);
}, [], 'api.panel.discovery.index');

// ── DBPanel v2 Phase 2: WHM Server Manager API (DBPANEL-35, Admin-Only) ──────
$getServerManagerController = function () use ($app): \Nexus\Panel\Server\ServerManagerController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    return new \Nexus\Panel\Server\ServerManagerController($auth, $contextMgr, $broker, $jwtService, $csrf, $session);
};

$router->get('/api/v1/panel/server/overview', function (Request $req) use ($getServerManagerController) {
    return $getServerManagerController()->overview($req);
}, [], 'api.panel.server.overview');

$router->post('/api/v1/panel/server/services/{unit}/control', function (Request $req, string $unit) use ($getServerManagerController) {
    return $getServerManagerController()->controlService($req, $unit);
}, [], 'api.panel.server.services.control');

$router->get('/api/v1/panel/server/services/{unit}/logs', function (Request $req, string $unit) use ($getServerManagerController) {
    return $getServerManagerController()->serviceLogs($req, $unit);
}, [], 'api.panel.server.services.logs');

$router->post('/api/v1/panel/server/timezone', function (Request $req) use ($getServerManagerController) {
    return $getServerManagerController()->setTimezone($req);
}, [], 'api.panel.server.timezone');

$router->post('/api/v1/panel/server/firewall', function (Request $req) use ($getServerManagerController) {
    return $getServerManagerController()->firewallRule($req);
}, [], 'api.panel.server.firewall');

$router->post('/api/v1/panel/server/cron', function (Request $req) use ($getServerManagerController) {
    return $getServerManagerController()->saveCron($req);
}, [], 'api.panel.server.cron.save');

$router->delete('/api/v1/panel/server/cron/{slug}', function (Request $req, string $slug) use ($getServerManagerController) {
    return $getServerManagerController()->deleteCron($req, $slug);
}, [], 'api.panel.server.cron.delete');

// ── DBPanel v2 Phase 3: PHP Tuning, Systemd Apps & MongoDB/Engine Suite (DBPANEL-36) ──
$getServerAppsDbController = function () use ($app): \Nexus\Panel\Server\ServerAppsDbController {
    /** @var Database $db */
    $db = $app->getContainer()->make(Database::class);
    $session = new \Nexus\Security\Session($db);
    $hasher = new \Nexus\Crypto\Hasher();
    $auth = new \Nexus\Auth\Auth($session, $hasher, $db);

    $basePath = $app->getBasePath();
    $panelConfigFile = $basePath . '/config/panel.php';
    $panelConfig = is_file($panelConfigFile) ? (require $panelConfigFile) : [];
    if (!is_array($panelConfig)) {
        $panelConfig = [];
    }

    $panelDb = new \Nexus\Panel\PanelDatabase(
        is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
    );
    $audit = new \Nexus\Panel\AuditLedger($panelDb);
    $broker = new \Nexus\Panel\Broker\BrokerClient((string)($panelConfig['broker_socket'] ?? '/run/panel/agent.sock'));
    $contextMgr = new \Nexus\Panel\ContextManager($panelDb, $audit);
    $jwtService = new \Nexus\Panel\PanelJwtService();
    $csrf = new \Nexus\Security\Csrf((string)\Nexus\Core\Env::get('APP_KEY', ''));

    return new \Nexus\Panel\Server\ServerAppsDbController($auth, $contextMgr, $broker, $jwtService, $csrf, $session);
};

$router->post('/api/v1/panel/php/tuning', function (Request $req) use ($getServerAppsDbController) {
    return $getServerAppsDbController()->tunePhp($req);
}, [], 'api.panel.php.tuning');

$router->post('/api/v1/panel/apps/deploy-service', function (Request $req) use ($getServerAppsDbController) {
    return $getServerAppsDbController()->deploySystemdApp($req);
}, [], 'api.panel.apps.deploy_service');

$router->delete('/api/v1/panel/apps/deploy-service/{slug}', function (Request $req, string $slug) use ($getServerAppsDbController) {
    return $getServerAppsDbController()->removeSystemdApp($req, $slug);
}, [], 'api.panel.apps.remove_service');

$router->post('/api/v1/panel/databases/mongo/provision', function (Request $req) use ($getServerAppsDbController) {
    return $getServerAppsDbController()->provisionMongoDatabase($req);
}, [], 'api.panel.databases.mongo.provision');

$router->post('/api/v1/panel/databases/mongo/dump', function (Request $req) use ($getServerAppsDbController) {
    return $getServerAppsDbController()->dumpMongoDatabase($req);
}, [], 'api.panel.databases.mongo.dump');

$router->post('/api/v1/panel/databases/engines/install', function (Request $req) use ($getServerAppsDbController) {
    return $getServerAppsDbController()->installDbEngine($req);
}, [], 'api.panel.databases.engines.install');

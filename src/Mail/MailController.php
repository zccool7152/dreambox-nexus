<?php
declare(strict_types=1);

namespace Nexus\Mail;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Auth\UserRepository;
use Nexus\Core\Env;
use Nexus\Core\HttpClient;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Mail\Protocol\ImapClient;
use Nexus\Mail\Protocol\Pop3Client;
use Nexus\Security\Csrf;
use Nexus\Security\DataMasker;
use Nexus\Security\Headers;
use Nexus\Security\Session;
use Nexus\View\View;
use RuntimeException;

/**
 * Dreambox Nexus Webmail Controller
 *
 * Enforces mail.access permission, first-visit @MAIL_DOMAIN onboarding,
 * real-time antivirus scanning, and controlled ephemeral reader jails.
 */
class MailController
{
    public const VALID_EXTERNAL_SYNC_INTERVALS = [0, 30, 60, 300, 600, 1800, 3600, 86400];

    private const ALLOWED_MAIL_PORTS = [25, 465, 587, 110, 143, 993, 995];

    private Auth $auth;
    private UserRepository $userRepo;
    private RoleManager $roleMgr;
    private MailRepository $mailRepo;
    private MailScanner $scanner;
    private MailJail $jail;
    private ?Database $db;
    private View $view;
    private Csrf $csrf;
    private ?Session $session;
    private ?Mailer $mailer;
    private ?HttpClient $imageHttpClient;
    private MailWorkspaceRepository $workspaceRepo;
    private MailIngestService $ingestService;

    public function __construct(
        Auth $auth,
        UserRepository $userRepo,
        RoleManager $roleMgr,
        MailRepository $mailRepo,
        MailScanner $scanner,
        MailJail $jail,
        ?Database $db,
        View $view,
        Csrf $csrf,
        ?Session $session = null,
        ?Mailer $mailer = null,
        ?HttpClient $imageHttpClient = null,
        ?MailWorkspaceRepository $workspaceRepo = null
    ) {
        $this->auth = $auth;
        $this->userRepo = $userRepo;
        $this->roleMgr = $roleMgr;
        $this->mailRepo = $mailRepo;
        $this->scanner = $scanner;
        $this->jail = $jail;
        $this->db = $db;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->mailer = $mailer;
        $this->imageHttpClient = $imageHttpClient;
        $this->workspaceRepo = $workspaceRepo ?? new MailWorkspaceRepository($db);
        $this->ingestService = new MailIngestService($mailRepo, $this->workspaceRepo, $scanner);
        if ($imageHttpClient !== null) {
            $this->jail->setImageHttpClient($imageHttpClient);
        }
    }

    private function getMailPermissions(array $user): array
    {
        return [
            'internal' => $this->roleMgr->userHasPermission($user, 'mail.domain.internal'),
            'external' => $this->roleMgr->userHasPermission($user, 'mail.domain.external'),
            'aliases' => $this->roleMgr->userHasPermission($user, 'mail.aliases.manage'),
            'catchall' => $this->roleMgr->userHasPermission($user, 'mail.catchall.manage'),
        ];
    }

    private function buildWorkspacePayload(array $user, ?array $mailbox): array
    {
        $uid = (string)$user['id'];
        $perms = $this->getMailPermissions($user);
        $internalDomain = MailRepository::getInternalDomain();
        $publicDomain = MailRepository::getPublicDomain();
        $aliases = $this->workspaceRepo->getAliasesForUser($uid);
        $customFolders = $this->workspaceRepo->getFolders($uid);
        $customTags = $this->workspaceRepo->getTags($uid);
        $filters = $this->workspaceRepo->getFilters($uid);
        $catchallDomain = $publicDomain ?? $internalDomain;
        $domainSettings = $this->workspaceRepo->getDomainSettings($catchallDomain);
        $allMailboxes = $perms['catchall'] ? $this->mailRepo->getAllMailboxes() : [];

        $senderAddresses = [];
        if ($mailbox !== null) {
            if (!empty($mailbox['internal_address'])) {
                $senderAddresses[] = ['address' => $mailbox['internal_address'], 'label' => 'Internal', 'type' => 'internal'];
            }
            if (!empty($mailbox['domain_address'])) {
                $senderAddresses[] = ['address' => $mailbox['domain_address'], 'label' => 'Domain', 'type' => 'domain'];
            }
            if (empty($senderAddresses) && !empty($mailbox['address'])) {
                $senderAddresses[] = ['address' => $mailbox['address'], 'label' => 'Primary', 'type' => 'primary'];
            }
            foreach ($aliases as $a) {
                if (!empty($a['is_active'])) {
                    $senderAddresses[] = ['address' => $a['address'], 'label' => 'Alias', 'type' => 'alias'];
                }
            }
        }

        return [
            'mailPermissions' => $perms,
            'internalDomain' => $internalDomain,
            'publicDomain' => $publicDomain,
            'aliases' => $aliases,
            'customFolders' => $customFolders,
            'customTags' => $customTags,
            'filters' => $filters,
            'domainSettings' => $domainSettings,
            'allMailboxes' => $allMailboxes,
            'senderAddresses' => $senderAddresses,
            'externalSyncInterval' => (int)($mailbox['settings']['external_sync_interval_seconds'] ?? 0),
        ];
    }

    public function index(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        $this->jail->pruneExpired();

        if ($this->session !== null) {
            $this->session->start();
        }
        $csrfToken = $this->csrf->generate($this->session?->getId());
        $appBase = Request::getAppBase();
        $nonce = Headers::getNonce();
        $mailDomain = MailRepository::getPublicDomain() ?? MailRepository::getInternalDomain();
        $perms = $this->getMailPermissions($user);
        $mailbox = $this->mailRepo->getMailboxForUser((string)$user['id']);
        if ($mailbox !== null) {
            $mailbox = $this->mailRepo->ensureDomainAddress((string)$user['id'], $perms['internal'], $perms['external']) ?? $mailbox;
        }
        $ws = $this->buildWorkspacePayload($user, $mailbox);

        if ($mailbox === null) {
            if ($request->wantsJson()) {
                return Response::json([
                    'needs_claim' => true,
                    'mail_domain' => $mailDomain,
                    'mailbox' => null,
                ], 200, 'Mailbox address claim required on first visit.');
            }

            $suggestedLocal = MailRepository::normalizeLocalPart((string)($user['username'] ?: $user['email']));
            if (!MailRepository::isValidLocalPart($suggestedLocal)) {
                $suggestedLocal = 'user';
            }

            $html = $this->view->render('mail.index', array_merge([
                'appBase' => $appBase,
                'nonce' => $nonce,
                'csrfToken' => $csrfToken,
                'currentUser' => $user,
                'user' => $user,
                'hasMailAccess' => true,
                'needsClaim' => true,
                'mailDomain' => $mailDomain,
                'suggestedLocal' => $suggestedLocal,
                'mailbox' => null,
                'folder' => 'inbox',
                'search' => '',
                'messages' => [],
                'accounts' => [],
                'trustedSenders' => [],
                'activeTagId' => '',
                'counts' => ['inbox_unread' => 0, 'inbox' => 0, 'starred' => 0, 'sent' => 0, 'drafts' => 0, 'archive' => 0, 'trash' => 0, 'custom' => [], 'tags' => []],
                'activeJail' => null,
                'activeMessage' => null,
                'error' => $this->session ? $this->session->getFlash('mail_error') : null,
                'success' => $this->session ? $this->session->getFlash('mail_success') : null,
            ], $ws));

            return Response::html($html);
        }

        $folder = strtolower($request->getString('folder', 'inbox'));
        if (!MailRepository::isValidFolder($folder)) {
            $folder = 'inbox';
        }
        $tagId = trim($request->getString('tag', ''));
        $search = trim($request->getString('q', ''));
        $uid = (string)$user['id'];
        $allUserMessages = $this->mailRepo->getAllUserMessages($uid);
        if ($tagId === '' && MailRepository::isCustomFolder($folder)) {
            $activeFldDef = $this->workspaceRepo->getFolderById($uid, substr($folder, 7));
            $messages = $activeFldDef !== null
                ? $this->workspaceRepo->resolveFolderViewMessages($uid, $activeFldDef, $allUserMessages, $search)
                : [];
        } else {
            $messages = $this->mailRepo->getMessages($uid, $folder, $search, $tagId);
        }
        $folderTabStats = [];
        foreach ($ws['customFolders'] as $cf) {
            $cfId = (string)($cf['id'] ?? '');
            if ($cfId === '') {
                continue;
            }
            $cfMsgs = $this->workspaceRepo->resolveFolderViewMessages($uid, $cf, $allUserMessages, '');
            $cfUnread = 0;
            foreach ($cfMsgs as $cm) {
                if (empty($cm['is_read'])) {
                    $cfUnread++;
                }
            }
            $folderTabStats[$cfId] = [
                'total' => count($cfMsgs),
                'unread' => $cfUnread,
                'has_rules' => !empty($cf['filter_rules']) || !empty($cf['include_archived']),
            ];
        }
        $counts = $this->mailRepo->getFolderCounts($uid);
        $accounts = $this->mailRepo->getAccounts($uid);
        $trustedSenders = $this->mailRepo->getTrustedSenders($uid);

        $activeMessage = null;
        $activeJail = null;

        if ($request->wantsJson()) {
            return Response::json([
                'needs_claim' => false,
                'mail_domain' => $mailDomain,
                'mailbox' => $mailbox,
                'folder' => $folder,
                'counts' => $counts,
                'folder_tab_stats' => $folderTabStats,
                'messages' => $messages,
                'accounts' => $accounts,
                'trusted_senders' => $trustedSenders,
                'internal_domain' => $ws['internalDomain'],
                'public_domain' => $ws['publicDomain'],
                'mail_permissions' => $ws['mailPermissions'],
                'tag' => $tagId,
                'aliases' => $ws['aliases'],
                'custom_folders' => $ws['customFolders'],
                'custom_tags' => $ws['customTags'],
                'filters' => $ws['filters'],
                'domain_settings' => $ws['domainSettings'],
                'active_jail' => $activeJail,
            ], 200, 'Mailbox messages retrieved.');
        }

        $html = $this->view->render('mail.index', array_merge([
            'appBase' => $appBase,
            'nonce' => $nonce,
            'csrfToken' => $csrfToken,
            'currentUser' => $user,
            'user' => $user,
            'hasMailAccess' => true,
            'needsClaim' => false,
            'mailDomain' => $mailDomain,
            'suggestedLocal' => $mailbox['local_part'],
            'mailbox' => $mailbox,
            'folder' => $folder,
            'activeTagId' => $tagId,
            'search' => $search,
            'messages' => $messages,
            'counts' => $counts,
            'folderTabStats' => $folderTabStats,
            'accounts' => $accounts,
            'trustedSenders' => $trustedSenders,
            'activeJail' => $activeJail,
            'activeMessage' => $activeMessage,
            'error' => $this->session ? $this->session->getFlash('mail_error') : null,
            'success' => $this->session ? $this->session->getFlash('mail_success') : null,
        ], $ws));

        return Response::html($html);
    }

    public function listMessages(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        $this->jail->pruneExpired();

        $mailbox = $this->mailRepo->getMailboxForUser((string)$user['id']);
        if ($mailbox === null) {
            return Response::json([
                'needs_claim' => true,
                'mail_domain' => MailRepository::getMailDomain(),
                'messages' => [],
            ], 200, 'Mailbox not yet claimed.');
        }

        $folder = strtolower($request->getString('folder', 'inbox'));
        if (!MailRepository::isValidFolder($folder)) {
            $folder = 'inbox';
        }
        $tagId = trim($request->getString('tag', ''));
        $search = trim($request->getString('q', ''));
        $messages = $this->mailRepo->getMessages((string)$user['id'], $folder, $search, $tagId);
        $counts = $this->mailRepo->getFolderCounts((string)$user['id']);

        return Response::json([
            'mailbox' => $mailbox,
            'folder' => $folder,
            'counts' => $counts,
            'messages' => $messages,
        ], 200, 'Messages retrieved.');
    }

    public function claim(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $appBase = Request::getAppBase();
        $rawLocal = $request->getString('local_part', '');

        $perms = $this->getMailPermissions($user);
        try {
            $mailbox = $this->mailRepo->claimMailbox(
                (string)$user['id'],
                $rawLocal,
                null,
                $perms['internal'],
                $perms['external']
            );
        } catch (InvalidArgumentException $e) {
            if ($request->wantsJson()) {
                return Response::error($e->getMessage(), 422, 'INVALID_MAILBOX_HANDLE');
            }
            if ($this->session !== null) {
                $this->session->flash('mail_error', $e->getMessage());
            }
            return Response::redirect($appBase . '/mail/');
        } catch (RuntimeException $e) {
            if ($request->wantsJson()) {
                return Response::error($e->getMessage(), 409, 'MAILBOX_TAKEN');
            }
            if ($this->session !== null) {
                $this->session->flash('mail_error', $e->getMessage());
            }
            return Response::redirect($appBase . '/mail/');
        }

        $this->userRepo->update((string)$user['id'], ['mailbox_address' => $mailbox['address']]);
        $this->auth->updateSessionUser(['mailbox_address' => $mailbox['address']]);
        $this->audit($request, (string)$user['id'], 'MAILBOX_CLAIM', 'mailboxes', $mailbox['id'], null, ['address' => $mailbox['address']]);

        if ($request->wantsJson()) {
            return Response::json(['mailbox' => $mailbox], 201, "Mailbox '{$mailbox['address']}' claimed.");
        }

        if ($this->session !== null) {
            $this->session->flash('mail_success', "Mailbox {$mailbox['address']} is ready.");
        }
        return Response::redirect($appBase . '/mail/');
    }

    public function send(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $appBase = Request::getAppBase();
        $mailbox = $this->mailRepo->getMailboxForUser((string)$user['id']);
        if ($mailbox === null) {
            if ($request->wantsJson()) {
                return Response::error('Please claim your Nexus email address first.', 422, 'MAILBOX_REQUIRED');
            }
            return Response::redirect($appBase . '/mail/');
        }

        $mode = $request->getString('_action', 'send') === 'draft' ? 'draft' : 'send';
        $to = strtolower(trim($request->getString('to', '')));
        $subject = trim($request->getString('subject', ''));
        $bodyText = trim($request->getString('body', ''));
        $draftId = trim($request->getString('draft_id', ''));

        if ($mode === 'send') {
            if ($to === '' || !filter_var($to, FILTER_VALIDATE_EMAIL)) {
                if ($request->wantsJson()) {
                    return Response::error('Please specify a valid recipient email address.', 422, 'INVALID_RECIPIENT');
                }
                if ($this->session !== null) {
                    $this->session->flash('mail_error', 'Please enter a valid recipient email address.');
                }
                return Response::redirect($appBase . '/mail/');
            }

            if ($subject === '' || $bodyText === '') {
                if ($request->wantsJson()) {
                    return Response::error('Subject and message body are required.', 422, 'MISSING_FIELDS');
                }
                if ($this->session !== null) {
                    $this->session->flash('mail_error', 'Subject and message body cannot be empty.');
                }
                return Response::redirect($appBase . '/mail/');
            }
        }

        $scan = $this->scanner->scan($subject, $bodyText);
        if ($mode === 'send' && $scan['status'] === 'infected') {
            $reason = 'Virus Scanner blocked outbound email: ' . implode('; ', $scan['threats']);
            $this->audit($request, (string)$user['id'], 'MAIL_AV_BLOCKED', 'mail_messages', null, null, [
                'to' => $to,
                'subject' => $subject,
                'threats' => $scan['threats'],
            ]);

            if ($request->wantsJson()) {
                return Response::error($reason, 422, 'VIRUS_DETECTED');
            }
            if ($this->session !== null) {
                $this->session->flash('mail_error', $reason);
            }
            return Response::redirect($appBase . '/mail/');
        }
        if (
            $mode === 'send'
            && !empty($scan['clamav']['daemon_offline'])
            && ((string)Env::get('APP_ENV', 'development') === 'production' || (bool)Env::get('MAIL_SCANNER_FAIL_CLOSED', false))
        ) {
            return $request->wantsJson()
                ? Response::error('Antivirus scanner unavailable; outbound delivery paused for safety.', 503, 'SCANNER_UNAVAILABLE')
                : Response::redirect($appBase . '/mail/');
        }

        if ($draftId !== '' && $this->isValidMessageId($draftId)) {
            $draftCandidate = $this->mailRepo->getMessage((string)$user['id'], $draftId);
            if ($draftCandidate !== null && ($draftCandidate['folder'] ?? '') === 'drafts') {
                $this->mailRepo->deleteMessageForever((string)$user['id'], $draftId);
            }
        }

        $accountId = trim($request->getString('account_id', ''));
        $chosenFromAddress = strtolower(trim($request->getString('from_address', '')));
        $externalAccount = null;
        if ($accountId !== '') {
            $externalAccount = $this->mailRepo->getAccountById((string)$user['id'], $accountId, true);
        }

        $senderAddress = $externalAccount ? $externalAccount['email_address'] : ($mailbox['default_from_address'] ?: $mailbox['address']);
        if ($externalAccount === null && $chosenFromAddress !== '') {
            $ownedAddrs = array_filter([
                strtolower((string)($mailbox['address'] ?? '')),
                strtolower((string)($mailbox['internal_address'] ?? '')),
                strtolower((string)($mailbox['domain_address'] ?? '')),
            ]);
            foreach ($this->workspaceRepo->getAliasesForUser((string)$user['id']) as $al) {
                if (!empty($al['is_active'])) {
                    $ownedAddrs[] = strtolower((string)$al['address']);
                }
            }
            if (in_array($chosenFromAddress, $ownedAddrs, true)) {
                $senderAddress = $chosenFromAddress;
            }
        }
        $senderName = $externalAccount ? $externalAccount['from_name'] : (string)($user['name'] ?? $mailbox['local_part']);

        if ($mode === 'draft') {
            $draft = $this->mailRepo->saveMessage([
                'owner_user_id' => (string)$user['id'],
                'mailbox_address' => $mailbox['address'],
                'folder' => 'drafts',
                'from_name' => $senderName,
                'from_address' => $senderAddress,
                'to_address' => $to,
                'subject' => $subject !== '' ? $subject : '(Untitled Draft)',
                'body_text' => $bodyText,
                'account_id' => $externalAccount ? $externalAccount['id'] : null,
                'is_external' => $externalAccount !== null,
                'is_read' => true,
            ], $scan);

            if ($request->wantsJson()) {
                return Response::json(['message' => $draft], 200, 'Draft saved.');
            }
            if ($this->session !== null) {
                $this->session->flash('mail_success', 'Draft saved.');
            }
            return Response::redirect($appBase . '/mail/?folder=drafts');
        }

        // Save copy in sender's Sent folder
        $sentMessage = $this->mailRepo->saveMessage([
            'owner_user_id' => (string)$user['id'],
            'mailbox_address' => $mailbox['address'],
            'folder' => 'sent',
            'from_name' => $senderName,
            'from_address' => $senderAddress,
            'to_address' => $to,
            'subject' => $subject,
            'body_text' => $bodyText,
            'account_id' => $externalAccount ? $externalAccount['id'] : null,
            'is_external' => $externalAccount !== null,
            'is_read' => true,
        ], $scan);

        // Deliver directly if recipient holds a Nexus mailbox, alias, or domain catch-all (when using primary/internal/domain mailbox)
        $resolvedRecipient = $externalAccount === null ? $this->ingestService->resolveRecipient($to) : null;
        $recipientMailbox = $resolvedRecipient !== null ? $resolvedRecipient['mailbox'] : null;
        if ($recipientMailbox !== null) {
            $deliveryCandidate = [
                'owner_user_id' => $recipientMailbox['user_id'],
                'mailbox_address' => $recipientMailbox['address'],
                'folder' => 'inbox',
                'from_name' => $senderName,
                'from_address' => $senderAddress,
                'to_address' => $to,
                'subject' => $subject,
                'body_text' => $bodyText,
                'account_id' => null,
                'is_external' => false,
                'is_read' => false,
                'tags' => [],
                'archived_at' => null,
            ];
            $fx = $this->workspaceRepo->evaluateFilters((string)$recipientMailbox['user_id'], $deliveryCandidate);
            if ($fx['folder'] !== null && ($scan['status'] ?? 'clean') !== 'infected') {
                $deliveryCandidate['folder'] = $fx['folder'];
            }
            if ($fx['archived_at'] !== null) {
                $deliveryCandidate['archived_at'] = $fx['archived_at'];
            }
            if ($fx['is_read'] !== null) {
                $deliveryCandidate['is_read'] = $fx['is_read'];
            }
            if ($fx['is_starred'] !== null) {
                $deliveryCandidate['is_starred'] = $fx['is_starred'];
            }
            if (!empty($fx['tags'])) {
                $deliveryCandidate['tags'] = $fx['tags'];
            }
            $this->mailRepo->saveMessage($deliveryCandidate, $scan);
        }

        // Dispatch via SMTP Mailer for external recipients or custom external SMTP accounts
        $smtpDispatched = false;
        $smtpError = '';
        if ($recipientMailbox === null) {
            try {
                if ($externalAccount !== null) {
                    $smtpPort = (int)($externalAccount['smtp_port'] ?? 587);
                    $this->validateExternalPort($smtpPort, $user, 'SMTP');
                    $externalAccount['smtp_resolved_ip'] = $this->validateExternalHost((string)$externalAccount['smtp_host'], $user);
                    $smtpDispatched = Mailer::sendViaAccount($externalAccount, $to, $subject, $scan['sanitized_html'], $bodyText);
                    if (!$smtpDispatched) {
                        $smtpError = 'External SMTP server rejected or failed TLS/AUTH handshake.';
                    }
                } else {
                    $mailer = $this->mailer ?? new Mailer(
                        (string)Env::get('MAIL_HOST', '127.0.0.1'),
                        (int)Env::get('MAIL_PORT', 1025),
                        Env::get('MAIL_USERNAME'),
                        Env::get('MAIL_PASSWORD'),
                        Env::get('MAIL_ENCRYPTION'),
                        $senderAddress,
                        (string)($user['name'] ?? 'Dreambox Nexus')
                    );
                    $smtpDispatched = $mailer->send($to, $subject, $scan['sanitized_html'], $bodyText);
                }
            } catch (\Throwable $e) {
                $smtpDispatched = false;
                $smtpError = $e->getMessage();
            }
        }

        $this->audit($request, (string)$user['id'], 'MAIL_SENT', 'mail_messages', $sentMessage['id'], null, [
            'from' => $senderAddress,
            'to' => $to,
            'internal_delivery' => $recipientMailbox !== null,
            'smtp_dispatched' => $smtpDispatched,
            'scan_status' => $sentMessage['scan_status'],
        ]);

        if ($request->wantsJson()) {
            return Response::json([
                'message' => $sentMessage,
                'internal_delivery' => $recipientMailbox !== null,
                'smtp_dispatched' => $smtpDispatched,
            ], 200, 'Message scanned and sent.');
        }

        if ($this->session !== null) {
            if ($recipientMailbox !== null) {
                $note = "Email scanned cleanly and delivered internally to {$to}.";
            } elseif ($smtpDispatched) {
                $note = "Email scanned cleanly and dispatched via SMTP ({$senderAddress}) to {$to}.";
            } elseif ($externalAccount !== null) {
                $this->session->flash('mail_error', "Saved to Sent, but external SMTP delivery via {$externalAccount['smtp_host']} failed: {$smtpError}");
                return Response::redirect($appBase . '/mail/?folder=sent');
            } else {
                $note = "Email scanned cleanly and recorded in Sent (local SMTP relay offline).";
            }
            $this->session->flash('mail_success', $note);
        }

        return Response::redirect($appBase . '/mail/?folder=sent');
    }

    public function openJail(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        if (!$this->isValidMessageId($id)) {
            return Response::error('Email message not found.', 404, 'NOT_FOUND');
        }

        $message = $this->mailRepo->getMessage((string)$user['id'], $id);
        if ($message === null) {
            return Response::error('Email message not found.', 404, 'NOT_FOUND');
        }

        if (empty($message['is_read'])) {
            $message = $this->mailRepo->updateMessage((string)$user['id'], $id, ['is_read' => true]) ?? $message;
        }

        // Destroy any previous active reader jail owned by this user before launching a fresh isolated jail
        $this->jail->destroyAllForUser((string)$user['id']);

        $fromAddress = (string)($message['from_address'] ?? '');
        $trustedRule = $this->mailRepo->isSenderTrusted((string)$user['id'], $fromAddress);
        $authVerified = $this->mailRepo->isMessageSenderVerified($message);
        $trustedMatch = ($trustedRule !== null && $authVerified) ? $trustedRule : null;
        $trustedSpoofBlocked = ($trustedRule !== null && !$authVerified);
        $fromDomain = $this->extractEmailDomain($fromAddress);

        $scan = $this->scanner->scan(
            (string)($message['subject'] ?? ''),
            (string)($message['body_text'] ?? ''),
            (string)($message['body_html'] ?? ''),
            (array)($message['attachments'] ?? []),
            false
        );

        $blockedUrlsBefore = MailJail::extractBlockedImageUrls((string)($scan['sanitized_html'] ?? ''));
        $wantsLoad = !empty($request->get('load_images')) || $trustedMatch !== null;
        $shouldHydrate = $wantsLoad && ($scan['status'] ?? '') !== 'infected' && $blockedUrlsBefore !== [];

        $jailData = $this->jail->open((string)$user['id'], $message, $scan, $this->scanner, $shouldHydrate);
        if (isset($jailData['scan_report']) && is_array($jailData['scan_report'])) {
            $scan = $jailData['scan_report'];
        }
        $assetCount = (int)($jailData['asset_count'] ?? 0);
        $infectedImgCount = (int)($jailData['infected_image_count'] ?? 0);

        $remainingBlocked = MailJail::extractBlockedImageUrls((string)($scan['sanitized_html'] ?? ''));
        $remoteImagesLoaded = $shouldHydrate && $assetCount > 0;

        $this->audit($request, (string)$user['id'], 'MAIL_JAIL_OPEN', 'mail_messages', $id, null, [
            'jail_id' => $jailData['jail_id'],
            'scan_status' => $scan['status'],
            'trusted_match' => $trustedMatch !== null,
            'trusted_spoof_blocked' => $trustedSpoofBlocked,
            'remote_images_loaded' => $remoteImagesLoaded,
            'asset_count' => $assetCount,
        ]);

        return Response::json([
            'message' => $message,
            'jail' => $jailData,
            'scan' => $scan,
            'has_blocked_images' => count($remainingBlocked) > 0,
            'remote_images_loaded' => $remoteImagesLoaded,
            'trusted_match' => $trustedMatch,
            'trusted_spoof_blocked' => $trustedSpoofBlocked,
            'auth_verified' => $authVerified,
            'auth_results' => $message['auth_results'] ?? [],
            'from_domain' => $fromDomain,
            'asset_count' => $assetCount,
            'blocked_count' => count($remainingBlocked),
            'infected_image_count' => $infectedImgCount,
            'counts' => $this->mailRepo->getFolderCounts((string)$user['id']),
        ], 200, 'Controlled Reader Jail active.');
    }

    public function loadJailImages(Request $request, string $jailId): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $jailMeta = $this->jail->get((string)$user['id'], $jailId);
        if ($jailMeta === null) {
            return Response::error('Active Reader Jail not found or expired.', 404, 'JAIL_NOT_FOUND');
        }

        $msgId = (string)($jailMeta['message_id'] ?? '');
        $message = $msgId !== '' ? $this->mailRepo->getMessage((string)$user['id'], $msgId) : null;
        if ($message === null) {
            return Response::error('Associated email message not found.', 404, 'NOT_FOUND');
        }

        if (strtolower((string)($jailMeta['scan_status'] ?? '')) === 'infected') {
            return Response::error('Remote image proxy is disabled for quarantined/infected messages.', 422, 'INFECTED_BLOCKED');
        }

        $scan = $this->buildBaselineScanFromJail($jailMeta, $message);

        $loaded = $this->jail->loadRemoteImages((string)$user['id'], $jailId, $message, $scan, $this->scanner);
        $updatedJail = $loaded['jail'] ?? $jailMeta;
        $assetCount = (int)($loaded['asset_count'] ?? 0);
        $infectedImgCount = (int)($loaded['infected_image_count'] ?? 0);
        $remainingBlocked = MailJail::extractBlockedImageUrls((string)($scan['sanitized_html'] ?? ''));

        $fromAddress = (string)($message['from_address'] ?? '');
        $authVerified = $this->mailRepo->isMessageSenderVerified($message);
        $trustedRule = $this->mailRepo->isSenderTrusted((string)$user['id'], $fromAddress);

        $this->audit($request, (string)$user['id'], 'MAIL_JAIL_IMAGES_LOADED', 'mail_jails', $jailId, null, [
            'message_id' => $msgId,
            'asset_count' => $assetCount,
            'infected_image_count' => $infectedImgCount,
        ]);

        return Response::json([
            'jail' => $updatedJail,
            'scan' => $scan,
            'has_blocked_images' => count($remainingBlocked) > 0,
            'remote_images_loaded' => $assetCount > 0,
            'trusted_match' => ($trustedRule !== null && $authVerified) ? $trustedRule : null,
            'trusted_spoof_blocked' => ($trustedRule !== null && !$authVerified),
            'auth_verified' => $authVerified,
            'auth_results' => $message['auth_results'] ?? [],
            'from_domain' => $this->extractEmailDomain($fromAddress),
            'asset_count' => $assetCount,
            'blocked_count' => count($remainingBlocked),
            'infected_image_count' => $infectedImgCount,
        ], 200, "Downloaded & scanned {$assetCount} remote image(s) inside Reader Jail.");
    }

    public function serveJailFrame(Request $request, string $jailId): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        $jailData = $this->jail->get((string)$user['id'], $jailId);
        $jailHeaders = [
            'Cache-Control' => 'no-store, no-cache, must-revalidate',
            'X-Frame-Options' => 'SAMEORIGIN',
            'Referrer-Policy' => 'no-referrer',
            'Content-Security-Policy' => "default-src 'none'; sandbox; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self';",
        ];

        if ($jailData === null) {
            return Response::html('<p style="font-family:sans-serif;color:#64748b;padding:20px;">Reader Jail expired or destroyed.</p>', 404, $jailHeaders);
        }

        return Response::html((string)$jailData['sandbox_html'], 200, $jailHeaders);
    }

    public function serveJailAsset(Request $request, string $jailId, string $assetId): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        $asset = $this->jail->getAsset((string)$user['id'], $jailId, $assetId);
        if ($asset === null) {
            return Response::error('Jailed asset not found or expired.', 404, 'ASSET_NOT_FOUND');
        }

        return new Response($asset['bytes'], 200, [
            'Content-Type' => $asset['mime'],
            'Content-Length' => (string)$asset['size'],
            'X-Content-Type-Options' => 'nosniff',
            'Content-Disposition' => 'inline; filename="' . $asset['id'] . '.' . $asset['ext'] . '"',
            'Cache-Control' => 'no-store, no-cache, must-revalidate',
            'X-Frame-Options' => 'SAMEORIGIN',
            'Referrer-Policy' => 'no-referrer',
        ]);
    }

    public function listTrustedSenders(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        return Response::json([
            'trusted_senders' => $this->mailRepo->getTrustedSenders((string)$user['id']),
        ], 200, 'Trusted senders retrieved.');
    }

    public function addTrustedSender(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $pattern = trim($request->getString('pattern', ''));
        try {
            $rule = $this->mailRepo->addTrustedSender((string)$user['id'], $pattern);
        } catch (InvalidArgumentException $e) {
            if ($request->wantsJson()) {
                return Response::error($e->getMessage(), ['pattern' => [$e->getMessage()]], 422);
            }
            if ($this->session !== null) {
                $this->session->flash('mail_error', $e->getMessage());
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
        }

        $this->audit($request, (string)$user['id'], 'MAIL_TRUSTED_SENDER_ADDED', 'mail_trusted_senders', $rule['id'], null, [
            'pattern_type' => str_starts_with($rule['pattern'], '*@') ? 'domain_wildcard' : 'exact_email',
            'masked_rule' => str_starts_with($rule['pattern'], '*@') ? $rule['pattern'] : DataMasker::maskEmail($rule['pattern']),
        ]);

        // Immediately hydrate active reader jail ONLY when the email also passes SPF+DKIM / DMARC / internal verification
        $jailId = trim($request->getString('jail_id', ''));
        $updatedJail = null;
        $updatedScan = null;
        $assetCount = 0;
        $infectedImgCount = 0;
        $remainingBlocked = [];
        $trustedSpoofBlocked = false;
        $trustedActiveForCurrent = false;

        if ($jailId !== '') {
            $jailMeta = $this->jail->get((string)$user['id'], $jailId);
            if ($jailMeta !== null && strtolower((string)($jailMeta['scan_status'] ?? '')) !== 'infected') {
                $msgId = (string)($jailMeta['message_id'] ?? '');
                $message = $msgId !== '' ? $this->mailRepo->getMessage((string)$user['id'], $msgId) : null;
                if ($message !== null) {
                    $msgFrom = (string)($message['from_address'] ?? '');
                    $matchesTrusted = $this->mailRepo->isSenderTrusted((string)$user['id'], $msgFrom) !== null;
                    $authVerified = $this->mailRepo->isMessageSenderVerified($message);
                    if ($matchesTrusted && $authVerified) {
                        $trustedActiveForCurrent = true;
                        $updatedScan = $this->buildBaselineScanFromJail($jailMeta, $message);
                        $loaded = $this->jail->loadRemoteImages((string)$user['id'], $jailId, $message, $updatedScan, $this->scanner);
                        if ($loaded !== null) {
                            $updatedJail = $loaded['jail'];
                            $assetCount = $loaded['asset_count'];
                            $infectedImgCount = $loaded['infected_image_count'];
                        }
                        $remainingBlocked = MailJail::extractBlockedImageUrls((string)($updatedScan['sanitized_html'] ?? ''));
                    } elseif ($matchesTrusted && !$authVerified) {
                        $trustedSpoofBlocked = true;
                        $remainingBlocked = MailJail::extractBlockedImageUrls((string)($jailMeta['sandbox_html'] ?? ''));
                    }
                }
            }
        }

        $trustedList = $this->mailRepo->getTrustedSenders((string)$user['id']);
        if ($request->wantsJson()) {
            return Response::json([
                'rule' => $rule,
                'trusted_senders' => $trustedList,
                'jail' => $updatedJail,
                'scan' => $updatedScan,
                'has_blocked_images' => count($remainingBlocked) > 0,
                'remote_images_loaded' => $assetCount > 0,
                'trusted_match' => $trustedActiveForCurrent ? $rule['pattern'] : null,
                'trusted_spoof_blocked' => $trustedSpoofBlocked,
                'asset_count' => $assetCount,
                'blocked_count' => count($remainingBlocked),
                'infected_image_count' => $infectedImgCount,
            ], 200, "Trusted sender rule '{$rule['pattern']}' saved.");
        }

        if ($this->session !== null) {
            $this->session->flash('mail_success', "Trusted sender rule '{$rule['pattern']}' added.");
        }
        return Response::redirect(Request::getAppBase() . '/mail/');
    }

    public function removeTrustedSender(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $removed = $this->mailRepo->removeTrustedSender((string)$user['id'], $id);
        if (!$removed) {
            if ($request->wantsJson()) {
                return Response::error('Trusted sender rule not found.', 404, 'NOT_FOUND');
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
        }

        $this->audit($request, (string)$user['id'], 'MAIL_TRUSTED_SENDER_REMOVED', 'mail_trusted_senders', $id);

        if ($request->wantsJson()) {
            return Response::json([
                'deleted_id' => $id,
                'trusted_senders' => $this->mailRepo->getTrustedSenders((string)$user['id']),
            ], 200, 'Trusted sender rule removed.');
        }

        if ($this->session !== null) {
            $this->session->flash('mail_success', 'Trusted sender rule removed.');
        }
        return Response::redirect(Request::getAppBase() . '/mail/');
    }

    private function extractEmailDomain(string $email): string
    {
        $clean = strtolower(trim($email));
        if (preg_match('/<([^>]+)>/', $clean, $m)) {
            $clean = trim($m[1]);
        }
        $atPos = strrpos($clean, '@');
        return $atPos !== false ? substr($clean, $atPos + 1) : '';
    }

    /**
     * Reconstruct baseline scan telemetry from an already-opened jail so remote image hydration
     * scans newly downloaded image binaries via ClamAV without redundantly re-scanning message body text.
     *
     * @param array<string, mixed> $jailMeta
     * @param array<string, mixed> $message
     * @return array<string, mixed>
     */
    private function buildBaselineScanFromJail(array $jailMeta, array $message): array
    {
        $sourceHtml = trim((string)($message['body_html'] ?? '')) !== ''
            ? (string)$message['body_html']
            : '<p>' . nl2br(htmlspecialchars((string)($message['body_text'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8')) . '</p>';

        return [
            'status' => (string)($jailMeta['scan_status'] ?? ($message['scan_status'] ?? 'clean')),
            'threats' => (array)($jailMeta['threats'] ?? ($message['scan_threats'] ?? [])),
            'scanner' => 'ClamAV + Rspamd + Nexus Heuristic Engine',
            'scanned_at' => (string)($jailMeta['created_iso'] ?? gmdate('Y-m-d H:i:s') . ' UTC'),
            'sanitized_html' => $this->scanner->sanitizeHtml($sourceHtml, false),
            'clamav' => (array)($jailMeta['clamav'] ?? ['infected' => false, 'driver' => 'cached_open']),
            'rspamd' => (array)($jailMeta['rspamd'] ?? ['score' => (float)($message['spam_score'] ?? 0.0), 'action' => (string)($message['spam_action'] ?? 'no action')]),
            'spam_score' => (float)($jailMeta['spam_score'] ?? ($message['spam_score'] ?? 0.0)),
            'spam_action' => (string)($jailMeta['spam_action'] ?? ($message['spam_action'] ?? 'no action')),
        ];
    }

    public function closeJail(Request $request, string $jailId): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $destroyed = $this->jail->destroy((string)$user['id'], $jailId);
        $this->audit($request, (string)$user['id'], 'MAIL_JAIL_CLOSE', 'mail_jails', $jailId, null, [
            'destroyed' => $destroyed,
        ]);

        if ($request->wantsJson()) {
            return Response::json([
                'jail_id' => $jailId,
                'destroyed' => $destroyed,
            ], 200, $destroyed ? 'Controlled Reader Jail torn down and shredded.' : 'Jail already closed.');
        }

        return Response::redirect(Request::getAppBase() . '/mail/');
    }

    public function mutateMessage(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        if (!$this->isValidMessageId($id)) {
            if ($request->wantsJson()) {
                return Response::error('Email message not found.', 404, 'NOT_FOUND');
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
        }

        $message = $this->mailRepo->getMessage((string)$user['id'], $id);
        if ($message === null) {
            if ($request->wantsJson()) {
                return Response::error('Email message not found.', 404, 'NOT_FOUND');
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
        }

        $action = $request->getString('_action', '');
        $redirectFolder = strtolower($request->getString('return_folder', (string)$message['folder']));
        if (!MailRepository::isValidFolder($redirectFolder)) {
            $redirectFolder = 'inbox';
        }
        $updated = $message;

        switch ($action) {
            case 'star':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['is_starred' => true]);
                break;
            case 'unstar':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['is_starred' => false]);
                break;
            case 'toggle_star':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['is_starred' => empty($message['is_starred'])]);
                break;
            case 'mark_unread':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['is_read' => false]);
                break;
            case 'mark_read':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['is_read' => true]);
                break;
            case 'archive':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, [
                    'folder' => 'archive',
                    'archived_at' => gmdate('Y-m-d H:i:s'),
                ]);
                break;
            case 'unarchive':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, [
                    'folder' => 'inbox',
                    'archived_at' => null,
                ]);
                break;
            case 'move_folder':
                $targetFolder = trim($request->getString('folder', 'inbox'));
                if (MailRepository::isCustomFolder($targetFolder)) {
                    $fldId = substr($targetFolder, 7);
                    if ($this->workspaceRepo->getFolderById((string)$user['id'], $fldId) === null) {
                        return Response::error('Custom folder not found.', 404, 'FOLDER_NOT_FOUND');
                    }
                } elseif (!in_array($targetFolder, MailRepository::VALID_FOLDERS, true)) {
                    return Response::error('Invalid target folder.', 422, 'INVALID_FOLDER');
                }
                $moveFields = ['folder' => $targetFolder];
                $moveFields['archived_at'] = $targetFolder === 'archive' ? gmdate('Y-m-d H:i:s') : null;
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, $moveFields);
                break;
            case 'add_tag':
                $tagId = trim($request->getString('tag_id', ''));
                if ($tagId === '' || $this->workspaceRepo->getTagById((string)$user['id'], $tagId) === null) {
                    return Response::error('Tag not found.', 404, 'TAG_NOT_FOUND');
                }
                $tags = array_values(array_unique(array_merge((array)($message['tags'] ?? []), [$tagId])));
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['tags' => $tags]);
                break;
            case 'remove_tag':
                $tagId = trim($request->getString('tag_id', ''));
                $tags = array_values(array_filter((array)($message['tags'] ?? []), fn($t) => (string)$t !== $tagId));
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['tags' => $tags]);
                break;
            case 'set_tags':
                $rawTags = (array)($request->get('tags') ?? []);
                $ownedIds = array_column($this->workspaceRepo->getTags((string)$user['id']), 'id');
                $validTags = array_values(array_unique(array_intersect(array_map('strval', $rawTags), $ownedIds)));
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['tags' => $validTags]);
                break;
            case 'trash':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['folder' => 'trash']);
                break;
            case 'restore':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['folder' => 'inbox', 'archived_at' => null]);
                break;
            case 'delete_forever':
                $this->mailRepo->deleteMessageForever((string)$user['id'], $id);
                $updated = null;
                break;
            default:
                if ($request->wantsJson()) {
                    return Response::error('Unsupported message action.', 422, 'INVALID_ACTION');
                }
        }

        $counts = $this->mailRepo->getFolderCounts((string)$user['id']);

        if ($request->wantsJson()) {
            return Response::json([
                'message' => $updated,
                'deleted' => $action === 'delete_forever',
                'counts' => $counts,
            ], 200, 'Message updated.');
        }

        return Response::redirect(Request::getAppBase() . '/mail/?folder=' . urlencode($redirectFolder));
    }

    private function authorizeMail(Request $request): array
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();

        if ($user === null) {
            return [
                'user' => null,
                'response' => $request->wantsJson()
                    ? Response::error('Authentication required.', 401, 'UNAUTHORIZED')
                    : Response::redirect($appBase . '/auth/login/'),
            ];
        }

        $fresh = $this->userRepo->findById((string)$user['id']);
        if ($fresh === null || ($fresh['status'] ?? '') !== 'active') {
            $this->auth->logout();
            return [
                'user' => null,
                'response' => $request->wantsJson()
                    ? Response::error('Authentication required.', 401, 'UNAUTHORIZED')
                    : Response::redirect($appBase . '/auth/login/'),
            ];
        }

        $user = array_merge($user, [
            'roles' => $fresh['roles'] ?? ['Member'],
            'groups' => $fresh['groups'] ?? [],
            'mail_access' => !empty($fresh['mail_access']),
            'mail_permissions' => is_array($fresh['mail_permissions'] ?? null) ? $fresh['mail_permissions'] : [],
            'mailbox_address' => $fresh['mailbox_address'] ?? null,
            'must_change_password' => !empty($fresh['must_change_password']),
        ]);

        if (!empty($user['must_change_password'])) {
            return [
                'user' => $user,
                'response' => $request->wantsJson()
                    ? Response::error('Password rotation required before accessing Nexus Webmail.', 403, 'PASSWORD_CHANGE_REQUIRED')
                    : Response::redirect($appBase . '/auth/password/change/'),
            ];
        }

        $hasMailAccess = $this->roleMgr->userHasPermission($user, 'mail.access') || !empty($user['mail_access']);
        if (!$hasMailAccess) {
            if ($request->wantsJson()) {
                return [
                    'user' => $user,
                    'response' => Response::error('Forbidden: mail.access permission required.', 403, 'MAIL_PERMISSION_DENIED'),
                ];
            }

            if ($this->session !== null) {
                $this->session->start();
            }

            $html = $this->view->render('mail.index', [
                'appBase' => $appBase,
                'nonce' => Headers::getNonce(),
                'csrfToken' => $this->csrf->generate($this->session?->getId()),
                'currentUser' => $user,
                'user' => $user,
                'hasMailAccess' => false,
                'needsClaim' => false,
                'mailDomain' => MailRepository::getMailDomain(),
                'suggestedLocal' => '',
                'mailbox' => null,
                'folder' => 'inbox',
                'search' => '',
                'messages' => [],
                'accounts' => [],
                'counts' => ['inbox_unread' => 0, 'inbox' => 0, 'starred' => 0, 'sent' => 0, 'drafts' => 0, 'trash' => 0],
                'activeJail' => null,
                'activeMessage' => null,
                'error' => null,
                'success' => null,
            ]);

            return [
                'user' => $user,
                'response' => Response::html($html, 403),
            ];
        }

        return ['user' => $user, 'response' => null];
    }

    public function listAccounts(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        $accounts = $this->mailRepo->getAccounts((string)$user['id']);
        return Response::json(['accounts' => $accounts], 200, 'Configured external mail accounts retrieved.');
    }

    public function saveAccount(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $appBase = Request::getAppBase();
        $payload = $request->getBody();

        $smtpHost = trim((string)($payload['smtp_host'] ?? ''));
        $smtpPort = (int)($payload['smtp_port'] ?? 587);
        $incomingProto = strtolower(trim((string)($payload['incoming_protocol'] ?? 'imap')));
        $incomingHost = trim((string)($payload['incoming_host'] ?? ''));
        $incomingPort = (int)($payload['incoming_port'] ?? ($incomingProto === 'pop3' ? 995 : 993));
        $existingId = trim((string)($payload['id'] ?? ''));
        $isUpdate = $existingId !== '' && $this->mailRepo->getAccountById((string)$user['id'], $existingId) !== null;

        try {
            $this->validateExternalPort($smtpPort, $user, 'SMTP');
            $this->validateExternalPort($incomingPort, $user, 'Incoming mail');
            $this->validateExternalHost($smtpHost, $user);
            $this->validateExternalHost($incomingHost, $user);

            $account = $this->mailRepo->saveAccount((string)$user['id'], $payload);
            $this->audit($request, (string)$user['id'], 'EXTERNAL_MAIL_ACCOUNT_SAVED', 'mail_accounts', $account['id'], null, [
                'name' => $account['name'],
                'email' => $account['email_address'],
                'smtp_host' => $account['smtp_host'],
                'incoming_host' => $account['incoming_host'],
            ]);

            $verb = $isUpdate ? 'updated' : 'saved';

            if ($request->wantsJson()) {
                return Response::json(['account' => $account], 201, "External account '{$account['name']}' {$verb}.");
            }

            if ($this->session !== null) {
                $this->session->flash('mail_success', "External account '{$account['name']}' {$verb} successfully.");
            }
            return Response::redirect($appBase . '/mail/');
        } catch (InvalidArgumentException $e) {
            if ($request->wantsJson()) {
                return Response::error($e->getMessage(), 422, 'INVALID_EXTERNAL_ACCOUNT');
            }
            if ($this->session !== null) {
                $this->session->flash('mail_error', $e->getMessage());
            }
            return Response::redirect($appBase . '/mail/');
        } catch (\Throwable $e) {
            if ($request->wantsJson()) {
                return Response::error('Failed to save external account: ' . $e->getMessage(), 500, 'ACCOUNT_SAVE_FAILED');
            }
            if ($this->session !== null) {
                $this->session->flash('mail_error', 'Failed to save external account: ' . $e->getMessage());
            }
            return Response::redirect($appBase . '/mail/');
        }
    }

    public function deleteAccount(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $appBase = Request::getAppBase();
        $account = $this->mailRepo->getAccountById((string)$user['id'], $id);
        if ($account === null) {
            if ($request->wantsJson()) {
                return Response::error('External account not found.', 404, 'NOT_FOUND');
            }
            return Response::redirect($appBase . '/mail/');
        }

        $this->mailRepo->deleteAccount((string)$user['id'], $id);
        $this->audit($request, (string)$user['id'], 'EXTERNAL_MAIL_ACCOUNT_DELETED', 'mail_accounts', $id, [
            'name' => $account['name'],
            'email' => $account['email_address'],
        ], null);

        if ($request->wantsJson()) {
            return Response::json(['deleted' => true, 'id' => $id], 200, "External account '{$account['name']}' deleted.");
        }

        if ($this->session !== null) {
            $this->session->flash('mail_success', "External account '{$account['name']}' deleted.");
        }
        return Response::redirect($appBase . '/mail/');
    }

    public function testAccount(Request $request, ?string $id = null): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $payload = $request->getBody();
        $hasAdHocFields = array_key_exists('smtp_host', $payload) || array_key_exists('incoming_host', $payload);
        $existing = ($id !== null && $id !== '')
            ? $this->mailRepo->getAccountById((string)$user['id'], $id, true)
            : null;

        if ($existing !== null && !$hasAdHocFields) {
            $account = $existing;
        } else {
            $submittedSmtpPass = (string)($payload['smtp_password'] ?? '');
            $submittedIncomingPass = (string)($payload['incoming_password'] ?? '');
            $account = [
                'smtp_host' => (string)($payload['smtp_host'] ?? ($existing['smtp_host'] ?? '')),
                'smtp_port' => (int)($payload['smtp_port'] ?? ($existing['smtp_port'] ?? 587)),
                'smtp_encryption' => (string)($payload['smtp_encryption'] ?? ($existing['smtp_encryption'] ?? 'tls')),
                'smtp_username' => (string)($payload['smtp_username'] ?? ($existing['smtp_username'] ?? '')),
                'smtp_password' => $submittedSmtpPass !== '' ? $submittedSmtpPass : (string)($existing['smtp_password'] ?? ''),
                'incoming_protocol' => (string)($payload['incoming_protocol'] ?? ($existing['incoming_protocol'] ?? 'imap')),
                'incoming_host' => (string)($payload['incoming_host'] ?? ($existing['incoming_host'] ?? '')),
                'incoming_port' => (int)($payload['incoming_port'] ?? ($existing['incoming_port'] ?? 993)),
                'incoming_encryption' => (string)($payload['incoming_encryption'] ?? ($existing['incoming_encryption'] ?? 'ssl')),
                'incoming_username' => (string)($payload['incoming_username'] ?? ($existing['incoming_username'] ?? '')),
                'incoming_password' => $submittedIncomingPass !== '' ? $submittedIncomingPass : (string)($existing['incoming_password'] ?? ''),
                'allow_self_signed' => array_key_exists('allow_self_signed', $payload)
                    ? !empty($payload['allow_self_signed'])
                    : !empty($existing['allow_self_signed']),
            ];
        }

        try {
            $this->validateExternalPort((int)($account['smtp_port'] ?? 587), $user, 'SMTP');
            $this->validateExternalPort((int)($account['incoming_port'] ?? 993), $user, 'Incoming mail');
            $smtpPinnedIp = $this->validateExternalHost((string)$account['smtp_host'], $user);
            $incomingPinnedIp = $this->validateExternalHost((string)$account['incoming_host'], $user);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422, 'SSRF_BLOCKED');
        }

        $account['smtp_resolved_ip'] = $smtpPinnedIp;
        $allowSelfSigned = !empty($account['allow_self_signed']);
        $smtpResult = Mailer::testSmtpConnection($account);

        $incomingProto = strtolower((string)($account['incoming_protocol'] ?? 'imap'));
        if ($incomingProto === 'pop3') {
            $popClient = new Pop3Client(
                (string)$account['incoming_host'],
                (int)$account['incoming_port'],
                (string)$account['incoming_encryption'],
                (string)$account['incoming_username'],
                (string)$account['incoming_password'],
                4.0,
                $allowSelfSigned,
                $incomingPinnedIp
            );
            $incomingResult = $popClient->testConnection();
        } else {
            $imapClient = new ImapClient(
                (string)$account['incoming_host'],
                (int)$account['incoming_port'],
                (string)$account['incoming_encryption'],
                (string)$account['incoming_username'],
                (string)$account['incoming_password'],
                4.0,
                $allowSelfSigned,
                $incomingPinnedIp
            );
            $incomingResult = $imapClient->testConnection();
        }

        $safeSmtp = [
            'success' => !empty($smtpResult['success']),
            'message' => !empty($smtpResult['success'])
                ? 'SMTP connection and authentication successful.'
                : 'SMTP connection or authentication failed.',
        ];
        $safeIncoming = [
            'success' => !empty($incomingResult['success']),
            'message' => !empty($incomingResult['success'])
                ? strtoupper($incomingProto === 'pop3' ? 'POP3' : 'IMAP') . ' connection and authentication successful.'
                : 'Incoming mail connection or authentication failed.',
        ];

        $allOk = $safeSmtp['success'] && $safeIncoming['success'];
        $status = $allOk ? 200 : 422;
        $message = $allOk
            ? 'SMTP and incoming mail connections verified successfully.'
            : 'Connectivity test failed: ' . (!$safeSmtp['success'] ? 'SMTP failed; ' : '') . (!$safeIncoming['success'] ? 'Incoming mail failed.' : '');

        return Response::json([
            'smtp' => $safeSmtp,
            'incoming' => $safeIncoming,
            'status' => $allOk ? 'success' : 'failed',
        ], $status, $message);
    }

    /**
     * Reusable single-account sync used by HTTP syncAccount, syncAllAccounts, and CLI mail:sync-external.
     *
     * @return array{account_id: string, account_name: string, synced_count: int, fetched_count: int, last_synced_at: string}
     */
    public function syncSingleAccountForUser(array $user, array $mailbox, array $account): array
    {
        $id = (string)$account['id'];
        $this->validateExternalPort((int)($account['incoming_port'] ?? 993), $user, 'Incoming mail');
        $incomingPinnedIp = $this->validateExternalHost((string)$account['incoming_host'], $user);

        $syncedCount = 0;
        $fetchedCount = 0;
        $incomingProto = strtolower((string)($account['incoming_protocol'] ?? 'imap'));
        $allowSelfSigned = !empty($account['allow_self_signed']);

        if ($incomingProto === 'pop3') {
            $client = new Pop3Client(
                (string)$account['incoming_host'],
                (int)$account['incoming_port'],
                (string)$account['incoming_encryption'],
                (string)$account['incoming_username'],
                (string)$account['incoming_password'],
                4.0,
                $allowSelfSigned,
                $incomingPinnedIp
            );
            $client->connect();
            $msgIds = $client->listMessages();
            $recentIds = array_slice($msgIds, -15);
            foreach ($recentIds as $num) {
                $msg = $client->retrieveMessage($num);
                if ($msg === null) {
                    continue;
                }
                $fetchedCount++;
                if ($this->ingestExternalMessage($user, $mailbox, $account, $msg)) {
                    $syncedCount++;
                }
            }
            $client->disconnect();
        } else {
            $client = new ImapClient(
                (string)$account['incoming_host'],
                (int)$account['incoming_port'],
                (string)$account['incoming_encryption'],
                (string)$account['incoming_username'],
                (string)$account['incoming_password'],
                15.0,
                $allowSelfSigned,
                $incomingPinnedIp
            );
            if (function_exists('set_time_limit')) {
                @set_time_limit(120);
            }
            $syncStart = microtime(true);

            $client->connect();
            $client->selectMailbox('INBOX');
            $allIds = $client->search('ALL');
            $windowIds = array_slice($allIds, -100);

            $existingById = [];
            foreach ($this->mailRepo->getAllUserMessages((string)$user['id']) as $em) {
                if (!empty($em['id'])) {
                    $existingById[(string)$em['id']] = $em;
                }
            }

            $metaMap = !empty($windowIds) ? $client->fetchMessageMetadataBatch($windowIds) : [];
            rsort($windowIds, SORT_NUMERIC);
            $maxNewPerSync = 40;

            foreach ($windowIds as $num) {
                if ($syncedCount >= $maxNewPerSync) {
                    break;
                }
                if (microtime(true) - $syncStart > 50.0 && $syncedCount > 0) {
                    break;
                }
                $meta = $metaMap[$num] ?? ['is_seen' => false, 'is_flagged' => false, 'message_id' => ''];
                if ($meta['message_id'] !== '') {
                    $preId = 'msg_ext_' . md5($id . '|' . $meta['message_id']);
                    if (isset($existingById[$preId]) && (int)($existingById[$preId]['ext_v'] ?? 0) >= 4) {
                        continue;
                    }
                }
                $msg = $client->fetchMessage($num);
                if ($msg === null) {
                    continue;
                }
                $msg['is_seen'] = !empty($meta['is_seen']);
                $msg['is_flagged'] = !empty($meta['is_flagged']);
                $fetchedCount++;
                if ($this->ingestExternalMessage($user, $mailbox, $account, $msg)) {
                    $syncedCount++;
                }
            }
            $client->disconnect();
        }

        $syncedAt = gmdate('Y-m-d H:i:s');
        $this->mailRepo->updateAccountSyncTime((string)$user['id'], $id, $syncedAt);

        return [
            'account_id' => $id,
            'account_name' => (string)$account['name'],
            'synced_count' => $syncedCount,
            'fetched_count' => $fetchedCount,
            'last_synced_at' => $syncedAt,
        ];
    }

    public function syncAccount(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $account = $this->mailRepo->getAccountById((string)$user['id'], $id, true);
        if ($account === null) {
            if ($request->wantsJson()) {
                return Response::error('External account not found.', 404, 'NOT_FOUND');
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
        }

        $mailbox = $this->mailRepo->getMailboxForUser((string)$user['id']);
        if ($mailbox === null) {
            return Response::error('Primary Nexus mailbox required to ingest external mail.', 422, 'MAILBOX_REQUIRED');
        }

        try {
            $res = $this->syncSingleAccountForUser($user, $mailbox, $account);
            $this->audit($request, (string)$user['id'], 'EXTERNAL_MAIL_SYNCED', 'mail_accounts', $id, null, [
                'account' => $account['name'],
                'synced_count' => $res['synced_count'],
                'fetched_count' => $res['fetched_count'],
            ]);

            if ($request->wantsJson()) {
                return Response::json([
                    'account_id' => $id,
                    'synced_count' => $res['synced_count'],
                    'fetched_count' => $res['fetched_count'],
                ], 200, "Synchronized {$res['synced_count']} new messages from {$account['name']}.");
            }

            if ($this->session !== null) {
                $this->session->flash('mail_success', "Synchronized {$res['synced_count']} new messages from {$account['name']}.");
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422, 'SSRF_BLOCKED');
        } catch (\Throwable $e) {
            if ($request->wantsJson()) {
                return Response::error('Mail sync failed: ' . $e->getMessage(), 422, 'SYNC_FAILED');
            }
            if ($this->session !== null) {
                $this->session->flash('mail_error', 'Mail sync failed: ' . $e->getMessage());
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
        }
    }

    public function syncAllAccounts(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        $user = $gate['user'];

        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }

        $uid = (string)$user['id'];
        $mailbox = $this->mailRepo->getMailboxForUser($uid);
        if ($mailbox === null) {
            return Response::error('Primary Nexus mailbox required to ingest external mail.', 422, 'MAILBOX_REQUIRED');
        }

        $accounts = $this->mailRepo->getAccounts($uid);
        $results = [];
        $syncedTotal = 0;

        foreach ($accounts as $accSummary) {
            $accId = (string)($accSummary['id'] ?? '');
            if ($accId === '') {
                continue;
            }
            $fullAcc = $this->mailRepo->getAccountById($uid, $accId, true);
            if ($fullAcc === null) {
                continue;
            }
            try {
                $res = $this->syncSingleAccountForUser($user, $mailbox, $fullAcc);
                $syncedTotal += $res['synced_count'];
                $results[] = array_merge($res, ['status' => 'ok']);
            } catch (\Throwable $e) {
                $results[] = [
                    'account_id' => $accId,
                    'account_name' => (string)($fullAcc['name'] ?? ''),
                    'status' => 'error',
                    'error' => $e->getMessage(),
                ];
            }
        }

        if ($syncedTotal > 0) {
            $this->audit($request, $uid, 'EXTERNAL_MAIL_AUTO_SYNCED', 'mail_accounts', 'all', null, [
                'accounts_checked' => count($results),
                'synced_total' => $syncedTotal,
            ]);
        }

        return Response::json([
            'synced_total' => $syncedTotal,
            'accounts_checked' => count($results),
            'results' => $results,
            'synced_at' => gmdate('Y-m-d H:i:s'),
        ], 200, "Checked " . count($results) . " account(s); {$syncedTotal} new message(s) synced.");
    }

    private function ingestExternalMessage(array $user, array $mailbox, array $account, array $msg): bool
    {
        $subject = (string)($msg['subject'] ?? '(No Subject)');
        $fromAddress = (string)($msg['from_address'] ?? '');
        $createdAt = (string)($msg['created_at'] ?? gmdate('Y-m-d H:i:s'));
        $messageIdHeader = (string)($msg['message_id'] ?? '');
        $dedupKey = $messageIdHeader !== ''
            ? ($account['id'] . '|' . $messageIdHeader)
            : ($account['id'] . '|' . $fromAddress . '|' . $subject . '|' . $createdAt . '|' . (string)($msg['raw_sequence'] ?? ''));
        $deterministicId = 'msg_ext_' . md5($dedupKey);

        $existing = $this->mailRepo->getMessage((string)$user['id'], $deterministicId);
        if ($existing !== null && (int)($existing['ext_v'] ?? 0) >= 4) {
            return false;
        }

        // Clean up any legacy pre-v2 ext_imap_ record for the exact same external message
        $legacyId = 'ext_imap_' . md5($fromAddress . $subject . $createdAt . (string)($msg['raw_sequence'] ?? ''));
        $legacyRecord = $this->mailRepo->getMessage((string)$user['id'], $legacyId);
        if ($legacyRecord !== null) {
            $this->mailRepo->deleteMessageForever((string)$user['id'], $legacyId);
        }

        $textBody = (string)($msg['body_text'] ?? '');
        $htmlBody = (string)($msg['body_html'] ?? '');
        $rawAttachments = is_array($msg['attachments'] ?? null) ? $msg['attachments'] : [];

        // Scan inbound mail through ClamAV and Rspamd
        $scan = $this->scanner->scan($subject, $textBody, $htmlBody, $rawAttachments);

        $safeAttachments = array_map(static function ($att): array {
            $a = is_array($att) ? $att : (array)$att;
            unset($a['content']);
            return $a;
        }, $rawAttachments);

        $folder = $existing['folder'] ?? $legacyRecord['folder'] ?? ($scan['status'] === 'infected' ? 'trash' : 'inbox');
        $isRead = $existing['is_read'] ?? $legacyRecord['is_read'] ?? !empty($msg['is_seen']);
        $isStarred = $existing['is_starred'] ?? $legacyRecord['is_starred'] ?? !empty($msg['is_flagged']);
        $tags = (array)($existing['tags'] ?? []);
        $archivedAt = $existing['archived_at'] ?? null;

        $candidate = [
            'id' => $deterministicId,
            'owner_user_id' => (string)$user['id'],
            'mailbox_address' => $mailbox['address'],
            'folder' => $folder,
            'from_name' => (string)($msg['from_name'] ?? ''),
            'from_address' => $fromAddress,
            'to_address' => (string)($msg['to_address'] ?: $account['email_address']),
            'subject' => $subject,
            'body_text' => $textBody,
            'body_html' => $scan['sanitized_html'] !== '' ? $scan['sanitized_html'] : $htmlBody,
            'attachments' => $safeAttachments,
            'is_read' => (bool)$isRead,
            'is_starred' => (bool)$isStarred,
            'tags' => $tags,
            'archived_at' => $archivedAt,
            'account_id' => $account['id'],
            'is_external' => true,
            'ext_v' => 4,
            'auth_results' => $msg['auth_results'] ?? [],
            'created_at' => $createdAt,
        ];

        if ($existing === null && ($scan['status'] ?? 'clean') !== 'infected') {
            $fx = $this->workspaceRepo->evaluateFilters((string)$user['id'], $candidate);
            if ($fx['folder'] !== null) $candidate['folder'] = $fx['folder'];
            if ($fx['archived_at'] !== null) $candidate['archived_at'] = $fx['archived_at'];
            if ($fx['is_read'] !== null) $candidate['is_read'] = $fx['is_read'];
            if ($fx['is_starred'] !== null) $candidate['is_starred'] = $fx['is_starred'];
            if (!empty($fx['tags'])) $candidate['tags'] = array_values(array_unique(array_merge($tags, $fx['tags'])));
        }

        $this->mailRepo->saveMessage($candidate, $scan);

        return true;
    }

    private function isSuperAdmin(array $user): bool
    {
        $roles = array_map('strval', (array)($user['roles'] ?? []));
        return !empty($user['is_superadmin'])
            || ($user['role'] ?? '') === 'SuperAdmin'
            || in_array('SuperAdmin', $roles, true);
    }

    private function validateExternalPort(int $port, array $user, string $label): void
    {
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException("{$label} port must be between 1 and 65535.");
        }
        if ($this->isSuperAdmin($user)) {
            return;
        }
        if (!in_array($port, self::ALLOWED_MAIL_PORTS, true)) {
            throw new InvalidArgumentException(
                "{$label} port {$port} is not permitted. Only standard mail ports (" . implode(', ', self::ALLOWED_MAIL_PORTS) . ') are allowed.'
            );
        }
    }

    /**
     * Validate an external mail host against SSRF (failing closed on empty DNS)
     * and return the validated IP to pin socket connections against DNS rebinding.
     */
    private function validateExternalHost(string $host, array $user): string
    {
        $host = trim($host);
        if ($host === '' || preg_match('/[\x00-\x1F\x7F\s\/\\\\]/', $host) === 1) {
            throw new InvalidArgumentException('Host cannot be empty or contain invalid characters.');
        }

        $bareHost = trim($host, '[]');

        // Allow localhost/private IPs if user holds SuperAdmin role
        if ($this->isSuperAdmin($user)) {
            return $bareHost;
        }

        $lowerHost = strtolower($bareHost);
        if (
            in_array($lowerHost, ['localhost', 'ip6-localhost', 'ip6-loopback', 'metadata.google.internal', 'metadata.goog'], true)
            || str_ends_with($lowerHost, '.localhost')
            || str_ends_with($lowerHost, '.local')
            || str_ends_with($lowerHost, '.internal')
        ) {
            throw new InvalidArgumentException("Host '{$host}' resolves to protected internal IP. Only SuperAdmins may configure private relay endpoints.");
        }

        $ipsToCheck = filter_var($bareHost, FILTER_VALIDATE_IP) ? [$bareHost] : [];

        if ($ipsToCheck === []) {
            $hostsIps = @gethostbynamel($bareHost);
            if (is_array($hostsIps)) {
                foreach ($hostsIps as $ip) {
                    $ipsToCheck[] = $ip;
                }
            }

            foreach ([DNS_A, DNS_AAAA] as $recordType) {
                $resolvedIps = @dns_get_record($bareHost, $recordType);
                if (is_array($resolvedIps)) {
                    foreach ($resolvedIps as $rec) {
                        $ip = $rec['ip'] ?? $rec['ipv6'] ?? null;
                        if (is_string($ip) && $ip !== '') {
                            $ipsToCheck[] = $ip;
                        }
                    }
                }
            }
        }

        $uniqueIps = array_values(array_unique($ipsToCheck));
        if ($uniqueIps === []) {
            throw new InvalidArgumentException("Unable to resolve host '{$host}'. Only resolvable public mail endpoints are allowed.");
        }

        $httpClient = new HttpClient();
        foreach ($uniqueIps as $ip) {
            if ($httpClient->isPrivateOrReservedIp($ip)) {
                throw new InvalidArgumentException("Host '{$host}' resolves to protected internal IP '{$ip}'. Only SuperAdmins may configure private relay endpoints.");
            }
        }

        return $uniqueIps[0];
    }

    // ── Unified Mail Settings, Aliases, Catch-All, Folders, Tags & Filters ───

    public function getSettings(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        $user = $gate['user'];
        $perms = $this->getMailPermissions($user);
        $mailbox = $this->mailRepo->getMailboxForUser((string)$user['id']);
        if ($mailbox !== null) {
            $mailbox = $this->mailRepo->ensureDomainAddress((string)$user['id'], $perms['internal'], $perms['external']) ?? $mailbox;
        }
        $ws = $this->buildWorkspacePayload($user, $mailbox);
        return Response::json([
            'mailbox' => $mailbox,
            'permissions' => $ws['mailPermissions'],
            'internal_domain' => $ws['internalDomain'],
            'public_domain' => $ws['publicDomain'],
            'sender_addresses' => $ws['senderAddresses'],
            'aliases' => $ws['aliases'],
            'domain_settings' => $ws['domainSettings'],
            'all_mailboxes' => $ws['allMailboxes'],
            'custom_folders' => $ws['customFolders'],
            'custom_tags' => $ws['customTags'],
            'filters' => $ws['filters'],
            'accounts' => $this->mailRepo->getAccounts((string)$user['id']),
            'trusted_senders' => $this->mailRepo->getTrustedSenders((string)$user['id']),
        ], 200, 'Webmail settings retrieved.');
    }

    public function saveSettings(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $user = $gate['user'];
        $uid = (string)$user['id'];
        $mailbox = $this->mailRepo->getMailboxForUser($uid);
        if ($mailbox === null) {
            return Response::error('Please claim your Nexus email address first.', 422, 'MAILBOX_REQUIRED');
        }

        $body = $request->all();
        $updates = [];

        if (array_key_exists('default_from_address', $body)) {
            $defaultFrom = strtolower(trim((string)$body['default_from_address']));
            $allowed = array_filter([
                strtolower((string)($mailbox['address'] ?? '')),
                strtolower((string)($mailbox['internal_address'] ?? '')),
                strtolower((string)($mailbox['domain_address'] ?? '')),
            ]);
            foreach ($this->workspaceRepo->getAliasesForUser($uid) as $a) {
                if (!empty($a['is_active'])) {
                    $allowed[] = strtolower((string)$a['address']);
                }
            }
            if ($defaultFrom !== '' && !in_array($defaultFrom, $allowed, true)) {
                return Response::error('Selected default From address is not owned by your mailbox.', 422, 'INVALID_FROM');
            }
            $updates['default_from_address'] = $defaultFrom !== '' ? $defaultFrom : $mailbox['address'];
        }

        if (array_key_exists('signature', $body)) {
            $updates['signature'] = mb_substr(trim((string)$body['signature']), 0, 2000);
        }

        if (array_key_exists('external_sync_interval_seconds', $body)) {
            $interval = (int)$body['external_sync_interval_seconds'];
            if (!in_array($interval, self::VALID_EXTERNAL_SYNC_INTERVALS, true)) {
                return Response::error(
                    'Invalid auto-refresh interval. Allowed: Off, 30s, 1m, 5m, 10m, 30m, 1h, or 24h.',
                    422,
                    'INVALID_SYNC_INTERVAL'
                );
            }
            $settings = is_array($mailbox['settings'] ?? null) ? $mailbox['settings'] : [];
            $settings['external_sync_interval_seconds'] = $interval;
            $updates['settings'] = $settings;
        }

        $updated = !empty($updates) ? $this->mailRepo->updateMailboxSettings($uid, $updates) : $mailbox;
        $this->audit($request, $uid, 'MAIL_SETTINGS_UPDATED', 'mailboxes', $mailbox['id'], null, [
            'default_from_address' => $updated['default_from_address'] ?? '',
            'external_sync_interval_seconds' => (int)($updated['settings']['external_sync_interval_seconds'] ?? 0),
        ]);
        return Response::json(['mailbox' => $updated], 200, 'Mail settings saved.');
    }

    public function listAliases(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        return Response::json(['aliases' => $this->workspaceRepo->getAliasesForUser((string)$gate['user']['id'])], 200, 'Aliases retrieved.');
    }

    public function createAlias(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $user = $gate['user'];
        $perms = $this->getMailPermissions($user);
        if (!$perms['aliases']) {
            return Response::error('Forbidden: mail.aliases.manage permission required.', 403, 'ALIAS_PERMISSION_DENIED');
        }
        $uid = (string)$user['id'];
        $mailbox = $this->mailRepo->getMailboxForUser($uid);
        if ($mailbox === null) {
            return Response::error('Claim your primary mailbox first.', 422, 'MAILBOX_REQUIRED');
        }
        $localPart = $request->getString('local_part', '');
        $internal = MailRepository::getInternalDomain();
        $public = MailRepository::getPublicDomain();
        $domain = strtolower(trim($request->getString('domain', $public ?? $internal)));
        $allowedDomains = [];
        if ($perms['internal']) $allowedDomains[] = $internal;
        if ($perms['external'] && $public !== null) $allowedDomains[] = $public;
        if (!in_array($domain, $allowedDomains, true)) {
            return Response::error('You do not have permission to create aliases on domain ' . $domain . '.', 403, 'DOMAIN_PERMISSION_DENIED');
        }

        try {
            $alias = $this->workspaceRepo->createAlias($uid, $mailbox['id'], $localPart, $domain, $this->mailRepo);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422, 'INVALID_ALIAS');
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), 409, 'ALIAS_TAKEN');
        }

        $this->audit($request, $uid, 'MAIL_ALIAS_CREATED', 'mail_aliases', $alias['id'], null, ['address' => $alias['address']]);
        return Response::json([
            'alias' => $alias,
            'aliases' => $this->workspaceRepo->getAliasesForUser($uid),
        ], 201, "Alias '{$alias['address']}' created.");
    }

    public function toggleAlias(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $user = $gate['user'];
        if (!$this->getMailPermissions($user)['aliases']) {
            return Response::error('Forbidden: mail.aliases.manage permission required.', 403, 'ALIAS_PERMISSION_DENIED');
        }
        $active = filter_var($request->get('is_active', true), FILTER_VALIDATE_BOOLEAN);
        $alias = $this->workspaceRepo->toggleAlias((string)$user['id'], $id, $active);
        if ($alias === null) {
            return Response::error('Alias not found.', 404, 'NOT_FOUND');
        }
        return Response::json(['alias' => $alias, 'aliases' => $this->workspaceRepo->getAliasesForUser((string)$user['id'])], 200, 'Alias updated.');
    }

    public function deleteAlias(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $user = $gate['user'];
        if (!$this->getMailPermissions($user)['aliases']) {
            return Response::error('Forbidden: mail.aliases.manage permission required.', 403, 'ALIAS_PERMISSION_DENIED');
        }
        if (!$this->workspaceRepo->deleteAlias((string)$user['id'], $id)) {
            return Response::error('Alias not found.', 404, 'NOT_FOUND');
        }
        $this->audit($request, (string)$user['id'], 'MAIL_ALIAS_DELETED', 'mail_aliases', $id);
        return Response::json(['deleted_id' => $id, 'aliases' => $this->workspaceRepo->getAliasesForUser((string)$user['id'])], 200, 'Alias deleted.');
    }

    public function getCatchAll(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        $domain = MailRepository::getPublicDomain() ?? MailRepository::getInternalDomain();
        return Response::json([
            'domain_settings' => $this->workspaceRepo->getDomainSettings($domain),
            'can_manage' => $this->getMailPermissions($gate['user'])['catchall'],
            'all_mailboxes' => $this->getMailPermissions($gate['user'])['catchall'] ? $this->mailRepo->getAllMailboxes() : [],
        ], 200, 'Catch-all settings retrieved.');
    }

    public function saveCatchAll(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $user = $gate['user'];
        if (!$this->getMailPermissions($user)['catchall']) {
            return Response::error('Forbidden: mail.catchall.manage permission required.', 403, 'CATCHALL_PERMISSION_DENIED');
        }
        $domain = strtolower(trim($request->getString('domain', MailRepository::getPublicDomain() ?? MailRepository::getInternalDomain())));
        $enabled = filter_var($request->get('catchall_enabled', false), FILTER_VALIDATE_BOOLEAN);
        $targetUserId = trim($request->getString('catchall_user_id', ''));
        $targetAddr = null;
        if ($enabled) {
            if ($targetUserId === '') {
                return Response::error('Select a destination mailbox for catch-all delivery.', 422, 'TARGET_REQUIRED');
            }
            $mb = $this->mailRepo->getMailboxForUser($targetUserId);
            if ($mb === null) {
                return Response::error('Target user does not have a claimed mailbox.', 404, 'MAILBOX_NOT_FOUND');
            }
            $targetAddr = $mb['domain_address'] ?: $mb['address'];
        }
        $saved = $this->workspaceRepo->saveDomainSettings($domain, $enabled, $enabled ? $targetUserId : null, $targetAddr, (string)$user['id']);
        $this->audit($request, (string)$user['id'], 'MAIL_CATCHALL_UPDATED', 'mail_domain_settings', $saved['id'], null, [
            'domain' => $domain,
            'catchall_enabled' => $enabled,
            'catchall_address' => $targetAddr,
        ]);
        return Response::json(['domain_settings' => $saved], 200, 'Catch-all routing updated.');
    }

    public function listFolders(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        return Response::json(['folders' => $this->workspaceRepo->getFolders((string)$gate['user']['id'])], 200, 'Custom folders retrieved.');
    }

    public function bulkMutate(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) {
            return $gate['response'];
        }
        if ($csrfErr = $this->verifyCsrf($request)) {
            return $csrfErr;
        }
        $uid = (string)$gate['user']['id'];
        $rawIds = $request->get('message_ids', []);
        if (!is_array($rawIds) || $rawIds === []) {
            return Response::error('No messages selected.', 422, 'NO_MESSAGES');
        }
        $ids = array_slice(array_values(array_unique(array_filter(array_map('strval', $rawIds)))), 0, 500);
        $op = strtolower(trim($request->getString('bulk_op', '')));
        $allowedOps = ['archive', 'unarchive', 'mark_read', 'mark_unread', 'star', 'unstar', 'trash', 'delete_forever', 'move_folder'];
        if (!in_array($op, $allowedOps, true)) {
            return Response::error('Unsupported bulk operation.', 422, 'INVALID_BULK_OP');
        }

        $targetFolder = '';
        if ($op === 'move_folder') {
            $targetFolder = trim($request->getString('folder', 'inbox'));
            if (MailRepository::isCustomFolder($targetFolder)) {
                $fldId = substr($targetFolder, 7);
                if ($this->workspaceRepo->getFolderById($uid, $fldId) === null) {
                    return Response::error('Custom folder not found.', 404, 'FOLDER_NOT_FOUND');
                }
            } elseif (!MailRepository::isValidFolder($targetFolder)) {
                return Response::error('Invalid target folder.', 422, 'INVALID_FOLDER');
            }
        }

        $updatedCount = 0;
        foreach ($ids as $id) {
            if (!$this->isValidMessageId($id)) {
                continue;
            }
            $msg = $this->mailRepo->getMessage($uid, $id);
            if ($msg === null) {
                continue;
            }
            switch ($op) {
                case 'archive':
                    $this->mailRepo->updateMessage($uid, $id, ['folder' => 'archive', 'archived_at' => gmdate('Y-m-d H:i:s')]);
                    break;
                case 'unarchive':
                    $this->mailRepo->updateMessage($uid, $id, ['folder' => 'inbox', 'archived_at' => null]);
                    break;
                case 'mark_read':
                    $this->mailRepo->updateMessage($uid, $id, ['is_read' => true]);
                    break;
                case 'mark_unread':
                    $this->mailRepo->updateMessage($uid, $id, ['is_read' => false]);
                    break;
                case 'star':
                    $this->mailRepo->updateMessage($uid, $id, ['is_starred' => true]);
                    break;
                case 'unstar':
                    $this->mailRepo->updateMessage($uid, $id, ['is_starred' => false]);
                    break;
                case 'trash':
                    $this->mailRepo->updateMessage($uid, $id, ['folder' => 'trash']);
                    break;
                case 'delete_forever':
                    $this->mailRepo->deleteMessage($uid, $id);
                    break;
                case 'move_folder':
                    $patch = ['folder' => $targetFolder];
                    if ($targetFolder !== 'archive') {
                        $patch['archived_at'] = null;
                    }
                    $this->mailRepo->updateMessage($uid, $id, $patch);
                    break;
            }
            $updatedCount++;
        }

        return Response::json([
            'bulk_op' => $op,
            'updated_count' => $updatedCount,
            'counts' => $this->mailRepo->getFolderCounts($uid),
        ], 200, "Updated {$updatedCount} message(s).");
    }

    public function saveFolder(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $uid = (string)$gate['user']['id'];
        $id = trim($request->getString('id', ''));
        $name = $request->getString('name', '');
        $color = $request->getString('color', '#0369a1');
        $options = [];
        $body = $request->getBody();
        if (array_key_exists('show_as_tab', $body)) {
            $options['show_as_tab'] = filter_var($body['show_as_tab'], FILTER_VALIDATE_BOOLEAN);
        }
        if (array_key_exists('include_archived', $body)) {
            $options['include_archived'] = filter_var($body['include_archived'], FILTER_VALIDATE_BOOLEAN);
        }
        if (array_key_exists('match_mode', $body)) {
            $options['match_mode'] = ((string)$body['match_mode'] === 'all') ? 'all' : 'any';
        }
        if (array_key_exists('filter_rules', $body)) {
            $options['filter_rules'] = $body['filter_rules'];
        }
        try {
            if ($id !== '') {
                $folder = $this->workspaceRepo->renameFolder($uid, $id, $name, $color, $options);
                if ($folder === null) return Response::error('Folder not found.', 404, 'NOT_FOUND');
            } else {
                $folder = $this->workspaceRepo->createFolder($uid, $name, $color, $options);
            }
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422, 'INVALID_FOLDER');
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), 409, 'FOLDER_EXISTS');
        }
        return Response::json([
            'folder' => $folder,
            'folders' => $this->workspaceRepo->getFolders($uid),
            'counts' => $this->mailRepo->getFolderCounts($uid),
        ], $id !== '' ? 200 : 201, 'Custom folder saved.');
    }

    public function deleteFolder(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $uid = (string)$gate['user']['id'];
        if (!$this->workspaceRepo->deleteFolder($uid, $id)) {
            return Response::error('Folder not found.', 404, 'NOT_FOUND');
        }
        $folderKey = 'folder:' . $id;
        foreach ($this->mailRepo->getAllUserMessages($uid) as $msg) {
            if (($msg['folder'] ?? '') === $folderKey) {
                $this->mailRepo->updateMessage($uid, (string)$msg['id'], ['folder' => 'inbox']);
            }
        }
        return Response::json([
            'deleted_id' => $id,
            'folders' => $this->workspaceRepo->getFolders($uid),
            'counts' => $this->mailRepo->getFolderCounts($uid),
        ], 200, 'Custom folder deleted (messages moved to Inbox).');
    }

    public function listTags(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        return Response::json(['tags' => $this->workspaceRepo->getTags((string)$gate['user']['id'])], 200, 'Custom tags retrieved.');
    }

    public function saveTag(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $uid = (string)$gate['user']['id'];
        $id = trim($request->getString('id', ''));
        $name = $request->getString('name', '');
        $color = $request->getString('color', '#087068');
        try {
            if ($id !== '') {
                $tag = $this->workspaceRepo->updateTag($uid, $id, $name, $color);
                if ($tag === null) return Response::error('Tag not found.', 404, 'NOT_FOUND');
            } else {
                $tag = $this->workspaceRepo->createTag($uid, $name, $color);
            }
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422, 'INVALID_TAG');
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), 409, 'TAG_EXISTS');
        }
        return Response::json([
            'tag' => $tag,
            'tags' => $this->workspaceRepo->getTags($uid),
            'counts' => $this->mailRepo->getFolderCounts($uid),
        ], $id !== '' ? 200 : 201, 'Custom tag saved.');
    }

    public function deleteTag(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $uid = (string)$gate['user']['id'];
        if (!$this->workspaceRepo->deleteTag($uid, $id)) {
            return Response::error('Tag not found.', 404, 'NOT_FOUND');
        }
        foreach ($this->mailRepo->getAllUserMessages($uid) as $msg) {
            $t = (array)($msg['tags'] ?? []);
            if (in_array($id, $t, true)) {
                $next = array_values(array_filter($t, fn($x) => (string)$x !== $id));
                $this->mailRepo->updateMessage($uid, (string)$msg['id'], ['tags' => $next]);
            }
        }
        return Response::json([
            'deleted_id' => $id,
            'tags' => $this->workspaceRepo->getTags($uid),
            'counts' => $this->mailRepo->getFolderCounts($uid),
        ], 200, 'Custom tag deleted.');
    }

    public function listFilters(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        return Response::json(['filters' => $this->workspaceRepo->getFilters((string)$gate['user']['id'])], 200, 'Filters retrieved.');
    }

    public function saveFilter(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $uid = (string)$gate['user']['id'];
        try {
            $filter = $this->workspaceRepo->saveFilter($uid, $request->getBody());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422, 'INVALID_FILTER');
        }
        $this->audit($request, $uid, 'MAIL_FILTER_SAVED', 'mail_filters', $filter['id'], null, ['name' => $filter['name']]);
        return Response::json(['filter' => $filter, 'filters' => $this->workspaceRepo->getFilters($uid)], 200, "Filter '{$filter['name']}' saved.");
    }

    public function toggleFilter(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $uid = (string)$gate['user']['id'];
        $active = filter_var($request->get('is_active', true), FILTER_VALIDATE_BOOLEAN);
        $filter = $this->workspaceRepo->toggleFilter($uid, $id, $active);
        if ($filter === null) return Response::error('Filter not found.', 404, 'NOT_FOUND');
        return Response::json(['filter' => $filter, 'filters' => $this->workspaceRepo->getFilters($uid)], 200, 'Filter updated.');
    }

    public function deleteFilter(Request $request, string $id): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $uid = (string)$gate['user']['id'];
        if (!$this->workspaceRepo->deleteFilter($uid, $id)) {
            return Response::error('Filter not found.', 404, 'NOT_FOUND');
        }
        return Response::json(['deleted_id' => $id, 'filters' => $this->workspaceRepo->getFilters($uid)], 200, 'Filter deleted.');
    }

    public function runFilters(Request $request): Response
    {
        $gate = $this->authorizeMail($request);
        if ($gate['response'] !== null) return $gate['response'];
        if ($csrfErr = $this->verifyCsrf($request)) return $csrfErr;
        $uid = (string)$gate['user']['id'];
        $matched = 0;
        foreach ($this->mailRepo->getMessages($uid, 'inbox') as $msg) {
            if (($msg['scan_status'] ?? 'clean') === 'infected') continue;
            $fx = $this->workspaceRepo->evaluateFilters($uid, $msg);
            if (empty($fx['matched_filters'])) continue;
            $updates = [];
            if ($fx['folder'] !== null && $fx['folder'] !== $msg['folder']) {
                $updates['folder'] = $fx['folder'];
                $updates['archived_at'] = $fx['folder'] === 'archive' ? gmdate('Y-m-d H:i:s') : null;
            }
            if ($fx['is_read'] !== null) $updates['is_read'] = $fx['is_read'];
            if ($fx['is_starred'] !== null) $updates['is_starred'] = $fx['is_starred'];
            if (!empty($fx['tags'])) {
                $updates['tags'] = array_values(array_unique(array_merge((array)($msg['tags'] ?? []), $fx['tags'])));
            }
            if (!empty($updates)) {
                $this->mailRepo->updateMessage($uid, (string)$msg['id'], $updates);
                $matched++;
            }
        }
        return Response::json([
            'affected' => $matched,
            'counts' => $this->mailRepo->getFolderCounts($uid),
        ], 200, "Filters applied to {$matched} inbox message(s).");
    }

    private function verifyCsrf(Request $request): ?Response
    {
        if ($this->session !== null) {
            $this->session->start();
        }
        $sessionId = $this->session ? $this->session->getId() : '';
        if (!$this->csrf->verifyRequest($request, $sessionId)) {
            if ($request->wantsJson()) {
                return Response::error('CSRF token validation failed.', 419, 'CSRF_INVALID');
            }
            if ($this->session !== null) {
                $this->session->flash('mail_error', 'Invalid CSRF security token. Please reload and try again.');
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
        }
        return null;
    }

    private function isValidMessageId(string $id): bool
    {
        return (bool)preg_match('/^(?:msg|ext_imap|ext_pop3)_[a-zA-Z0-9_]{4,64}$/', $id);
    }

    private function audit(
        Request $request,
        string $userId,
        string $action,
        string $resource,
        ?string $resourceId,
        ?array $before = null,
        ?array $after = null
    ): void {
        try {
            (new AuditLogger($this->db))->log(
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
        } catch (\Throwable) {}
    }
}


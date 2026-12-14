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
        ?HttpClient $imageHttpClient = null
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
        if ($imageHttpClient !== null) {
            $this->jail->setImageHttpClient($imageHttpClient);
        }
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
        $mailDomain = MailRepository::getMailDomain();
        $mailbox = $this->mailRepo->getMailboxForUser((string)$user['id']);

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

            $html = $this->view->render('mail.index', [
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
                'counts' => ['inbox_unread' => 0, 'inbox' => 0, 'starred' => 0, 'sent' => 0, 'drafts' => 0, 'trash' => 0],
                'activeJail' => null,
                'activeMessage' => null,
                'error' => $this->session ? $this->session->getFlash('mail_error') : null,
                'success' => $this->session ? $this->session->getFlash('mail_success') : null,
            ]);

            return Response::html($html);
        }

        $folder = strtolower($request->getString('folder', 'inbox'));
        if (!in_array($folder, MailRepository::VALID_FOLDERS, true)) {
            $folder = 'inbox';
        }
        $search = trim($request->getString('q', ''));
        $messages = $this->mailRepo->getMessages((string)$user['id'], $folder, $search);
        $counts = $this->mailRepo->getFolderCounts((string)$user['id']);
        $accounts = $this->mailRepo->getAccounts((string)$user['id']);
        $trustedSenders = $this->mailRepo->getTrustedSenders((string)$user['id']);

        $activeMessage = null;
        $activeJail = null;

        if ($request->wantsJson()) {
            return Response::json([
                'needs_claim' => false,
                'mail_domain' => $mailDomain,
                'mailbox' => $mailbox,
                'folder' => $folder,
                'counts' => $counts,
                'messages' => $messages,
                'accounts' => $accounts,
                'trusted_senders' => $trustedSenders,
                'active_jail' => $activeJail,
            ], 200, 'Mailbox messages retrieved.');
        }

        $html = $this->view->render('mail.index', [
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
            'search' => $search,
            'messages' => $messages,
            'counts' => $counts,
            'accounts' => $accounts,
            'trustedSenders' => $trustedSenders,
            'activeJail' => $activeJail,
            'activeMessage' => $activeMessage,
            'error' => $this->session ? $this->session->getFlash('mail_error') : null,
            'success' => $this->session ? $this->session->getFlash('mail_success') : null,
        ]);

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
        if (!in_array($folder, MailRepository::VALID_FOLDERS, true)) {
            $folder = 'inbox';
        }
        $search = trim($request->getString('q', ''));
        $messages = $this->mailRepo->getMessages((string)$user['id'], $folder, $search);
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

        try {
            $mailbox = $this->mailRepo->claimMailbox((string)$user['id'], $rawLocal);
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
        $externalAccount = null;
        if ($accountId !== '') {
            $externalAccount = $this->mailRepo->getAccountById((string)$user['id'], $accountId, true);
        }

        $senderAddress = $externalAccount ? $externalAccount['email_address'] : $mailbox['address'];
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

        // Deliver directly if recipient holds a Nexus mailbox (when using primary internal mailbox)
        $recipientMailbox = $externalAccount === null ? $this->mailRepo->getMailboxByAddress($to) : null;
        if ($recipientMailbox !== null) {
            $this->mailRepo->saveMessage([
                'owner_user_id' => $recipientMailbox['user_id'],
                'mailbox_address' => $recipientMailbox['address'],
                'folder' => 'inbox',
                'from_name' => $senderName,
                'from_address' => $senderAddress,
                'to_address' => $recipientMailbox['address'],
                'subject' => $subject,
                'body_text' => $bodyText,
                'account_id' => null,
                'is_external' => false,
                'is_read' => false,
            ], $scan);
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
                        $mailbox['address'],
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
        if (!in_array($redirectFolder, MailRepository::VALID_FOLDERS, true)) {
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
            case 'trash':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['folder' => 'trash']);
                break;
            case 'restore':
                $updated = $this->mailRepo->updateMessage((string)$user['id'], $id, ['folder' => 'inbox']);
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
            $this->validateExternalPort((int)($account['incoming_port'] ?? 993), $user, 'Incoming mail');
            $incomingPinnedIp = $this->validateExternalHost((string)$account['incoming_host'], $user);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422, 'SSRF_BLOCKED');
        }

        $syncedCount = 0;
        $fetchedCount = 0;
        $incomingProto = strtolower((string)($account['incoming_protocol'] ?? 'imap'));
        $allowSelfSigned = !empty($account['allow_self_signed']);

        try {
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
                    4.0,
                    $allowSelfSigned,
                    $incomingPinnedIp
                );
                if (function_exists('set_time_limit')) {
                    @set_time_limit(120);
                }
                $syncStart = microtime(true);

                $client->connect();
                $client->selectMailbox('INBOX');
                $unseenIds = $client->search('UNSEEN');

                $needsExtUpgrade = false;
                foreach ($this->mailRepo->getMessages((string)$user['id'], 'inbox', '') as $existingMsg) {
                    if (!empty($existingMsg['is_external']) && (string)($existingMsg['account_id'] ?? '') === $id && (int)($existingMsg['ext_v'] ?? 0) < 4) {
                        $needsExtUpgrade = true;
                        break;
                    }
                }

                if (empty($unseenIds)) {
                    $allIds = $client->search('ALL');
                    $unseenIds = array_slice($allIds, -15);
                } elseif ($needsExtUpgrade) {
                    $allIds = $client->search('ALL');
                    $recentAll = array_slice($allIds, -25);
                    $recentUnseen = array_slice($unseenIds, -15);
                    $unseenIds = array_values(array_unique(array_merge($recentAll, $recentUnseen)));
                } else {
                    $unseenIds = array_slice($unseenIds, -15);
                }
                // Process newest messages first cleanly within HTTP execution budget
                rsort($unseenIds, SORT_NUMERIC);
                foreach ($unseenIds as $num) {
                    if (microtime(true) - $syncStart > 50.0 && $syncedCount > 0) {
                        break;
                    }
                    $msg = $client->fetchMessage($num);
                    $msg = $client->fetchMessage($num);
                    if ($msg === null) {
                        continue;
                    }
                    $fetchedCount++;
                    if ($this->ingestExternalMessage($user, $mailbox, $account, $msg)) {
                        $syncedCount++;
                    }
                }
                $client->disconnect();
            }

            $this->mailRepo->updateAccountSyncTime((string)$user['id'], $id);
            $this->audit($request, (string)$user['id'], 'EXTERNAL_MAIL_SYNCED', 'mail_accounts', $id, null, [
                'account' => $account['name'],
                'synced_count' => $syncedCount,
                'fetched_count' => $fetchedCount,
            ]);

            if ($request->wantsJson()) {
                return Response::json([
                    'account_id' => $id,
                    'synced_count' => $syncedCount,
                    'fetched_count' => $fetchedCount,
                ], 200, "Synchronized {$syncedCount} new messages from {$account['name']}.");
            }

            if ($this->session !== null) {
                $this->session->flash('mail_success', "Synchronized {$syncedCount} new messages from {$account['name']}.");
            }
            return Response::redirect(Request::getAppBase() . '/mail/');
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

        $folder = $existing['folder'] ?? $legacyRecord['folder'] ?? ($scan['status'] === 'infected' ? 'quarantine' : 'inbox');
        $isRead = $existing['is_read'] ?? $legacyRecord['is_read'] ?? false;
        $isStarred = $existing['is_starred'] ?? $legacyRecord['is_starred'] ?? false;

        $this->mailRepo->saveMessage([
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
            'account_id' => $account['id'],
            'is_external' => true,
            'ext_v' => 4,
            'auth_results' => $msg['auth_results'] ?? [],
            'created_at' => $createdAt,
        ], $scan);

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


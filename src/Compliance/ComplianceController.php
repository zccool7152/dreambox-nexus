<?php
declare(strict_types=1);

namespace Nexus\Compliance;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Security\Session;
use Nexus\View\View;

/**
 * Regulatory Compliance & Standards Matrix Controller
 *
 * Serves real-time regulatory compliance matrices, live verification results,
 * and mandate breakdown across PCI-DSS, HIPAA, NIST CSF, GDPR, and OWASP.
 */
class ComplianceController
{
    private Database $db;
    private string $baseDir;
    private ?Auth $auth;

    public function __construct(Database $db, ?string $baseDir = null, ?Auth $auth = null)
    {
        $this->db = $db;
        $this->baseDir = $baseDir ?? dirname(__DIR__, 2);
        $this->auth = $auth;
    }

    public function index(Request $request): Response
    {
        $accept = $request->getHeader('accept', '');
        $format = $request->getString('format');
        $wantsJson = str_contains($accept, 'application/json') || $format === 'json';

        $sess = new Session($this->db);
        $auth = $this->auth ?? new Auth($sess, new Hasher(), $this->db);
        $user = $auth->user($request);
        $appBase = Request::getAppBase();

        if ($user === null) {
            if ($wantsJson || $request->wantsJson()) {
                return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
            }
            return Response::redirect($appBase . '/auth/login/');
        }

        if (!empty($user['must_change_password'])) {
            if ($wantsJson || $request->wantsJson()) {
                return Response::error('Password rotation required.', [], 403, [], $request->getTraceId());
            }
            return Response::redirect($appBase . '/auth/password/change/');
        }

        $roleMgr = new RoleManager($this->db);
        if (!$roleMgr->userHasPermission($user, 'compliance.view')) {
            return Response::error('Forbidden: compliance.view permission required.', [], 403, [], $request->getTraceId());
        }

        $verifier = new ComplianceVerifier($this->db, $this->baseDir . '/storage');
        $report = $verifier->getFullReport();

        // When accessed from a browser without explicit json format request, render HTML HUD
        if (!$wantsJson && str_contains($accept, 'text/html')) {
            $view = new View($this->baseDir . '/resources/views');
            $html = $view->render('compliance', [
                'report' => $report,
                'traceId' => $request->getTraceId(),
                'user' => $user,
                'currentUser' => $user,
                'appBase' => $appBase,
            ]);
            return Response::html($html);
        }

        return Response::json($report, 'Regulatory compliance matrix retrieved.', 200, [], $request->getTraceId());
    }
}


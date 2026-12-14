<?php
declare(strict_types=1);

namespace Nexus\Security;

use Nexus\Core\MiddlewareInterface;
use Nexus\Core\Request;
use Nexus\Core\Response;

/**
 * Defense-in-Depth Security Headers Middleware
 */
class Headers implements MiddlewareInterface
{
    private static string $currentNonce = '';
    private array $customHeaders;

    public function __construct(array $customHeaders = [])
    {
        $this->customHeaders = $customHeaders;
    }

    public static function getNonce(): string
    {
        return self::$currentNonce;
    }

    public function handle(Request $request, callable $next): Response
    {
        // 1. Generate dynamic, cryptographically secure CSP nonce per request
        self::$currentNonce = base64_encode(random_bytes(16));
        $requestNonceHeader = 'nonce-' . self::$currentNonce;

        // 2. Execute inner pipeline
        /** @var Response $response */
        $response = $next($request);

        // 3. Inject Security Headers
        $scriptSrc = "script-src 'self' '{$requestNonceHeader}';";
        $reportBase = str_replace(' ', '%20', \Nexus\Core\Request::getAppBase());
        $reportUri = $reportBase . '/api/v1/security/csp-reports';

        $headers = [
            'X-Frame-Options' => 'DENY',
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'camera=(), microphone=(), geolocation=()',
            'Content-Security-Policy' => "default-src 'self'; {$scriptSrc} style-src 'self' 'unsafe-inline'; img-src 'self' data: https://lh3.googleusercontent.com https://avatars.githubusercontent.com; font-src 'self'; frame-src 'self' about:; frame-ancestors 'none'; form-action 'self'; object-src 'none'; base-uri 'self'; report-uri {$reportUri};",
            'X-Permitted-Cross-Domain-Policies' => 'none',
        ];

        // Enable HSTS if request arrived over HTTPS (honor proxy header only from TRUSTED_PROXIES)
        $trustedRaw = (string)\Nexus\Core\Env::get('TRUSTED_PROXIES', '127.0.0.1,::1');
        $trustedProxies = array_filter(array_map('trim', explode(',', $trustedRaw)));
        $remoteAddr = $_SERVER['REMOTE_ADDR'] ?? '';
        $trustedProxyForward = $remoteAddr !== ''
            && in_array($remoteAddr, $trustedProxies, true)
            && strtolower((string)$request->getHeader('x-forwarded-proto', '')) === 'https';

        if (
            (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ||
            ($_SERVER['SERVER_PORT'] ?? 80) == 443 ||
            $trustedProxyForward
        ) {
            $headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains; preload';
        }

        foreach ($headers as $name => $val) {
            if ($response->getHeader($name) === null) {
                $response->setHeader($name, $val);
            }
        }

        foreach ($this->customHeaders as $name => $val) {
            $response->setHeader($name, $val);
        }

        return $response;
    }
}


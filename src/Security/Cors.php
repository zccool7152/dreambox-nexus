<?php
declare(strict_types=1);

namespace Nexus\Security;

use Nexus\Core\MiddlewareInterface;
use Nexus\Core\Request;
use Nexus\Core\Response;

/**
 * Strict CORS & Preflight Options Dispatcher
 */
class Cors implements MiddlewareInterface
{
    private array $allowedOrigins;
    private array $allowedMethods;
    private array $allowedHeaders;
    private bool $allowCredentials;

    public function __construct(
        ?array $allowedOrigins = null,
        array $allowedMethods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        array $allowedHeaders = ['Content-Type', 'Authorization', 'X-Requested-With', 'X-CSRF-Token', 'X-Request-Id'],
        bool $allowCredentials = true
    ) {
        if ($allowedOrigins !== null) {
            $this->allowedOrigins = $allowedOrigins;
        } else {
            $configured = trim((string)\Nexus\Core\Env::get('CORS_ALLOWED_ORIGINS', ''));
            if ($configured !== '') {
                $this->allowedOrigins = array_values(array_filter(array_map('trim', explode(',', $configured))));
            } else {
                $isProd = (string)\Nexus\Core\Env::get('APP_ENV', 'local') === 'production';
                $appUrl = trim((string)\Nexus\Core\Env::get('APP_URL', ''));
                $parsedOrigin = '';
                if ($appUrl !== '') {
                    $parts = parse_url($appUrl);
                    if (is_array($parts) && isset($parts['scheme'], $parts['host'])) {
                        $parsedOrigin = $parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
                    }
                }
                if ($parsedOrigin !== '') {
                    $this->allowedOrigins = [$parsedOrigin];
                } else {
                    $this->allowedOrigins = $isProd ? [] : ['http://localhost'];
                }
            }
        }
        $this->allowedMethods = $allowedMethods;
        $this->allowedHeaders = $allowedHeaders;
        $this->allowCredentials = $allowCredentials;
    }

    public function handle(Request $request, callable $next): Response
    {
        $origin = $request->getHeader('origin');

        // Check preflight OPTIONS request
        if ($request->getMethod() === 'OPTIONS') {
            $response = Response::noContent();
            $this->applyCorsHeaders($response, $origin);
            return $response;
        }

        /** @var Response $response */
        $response = $next($request);
        $this->applyCorsHeaders($response, $origin);

        return $response;
    }

    private function applyCorsHeaders(Response $response, ?string $origin): void
    {
        if ($origin === null || trim($origin) === '') {
            return;
        }

        $hasWildcard = in_array('*', $this->allowedOrigins, true);
        $isExplicitlyAllowed = in_array($origin, $this->allowedOrigins, true);

        if ($isExplicitlyAllowed) {
            $response->setHeader('Access-Control-Allow-Origin', $origin);
            $response->setHeader('Vary', 'Origin');
            $response->setHeader('Access-Control-Allow-Methods', implode(', ', $this->allowedMethods));
            $response->setHeader('Access-Control-Allow-Headers', implode(', ', $this->allowedHeaders));
            $response->setHeader('Access-Control-Max-Age', '86400');

            if ($this->allowCredentials) {
                $response->setHeader('Access-Control-Allow-Credentials', 'true');
            }
            return;
        }

        if ($hasWildcard && !$this->allowCredentials) {
            $response->setHeader('Access-Control-Allow-Origin', '*');
            $response->setHeader('Access-Control-Allow-Methods', implode(', ', $this->allowedMethods));
            $response->setHeader('Access-Control-Allow-Headers', implode(', ', $this->allowedHeaders));
            $response->setHeader('Access-Control-Max-Age', '86400');
        }
    }
}


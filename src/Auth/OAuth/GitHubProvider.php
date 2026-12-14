<?php
declare(strict_types=1);

namespace Nexus\Auth\OAuth;

use Nexus\Core\HttpClient;
use RuntimeException;

class GitHubProvider implements OAuthProviderInterface
{
    private array $config;
    private HttpClient $http;

    public function __construct(array $config, ?HttpClient $http = null)
    {
        $this->config = $config;
        $this->http = $http ?? new HttpClient(10, 3, false);
    }

    public function getName(): string
    {
        return 'github';
    }

    public function isMock(): bool
    {
        return !empty($this->config['mock_enabled'])
            && (string)\Nexus\Core\Env::get('APP_ENV', 'development') !== 'production';
    }

    public function getAuthorizationUrl(string $state, ?string $codeChallenge = null, ?string $nonce = null): string
    {
        if ($this->isMock()) {
            return $this->config['redirect_uri'] . '?code=mock_github_code&state=' . rawurlencode($state);
        }

        if (empty($this->config['client_id'])) {
            throw new RuntimeException("GitHub OAuth Client ID is not configured.");
        }

        $params = [
            'client_id' => $this->config['client_id'],
            'redirect_uri' => $this->config['redirect_uri'],
            'scope' => implode(' ', $this->config['scopes'] ?? ['read:user', 'user:email']),
            'state' => $state,
            'allow_signup' => 'true',
        ];
        if ($codeChallenge !== null && $codeChallenge !== '') {
            $params['code_challenge'] = $codeChallenge;
            $params['code_challenge_method'] = 'S256';
        }

        return ($this->config['authorize_url'] ?? 'https://github.com/login/oauth/authorize') . '?' . http_build_query($params);
    }

    public function handleCallback(string $code, ?string $codeVerifier = null): array
    {
        if ($this->isMock() && $code === 'mock_github_code') {
            return $this->getMockUser();
        }

        if (empty($this->config['client_id']) || empty($this->config['client_secret'])) {
            throw new RuntimeException("GitHub OAuth credentials are not configured.");
        }

        // 1. Exchange code for access token
        $tokenPayload = [
            'client_id' => $this->config['client_id'],
            'client_secret' => $this->config['client_secret'],
            'code' => $code,
            'redirect_uri' => $this->config['redirect_uri'],
        ];
        if ($codeVerifier !== null && $codeVerifier !== '') {
            $tokenPayload['code_verifier'] = $codeVerifier;
        }

        $tokenRes = $this->http->post(
            $this->config['token_url'] ?? 'https://github.com/login/oauth/access_token',
            $tokenPayload,
            [
                'Accept: application/json',
                'Content-Type: application/json',
                'User-Agent: Dreambox-Nexus-Core-OAuth-Client',
            ]
        );

        if ($tokenRes['status'] !== 200) {
            $errBody = json_decode($tokenRes['body'], true);
            $errCode = is_array($errBody) && is_string($errBody['error'] ?? null) ? $errBody['error'] : 'token_exchange_failed';
            throw new RuntimeException("GitHub OAuth token exchange failed (HTTP {$tokenRes['status']}, error={$errCode}).");
        }

        $tokenData = json_decode($tokenRes['body'], true);
        $accessToken = $tokenData['access_token'] ?? null;
        if (empty($accessToken)) {
            throw new RuntimeException("GitHub OAuth response missing access_token.");
        }

        // 2. Fetch User Profile
        $userRes = $this->http->get(
            $this->config['userinfo_url'] ?? 'https://api.github.com/user',
            [
                "Authorization: Bearer {$accessToken}",
                'User-Agent: Dreambox-Nexus-Core-OAuth-Client',
                'Accept: application/vnd.github.v3+json',
            ]
        );

        if ($userRes['status'] !== 200) {
            throw new RuntimeException("GitHub user profile lookup failed with status {$userRes['status']}.");
        }

        $userData = json_decode($userRes['body'], true);
        $email = null;

        // Always verify primary verified email ownership via /user/emails
        $emailRes = $this->http->get(
            $this->config['emails_url'] ?? 'https://api.github.com/user/emails',
            [
                "Authorization: Bearer {$accessToken}",
                'User-Agent: Dreambox-Nexus-Core-OAuth-Client',
                'Accept: application/vnd.github.v3+json',
            ]
        );

        if ($emailRes['status'] === 200) {
            $emails = json_decode($emailRes['body'], true);
            if (is_array($emails)) {
                foreach ($emails as $item) {
                    if (!empty($item['primary']) && !empty($item['verified']) && !empty($item['email'])) {
                        $email = (string)$item['email'];
                        break;
                    }
                }
            }
        }

        $normalizedEmail = strtolower(trim((string)($email ?? '')));
        if ($normalizedEmail === '') {
            throw new RuntimeException('GitHub account does not have a verified primary email address.');
        }

        return [
            'provider' => 'github',
            'provider_id' => (string)($userData['id'] ?? ''),
            'email' => $normalizedEmail,
            'name' => (string)($userData['name'] ?? $userData['login'] ?? 'GitHub User'),
            'avatar_url' => (string)($userData['avatar_url'] ?? ''),
        ];
    }

    public function getMockUser(): array
    {
        return [
            'provider' => 'github',
            'provider_id' => 'mock_gh_id_270040223',
            'email' => '270040223+zccool7152@users.noreply.github.com',
            'name' => 'zccool7152 (GitHub)',
            'avatar_url' => 'https://avatars.githubusercontent.com/u/270040223?v=4',
        ];
    }
}


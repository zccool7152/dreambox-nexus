<?php
declare(strict_types=1);

namespace Nexus\Auth\OAuth;

use Nexus\Core\HttpClient;
use RuntimeException;

class GoogleProvider implements OAuthProviderInterface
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
        return 'google';
    }

    public function isMock(): bool
    {
        return !empty($this->config['mock_enabled'])
            && (string)\Nexus\Core\Env::get('APP_ENV', 'development') !== 'production';
    }

    public function getAuthorizationUrl(string $state, ?string $codeChallenge = null, ?string $nonce = null): string
    {
        if ($this->isMock()) {
            return $this->config['redirect_uri'] . '?code=mock_google_code&state=' . rawurlencode($state);
        }

        if (empty($this->config['client_id'])) {
            throw new RuntimeException("Google OAuth Client ID is not configured.");
        }

        $params = [
            'client_id' => $this->config['client_id'],
            'redirect_uri' => $this->config['redirect_uri'],
            'response_type' => 'code',
            'scope' => implode(' ', $this->config['scopes'] ?? ['openid', 'email', 'profile']),
            'state' => $state,
            'access_type' => 'online',
            'prompt' => 'select_account',
        ];
        if ($codeChallenge !== null && $codeChallenge !== '') {
            $params['code_challenge'] = $codeChallenge;
            $params['code_challenge_method'] = 'S256';
        }
        if ($nonce !== null && $nonce !== '') {
            $params['nonce'] = $nonce;
        }

        return ($this->config['authorize_url'] ?? 'https://accounts.google.com/o/oauth2/v2/auth') . '?' . http_build_query($params);
    }

    public function handleCallback(string $code, ?string $codeVerifier = null): array
    {
        if ($this->isMock() && $code === 'mock_google_code') {
            return $this->getMockUser();
        }

        if (empty($this->config['client_id']) || empty($this->config['client_secret'])) {
            throw new RuntimeException("Google OAuth credentials are not configured.");
        }

        // 1. Exchange authorization code for access token
        $tokenPayload = [
            'code' => $code,
            'client_id' => $this->config['client_id'],
            'client_secret' => $this->config['client_secret'],
            'redirect_uri' => $this->config['redirect_uri'],
            'grant_type' => 'authorization_code',
        ];
        if ($codeVerifier !== null && $codeVerifier !== '') {
            $tokenPayload['code_verifier'] = $codeVerifier;
        }

        $tokenRes = $this->http->post(
            $this->config['token_url'] ?? 'https://oauth2.googleapis.com/token',
            $tokenPayload,
            ['Content-Type: application/x-www-form-urlencoded']
        );

        if ($tokenRes['status'] !== 200) {
            $errBody = json_decode($tokenRes['body'], true);
            $errCode = is_array($errBody) && is_string($errBody['error'] ?? null) ? $errBody['error'] : 'token_exchange_failed';
            throw new RuntimeException("Google OAuth token exchange failed (HTTP {$tokenRes['status']}, error={$errCode}).");
        }

        $tokenData = json_decode($tokenRes['body'], true);
        $accessToken = $tokenData['access_token'] ?? null;
        if (empty($accessToken)) {
            throw new RuntimeException("Google OAuth response missing access_token.");
        }

        // 2. Fetch User Profile
        $userRes = $this->http->get(
            $this->config['userinfo_url'] ?? 'https://openidconnect.googleapis.com/v1/userinfo',
            ["Authorization: Bearer {$accessToken}"]
        );

        if ($userRes['status'] !== 200) {
            throw new RuntimeException("Google user profile lookup failed with status {$userRes['status']}.");
        }

        $userData = json_decode($userRes['body'], true);
        if (!is_array($userData) || ($userData['email_verified'] ?? false) !== true || trim((string)($userData['email'] ?? '')) === '') {
            throw new RuntimeException('Google account must expose a verified email address.');
        }

        return [
            'provider' => 'google',
            'provider_id' => (string)($userData['sub'] ?? ''),
            'email' => strtolower(trim((string)($userData['email'] ?? ''))),
            'name' => (string)($userData['name'] ?? 'Google User'),
            'avatar_url' => (string)($userData['picture'] ?? ''),
        ];
    }

    public function getMockUser(): array
    {
        return [
            'provider' => 'google',
            'provider_id' => 'mock_google_sub_' . substr(md5('oauth-mock@example.com'), 0, 12),
            'email' => 'oauth-mock@example.com',
            'name' => 'OAuth Mock Member (Google)',
            'avatar_url' => 'https://lh3.googleusercontent.com/a/default-user',
        ];
    }
}


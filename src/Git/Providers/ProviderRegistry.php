<?php
declare(strict_types=1);

namespace Nexus\Git\Providers;

use InvalidArgumentException;
use Nexus\Git\GitProviderInterface;

/**
 * Extensible Git Provider Registry
 *
 * Resolves 'github' and 'generic' out of the box, and supports extensible
 * registration for 'gitlab', 'gitea', 'bitbucket', etc., falling back cleanly
 * to GenericGitProvider when no dedicated REST adapter is registered.
 */
class ProviderRegistry
{
    public const KNOWN_PROVIDERS = ['github', 'gitlab', 'gitea', 'bitbucket', 'generic'];

    /** @var array<string, GitProviderInterface> */
    private array $providers = [];

    public function __construct(?GitHubProvider $github = null, ?GenericGitProvider $generic = null)
    {
        $this->register('github', $github ?? new GitHubProvider());
        $this->register('generic', $generic ?? new GenericGitProvider());
    }

    public function register(string $name, GitProviderInterface $provider): void
    {
        $key = strtolower(trim($name));
        if ($key === '' || preg_match('/^[a-z0-9_-]{2,32}$/', $key) !== 1) {
            throw new InvalidArgumentException("Invalid Git provider name: '{$name}'.");
        }
        $this->providers[$key] = $provider;
    }

    public function resolve(string $providerName): GitProviderInterface
    {
        $key = strtolower(trim($providerName));
        if (isset($this->providers[$key])) {
            return $this->providers[$key];
        }

        if (in_array($key, self::KNOWN_PROVIDERS, true)) {
            return $this->providers['generic'];
        }

        throw new InvalidArgumentException("Unsupported Git provider: '{$providerName}'.");
    }

    /**
     * @return string[]
     */
    public function supportedProviders(): array
    {
        return array_values(array_unique(array_merge(self::KNOWN_PROVIDERS, array_keys($this->providers))));
    }

    public function isSupported(string $providerName): bool
    {
        $key = strtolower(trim($providerName));
        return isset($this->providers[$key]) || in_array($key, self::KNOWN_PROVIDERS, true);
    }
}

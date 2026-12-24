<?php
declare(strict_types=1);

namespace Nexus\Panel;

use Nexus\Database\Database;

/**
 * DBPanel Dedicated Database Wrapper (MongoDB 8.0 `dbpanel`)
 *
 * Isolates DBPanel metadata, Audit Ledger, and Secrets Vault inside a dedicated
 * MongoDB database with least-privilege credentials separate from Nexus Core.
 */
class PanelDatabase
{
    /** @var array<string, mixed> */
    private array $config;
    private ?Database $connection = null;

    /**
     * @param array<string, mixed>|null $config
     */
    public function __construct(?array $config = null)
    {
        if ($config === null) {
            $panelConfigFile = dirname(__DIR__, 2) . '/config/panel.php';
            $loaded = is_file($panelConfigFile) ? require $panelConfigFile : [];
            $config = is_array($loaded['database'] ?? null) ? $loaded['database'] : [];
        }

        $this->config = $config;
    }

    public function getConnection(): Database
    {
        if ($this->connection === null) {
            $this->connection = new Database($this->config);
        }

        return $this->connection;
    }

    public function getDatabaseName(): string
    {
        return (string)($this->config['database'] ?? 'dbpanel');
    }

    public function getDriver(): string
    {
        return (string)($this->config['driver'] ?? 'mongodb');
    }

    public function isAlive(): bool
    {
        try {
            return $this->getConnection()->isAlive();
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Return safe, redacted connection metadata (never includes password).
     *
     * @return array<string, mixed>
     */
    public function getRedactedConfig(): array
    {
        $password = (string)($this->config['password'] ?? '');

        return [
            'driver' => $this->getDriver(),
            'host' => (string)($this->config['host'] ?? '127.0.0.1'),
            'port' => (int)($this->config['port'] ?? 27017),
            'database' => $this->getDatabaseName(),
            'username' => (string)($this->config['username'] ?? ''),
            'auth_source' => (string)($this->config['auth_source'] ?? $this->getDatabaseName()),
            'password_configured' => $password !== '',
        ];
    }
}

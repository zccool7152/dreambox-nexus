<?php
declare(strict_types=1);

namespace Database\Seeders;

use Nexus\Auth\UserRepository;
use Nexus\Core\Env;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Database\Seeder;

/**
 * Primary Database Seeder
 */
class DatabaseSeeder extends Seeder
{
    public function run(Database $db): void
    {
        if (PHP_SAPI !== 'cli') {
            throw new \RuntimeException('Database seeder may only be executed from CLI.');
        }

        // Baseline initial seed logic (e.g. initial consent purposes, default settings)
        if ($db->getDriver() === 'mongodb') {
            $db->mongoUpdate(
                'cache_store',
                ['cache_key' => 'nexus:system:initialized'],
                ['$set' => ['cache_key' => 'nexus:system:initialized', 'cache_value' => '1', 'expiration' => time() + (365 * 86400)]],
                ['upsert' => true]
            );
        } else {
            $db->execute("INSERT IGNORE INTO cache_store (cache_key, cache_value, expiration) VALUES ('nexus:system:initialized', '1', ?)", [
                time() + (365 * 86400)
            ]);
        }

        // Explicitly bootstrap a SuperAdmin account only when none exists
        $userRepo = new UserRepository($db, new Hasher());
        $existingAdmins = array_filter(
            $userRepo->all(),
            static fn(array $u): bool => in_array('SuperAdmin', (array)($u['roles'] ?? []), true)
        );
        if (empty($existingAdmins)) {
            $configuredPassword = trim((string)Env::get('ADMIN_BOOTSTRAP_PASSWORD', ''));
            $generated = $configuredPassword === '';
            $initialPassword = $generated ? bin2hex(random_bytes(16)) . '!' : $configuredPassword;

            $userRepo->create([
                'id' => 'usr_admin_tim',
                'email' => 'admin@nexus.local',
                'name' => 'Timothy Dunn',
                'username' => 'nexus_admin',
                'password' => $initialPassword,
                'auth_provider' => 'email',
                'status' => 'active',
                'roles' => ['SuperAdmin'],
                'groups' => ['SecOps'],
                'is_2fa_enabled' => false,
                'must_change_password' => true,
            ]);

            if ($generated) {
                echo "  [Seeder] Created SuperAdmin 'admin@nexus.local' with generated one-time password: {$initialPassword}\n";
            }
        }
    }
}

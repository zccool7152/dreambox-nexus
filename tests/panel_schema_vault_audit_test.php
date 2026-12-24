<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

$passed = 0;
$failed = 0;

$assert = static function (string $label, bool $condition, string $detail = '') use (&$passed, &$failed): void {
    if ($condition) {
        $passed++;
        echo "  \033[0;32m✔\033[0m {$label}\n";
    } else {
        $failed++;
        echo "  \033[0;31m✘\033[0m {$label}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
};

$throwsCompliance = static function (callable $fn): bool {
    try {
        $fn();
        return false;
    } catch (\RuntimeException $e) {
        return str_contains($e->getMessage(), 'Compliance Violation');
    }
};

echo "\n\033[1;36mDBPanel Schema, Audit Ledger & Secrets Vault Test Suite (DBPANEL-8)\033[0m\n\n";

// 1. PanelSchemaManager definitions (12 collections + unique/compound indexes)
$defs = \Nexus\Panel\PanelSchemaManager::definitions();
$expectedColls = [
    'panel_tenants',
    'panel_role_contexts',
    'panel_domains',
    'panel_vhosts',
    'panel_ssl_certs',
    'panel_cf_tunnels',
    'panel_cf_dns_records',
    'panel_dns_sync_jobs',
    'panel_mailboxes',
    'panel_backups',
    'panel_secrets_vault',
    'panel_audit_ledger',
];
$assert('PanelSchemaManager defines all 12 core collections', array_keys($defs) === $expectedColls);
$totalIndexes = 0;
$allHaveUniqueId = true;
foreach ($defs as $coll => $idxs) {
    $totalIndexes += count($idxs);
    $foundUniqueId = false;
    foreach ($idxs as $idx) {
        if (($idx['key'] ?? null) === ['id' => 1] && !empty($idx['unique'])) {
            $foundUniqueId = true;
        }
    }
    if (!$foundUniqueId) {
        $allHaveUniqueId = false;
    }
}
$assert('All 12 collections declare a unique id index', $allHaveUniqueId && $totalIndexes >= 36, "total_indexes={$totalIndexes}");

// 2. Database immutability guards for panel_audit_ledger
$dbGuard = new \Nexus\Database\Database(['driver' => 'mongodb', 'database' => 'dbpanel']);
$assert('Database::mongoUpdate blocks panel_audit_ledger', $throwsCompliance(static fn () => $dbGuard->mongoUpdate('panel_audit_ledger', ['seq' => 1], ['$set' => ['actor' => 'evil']])));
$assert('Database::mongoDelete blocks panel_audit_ledger', $throwsCompliance(static fn () => $dbGuard->mongoDelete('panel_audit_ledger', ['seq' => 1])));
$assert('Database::mongoCommand blocks update on panel_audit_ledger', $throwsCompliance(static fn () => $dbGuard->mongoCommand(['update' => 'panel_audit_ledger', 'updates' => []])));
$assert('Database::mongoCommand blocks delete on panel_audit_ledger', $throwsCompliance(static fn () => $dbGuard->mongoCommand(['delete' => 'dbpanel.panel_audit_ledger', 'deletes' => []])));
$assert('Database::mongoCommand blocks drop on panel_audit_ledger', $throwsCompliance(static fn () => $dbGuard->mongoCommand(['drop' => 'panel_audit_ledger'])));
$assert('Database::mongoCommand blocks findAndModify on panel_audit_ledger', $throwsCompliance(static fn () => $dbGuard->mongoCommand(['findAndModify' => 'panel_audit_ledger'])));
$assert('Database::mongoCommand blocks renameCollection on panel_audit_ledger', $throwsCompliance(static fn () => $dbGuard->mongoCommand(['renameCollection' => 'dbpanel.panel_audit_ledger'])));

$sqlGuard = new \Nexus\Database\Database(['driver' => 'sqlite', 'database' => ':memory:']);
$assert('Database::query blocks SQL UPDATE on panel_audit_ledger', $throwsCompliance(static fn () => $sqlGuard->query('UPDATE panel_audit_ledger SET actor = ?', ['evil'])));
$assert('Database::query blocks SQL DELETE on panel_audit_ledger', $throwsCompliance(static fn () => $sqlGuard->query('DELETE FROM panel_audit_ledger WHERE seq = 1')));

// 3. Append-only hash-chained AuditLedger
$tmpDir = sys_get_temp_dir() . '/dbpanel_d8_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$auditFile = $tmpDir . '/audit_ledger.jsonl';
$vaultFile = $tmpDir . '/secrets_vault.json';

$ledger = new \Nexus\Panel\AuditLedger(null, $auditFile);
$e1 = $ledger->record([
    'actor' => 'usr_admin_tim',
    'action' => 'vhost.reload',
    'target' => 'vhost:example.test',
    'diff' => ['port' => 443, 'tls' => true],
    'syntax_check' => 'pass',
    'exit_code' => 0,
    'trace_id' => 'trc_001',
    'tier' => 2,
    'metadata' => ['api_token' => 'MUST_BE_REDACTED_12345', 'note' => 'ok'],
]);
$e2 = $ledger->record([
    'actor' => 'usr_admin_tim',
    'action' => 'vhost.reload',
    'target' => 'vhost:example.test',
    'diff' => ['tls' => true, 'port' => 443],
    'syntax_check' => 'fail',
    'exit_code' => 1,
    'trace_id' => 'trc_002',
    'tier' => 2,
]);
$assert('AuditLedger records all mandatory Privilege Matrix fields',
    isset($e1['timestamp'], $e1['actor'], $e1['action'], $e1['target'], $e1['diff_hash'], $e1['syntax_check'], $e1['exit_code'], $e1['trace_id'], $e1['prev_hash'], $e1['entry_hash'])
        && strlen((string)$e1['diff_hash']) === 64
        && $e1['prev_hash'] === \Nexus\Panel\AuditLedger::GENESIS_HASH
        && $e2['prev_hash'] === $e1['entry_hash']
);
$assert('AuditLedger canonical diff_hash is key-order independent', $e1['diff_hash'] === $e2['diff_hash']);
$assert('AuditLedger redacts secret-like metadata keys', ($e1['metadata']['api_token'] ?? '') === '[REDACTED]');
$assert('AuditLedger exposes no update() or delete() methods', !method_exists($ledger, 'update') && !method_exists($ledger, 'delete'));
$chainOk = $ledger->verifyChain();
$assert('AuditLedger::verifyChain() passes intact chain', $chainOk['valid'] === true && $chainOk['checked'] === 2);

// 4. Encrypted SecretsVault (AES-256-GCM + AAD + Global API Key block + Audit integration)
$masterKey = 'base64:' . base64_encode(random_bytes(32));
$vault = new \Nexus\Panel\SecretsVault(null, $masterKey, $ledger, $vaultFile);

$globalBlocked = false;
try {
    $vault->storeSecret([
        'tenant_id' => 'tnt_alpha',
        'provider' => 'cloudflare',
        'name' => 'bad_global',
        'scope' => 'global_api_key',
        'value' => 'should_be_blocked',
    ], 'usr_admin_tim', 'trc_003');
} catch (\InvalidArgumentException) {
    $globalBlocked = true;
}
$assert('SecretsVault rejects Cloudflare Global API Keys', $globalBlocked);

$cfSecretVal = 'cf_scoped_bearer_token_test_99887766';
$cfMeta = $vault->storeSecret([
    'tenant_id' => 'tnt_alpha',
    'provider' => 'cloudflare',
    'name' => 'dns_zone_token',
    'scope' => 'zone:dns:edit',
    'ip_conditions' => ['192.0.2.10/32'],
    'expires_at' => '2027-12-31T00:00:00Z',
    'value' => $cfSecretVal,
], 'usr_admin_tim', 'trc_004');

$pxSecretVal = 'pve_scoped_token_test_445566';
$pxMeta = $vault->storeSecret([
    'tenant_id' => 'tnt_alpha',
    'provider' => 'proxmox',
    'name' => 'cluster_read',
    'scope' => 'vm:audit',
    'value' => $pxSecretVal,
], 'usr_admin_tim', 'trc_005');

$rawVaultOnDisk = (string)file_get_contents($vaultFile);
$assert('SecretsVault never stores plaintext tokens on disk', !str_contains($rawVaultOnDisk, $cfSecretVal) && !str_contains($rawVaultOnDisk, $pxSecretVal));
$assert('SecretsVault::toPublicArray strips ciphertext & raw value', !array_key_exists('ciphertext', $cfMeta) && !array_key_exists('value', $cfMeta) && $cfMeta['has_value'] === true);
$assert('SecretsVault round-trips Cloudflare scoped token', $vault->decryptSecret($cfMeta['id'], 'usr_admin_tim', 'trc_006') === $cfSecretVal);
$assert('SecretsVault round-trips Proxmox scoped token', $vault->decryptSecret($pxMeta['id'], 'usr_admin_tim', 'trc_007') === $pxSecretVal);

$list = $vault->listSecrets('tnt_alpha', 'cloudflare');
$assert('SecretsVault::listSecrets filters accurately and omits ciphertext', count($list) === 1 && !array_key_exists('ciphertext', $list[0]));

// Rotate
$cfRotated = 'cf_scoped_bearer_token_rotated_112233';
$rotMeta = $vault->rotateSecret($cfMeta['id'], $cfRotated, 'usr_admin_tim', '2028-06-30T00:00:00Z', 'trc_008');
$assert('SecretsVault::rotateSecret increments key_version and updates plaintext', $rotMeta['key_version'] === 2 && $vault->decryptSecret($cfMeta['id'], 'usr_admin_tim', 'trc_009') === $cfRotated);

// Tampered ciphertext rejection
$vaultRecords = json_decode((string)file_get_contents($vaultFile), true);
$origCipher = $vaultRecords[0]['ciphertext'];
$rawCt = base64_decode($origCipher, true);
$tamperedCt = base64_encode(substr($rawCt, 0, -1) . chr(ord($rawCt[strlen($rawCt) - 1]) ^ 0xFF));
$vaultRecords[0]['ciphertext'] = $tamperedCt;
file_put_contents($vaultFile, json_encode($vaultRecords));
$tamperFailed = false;
try {
    $vault->decryptSecret($cfMeta['id'], 'usr_admin_tim', 'trc_010', false);
} catch (\RuntimeException) {
    $tamperFailed = true;
}
$assert('SecretsVault detects tampered ciphertext via AEAD tag', $tamperFailed);

// AAD cross-tenant transplant rejection
$vaultRecords[0]['ciphertext'] = $origCipher;
$vaultRecords[0]['tenant_id'] = 'tnt_evil';
file_put_contents($vaultFile, json_encode($vaultRecords));
$aadFailed = false;
try {
    $vault->decryptSecret($cfMeta['id'], 'usr_admin_tim', 'trc_011', false);
} catch (\RuntimeException) {
    $aadFailed = true;
}
$assert('SecretsVault rejects cross-tenant AAD transplant', $aadFailed);

// Restore tenant_id and test revocation
$vaultRecords[0]['tenant_id'] = 'tnt_alpha';
file_put_contents($vaultFile, json_encode($vaultRecords));
$revMeta = $vault->revokeSecret($cfMeta['id'], 'usr_admin_tim', 'trc_012');
$revBlocked = false;
try {
    $vault->decryptSecret($cfMeta['id'], 'usr_admin_tim', 'trc_013', false);
} catch (\RuntimeException) {
    $revBlocked = true;
}
$assert('SecretsVault::revokeSecret wipes ciphertext and blocks decryption', $revMeta['is_revoked'] === true && $revMeta['has_value'] === false && $revBlocked);

// Verify full audit chain remained valid across all vault operations
$chainAfterVault = $ledger->verifyChain();
$assert('AuditLedger hash chain remains intact across all vault mutations', $chainAfterVault['valid'] === true && $chainAfterVault['checked'] >= 8, "checked={$chainAfterVault['checked']}");

// Tamper audit ledger line and confirm verifyChain catches it
$lines = file($auditFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
$first = json_decode((string)$lines[0], true);
$first['actor'] = 'tampered_actor';
$lines[0] = json_encode($first);
file_put_contents($auditFile, implode("\n", $lines) . "\n");
$chainBroken = $ledger->verifyChain();
$assert('AuditLedger::verifyChain() catches tampered entry', $chainBroken['valid'] === false && $chainBroken['broken_at_seq'] === 1);

// Cleanup
@unlink($auditFile);
@unlink($vaultFile);
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);

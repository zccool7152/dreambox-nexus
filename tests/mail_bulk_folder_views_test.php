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

use Nexus\Mail\MailRepository;
use Nexus\Mail\MailWorkspaceRepository;

$passed = 0;
$failed = 0;
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  \033[0;32m✔\033[0m {$label}\n";
    } else {
        $failed++;
        echo "  \033[0;31m✘\033[0m {$label}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
};

echo "\n\033[1;36mWebmail Bulk Actions & Dynamic Folder Views Test Suite (NEXUS-66)\033[0m\n\n";

$tmpDir = sys_get_temp_dir() . '/nexus_mail_fv_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$repo = new MailWorkspaceRepository(null, $tmpDir);

$fld = $repo->createFolder('usr_test', 'Promotions', '#0284c7', [
    'show_as_tab' => true,
    'include_archived' => false,
    'match_mode' => 'any',
    'filter_rules' => [
        ['field' => 'subject', 'operator' => 'contains', 'value' => 'sale'],
        ['field' => 'domain', 'operator' => 'equals', 'value' => 'deals.example'],
    ],
]);

$assert('createFolder persists show_as_tab, include_archived=false, match_mode=any & filter_rules',
    ($fld['show_as_tab'] ?? false) === true
    && ($fld['include_archived'] ?? true) === false
    && ($fld['match_mode'] ?? '') === 'any'
    && count($fld['filter_rules'] ?? []) === 2
);

$msgs = [
    ['id' => 'm1', 'folder' => 'inbox', 'subject' => 'Big Sale Today', 'from_address' => 'news@shop.example', 'from_name' => 'Shop', 'to_address' => 'u@public.example', 'body_text' => '', 'created_at' => '2026-12-24 10:00:00'],
    ['id' => 'm2', 'folder' => 'archive', 'subject' => 'Old Flash Sale', 'from_address' => 'news@deals.example', 'from_name' => 'Deals', 'to_address' => 'u@public.example', 'body_text' => '', 'created_at' => '2026-12-20 10:00:00'],
    ['id' => 'm3', 'folder' => 'trash', 'subject' => 'Trashed Sale', 'from_address' => 'news@deals.example', 'from_name' => 'Deals', 'to_address' => 'u@public.example', 'body_text' => '', 'created_at' => '2026-12-22 10:00:00'],
    ['id' => 'm4', 'folder' => 'folder:' . $fld['id'], 'subject' => 'Filed Manually', 'from_address' => 'hi@other.example', 'from_name' => 'Other', 'to_address' => 'u@public.example', 'body_text' => '', 'created_at' => '2026-12-23 10:00:00'],
    ['id' => 'm5', 'folder' => 'inbox', 'subject' => 'Project Update', 'from_address' => 'boss@work.example', 'from_name' => 'Boss', 'to_address' => 'u@public.example', 'body_text' => '', 'created_at' => '2026-12-24 11:00:00'],
];

$resNoArch = $repo->resolveFolderViewMessages('usr_test', $fld, $msgs, '');
$idsNoArch = array_column($resNoArch, 'id');
$assert('resolveFolderViewMessages excludes archive when include_archived=false & always excludes trash',
    $idsNoArch === ['m1', 'm4'],
    'got=' . implode(',', $idsNoArch)
);

$fldArch = $repo->renameFolder('usr_test', $fld['id'], 'Promotions', '#0284c7', ['include_archived' => true]);
$assert('renameFolder toggles include_archived=true & preserves rules',
    ($fldArch['include_archived'] ?? false) === true && count($fldArch['filter_rules'] ?? []) === 2
);

$resWithArch = $repo->resolveFolderViewMessages('usr_test', $fldArch, $msgs, '');
$idsWithArch = array_column($resWithArch, 'id');
$assert('resolveFolderViewMessages includes matching archived mail when include_archived=true (never trash)',
    $idsWithArch === ['m1', 'm4', 'm2'],
    'got=' . implode(',', $idsWithArch)
);

$resSearch = $repo->resolveFolderViewMessages('usr_test', $fldArch, $msgs, 'flash');
$assert('resolveFolderViewMessages applies search filter', array_column($resSearch, 'id') === ['m2']);

$badRules = MailWorkspaceRepository::sanitizeFolderFilterRules([
    ['field' => 'invalid', 'operator' => 'contains', 'value' => 'x'],
    ['field' => 'from', 'operator' => 'contains', 'value' => '   '],
    ['field' => 'from', 'operator' => 'regex', 'value' => 'abc'],
    ['field' => 'subject', 'operator' => 'starts_with', 'value' => 'Invoice'],
]);
$assert('sanitizeFolderFilterRules drops invalid fields/operators/empty values',
    count($badRules) === 1 && $badRules[0]['value'] === 'Invoice'
);

// Cleanup workspace dir
foreach ((array)@scandir($tmpDir) as $e) { if ($e !== '.' && $e !== '..') { @unlink($tmpDir . '/' . $e); } }
@rmdir($tmpDir);

// ── NEXUS-70: Batch bulkUpdateMessages & bulkDeleteMessagesForever ───────────
if (getenv('APP_KEY') === false || trim((string)getenv('APP_KEY')) === '') {
    putenv('APP_KEY=' . str_repeat('a', 64));
}
$tmpBulkDir = sys_get_temp_dir() . '/nexus_mail_bulk_' . bin2hex(random_bytes(6));
mkdir($tmpBulkDir, 0700, true);
$mailRepo = new MailRepository(null, $tmpBulkDir);
$mailRepo->saveMessage([
    'id' => 'msg_bulk_1',
    'owner_user_id' => 'usr_a',
    'mailbox_address' => 'a@nexus.local',
    'folder' => 'inbox',
    'from_name' => 'Sender',
    'from_address' => 's@example.test',
    'to_address' => 'a@nexus.local',
    'subject' => 'One',
    'body_text' => 'Body 1',
    'body_html' => '<p>Body 1</p>',
    'is_read' => false,
]);
$mailRepo->saveMessage([
    'id' => 'msg_bulk_2',
    'owner_user_id' => 'usr_a',
    'mailbox_address' => 'a@nexus.local',
    'folder' => 'inbox',
    'from_name' => 'Sender',
    'from_address' => 's@example.test',
    'to_address' => 'a@nexus.local',
    'subject' => 'Two',
    'body_text' => 'Body 2',
    'body_html' => '<p>Body 2</p>',
    'is_read' => false,
]);
$mailRepo->saveMessage([
    'id' => 'msg_bulk_other',
    'owner_user_id' => 'usr_b',
    'mailbox_address' => 'b@nexus.local',
    'folder' => 'inbox',
    'from_name' => 'Sender',
    'from_address' => 's@example.test',
    'to_address' => 'b@nexus.local',
    'subject' => 'Other User',
    'body_text' => 'Body B',
    'body_html' => '<p>Body B</p>',
    'is_read' => false,
]);

$archivedCnt = $mailRepo->bulkUpdateMessages('usr_a', ['msg_bulk_1', 'msg_bulk_2', 'msg_bulk_other'], [
    'folder' => 'archive',
    'archived_at' => '2026-12-25 01:00:00',
    'is_read' => true,
]);
$assert('bulkUpdateMessages updates only owner messages in one pass',
    $archivedCnt === 2
    && ($mailRepo->getMessage('usr_a', 'msg_bulk_1')['folder'] ?? '') === 'archive'
    && ($mailRepo->getMessage('usr_a', 'msg_bulk_2')['is_read'] ?? false) === true
    && ($mailRepo->getMessage('usr_b', 'msg_bulk_other')['folder'] ?? '') === 'inbox'
);

$deletedCnt = $mailRepo->bulkDeleteMessagesForever('usr_a', ['msg_bulk_1', 'msg_bulk_2', 'msg_bulk_other']);
$assert('bulkDeleteMessagesForever deletes only owner messages',
    $deletedCnt === 2
    && $mailRepo->getMessage('usr_a', 'msg_bulk_1') === null
    && $mailRepo->getMessage('usr_a', 'msg_bulk_2') === null
    && $mailRepo->getMessage('usr_b', 'msg_bulk_other') !== null
);

foreach ((array)@scandir($tmpBulkDir) as $e) { if ($e !== '.' && $e !== '..') { @unlink($tmpBulkDir . '/' . $e); } }
@rmdir($tmpBulkDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);

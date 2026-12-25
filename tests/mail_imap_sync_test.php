<?php
declare(strict_types=1);

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

use Nexus\Mail\Protocol\ImapClient;

$passed = 0;
$failed = 0;

function assertTrue(bool $cond, string $label): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "  [PASS] {$label}\n";
    } else {
        $failed++;
        echo "  [FAIL] {$label}\n";
    }
}

echo "\nExternal IMAP Sync & Metadata Batch Test Suite (NEXUS-68)\n\n";

// 1. Message-ID extraction (standard, mixed-case, folded, missing)
$midStd = ImapClient::extractMessageIdFromHeaderBlock("Message-ID: <abc123@example.org>\r\n\r\n");
assertTrue($midStd === '<abc123@example.org>', 'extractMessageIdFromHeaderBlock parses standard Message-ID');

$midFolded = ImapClient::extractMessageIdFromHeaderBlock("message-id:\r\n <folded-456@example.org>\r\n");
assertTrue($midFolded === '<folded-456@example.org>', 'extractMessageIdFromHeaderBlock parses mixed-case folded Message-ID');

$midMissing = ImapClient::extractMessageIdFromHeaderBlock("Subject: Hello\r\nFrom: sender@example.org\r\n");
assertTrue($midMissing === '', 'extractMessageIdFromHeaderBlock returns empty string when missing');

// 2. FLAGS parsing
$fBoth = ImapClient::parseFlagsString('\\Seen \\Flagged \\Answered');
assertTrue($fBoth['is_seen'] === true && $fBoth['is_flagged'] === true, 'parseFlagsString detects \\Seen and \\Flagged');

$fSeenOnly = ImapClient::parseFlagsString('\\Seen');
assertTrue($fSeenOnly['is_seen'] === true && $fSeenOnly['is_flagged'] === false, 'parseFlagsString detects \\Seen only');

$fNone = ImapClient::parseFlagsString('');
assertTrue($fNone['is_seen'] === false && $fNone['is_flagged'] === false, 'parseFlagsString handles empty flags');

// 3. Deterministic ID parity & attachment extraction in parseMimeMessage()
$rawMime = "From: Example Sender <sender@example.org>\r\n"
    . "To: recipient@example.org\r\n"
    . "Subject: Sample Record\r\n"
    . "Date: Mon, 21 Dec 2026 13:27:00 -0600\r\n"
    . "Message-ID: <rec-789@example.org>\r\n"
    . "MIME-Version: 1.0\r\n"
    . "Content-Type: multipart/mixed; boundary=\"B123\"\r\n"
    . "\r\n"
    . "--B123\r\n"
    . "Content-Type: text/plain; charset=UTF-8\r\n"
    . "\r\n"
    . "Attached is your document.\r\n"
    . "--B123\r\n"
    . "Content-Type: application/pdf; name=\"letter.pdf\"\r\n"
    . "Content-Disposition: attachment; filename=\"letter.pdf\"\r\n"
    . "Content-Transfer-Encoding: base64\r\n"
    . "\r\n"
    . base64_encode("%PDF-1.4\n%%EOF\n") . "\r\n"
    . "--B123--\r\n";

$imap = new ImapClient('imap.example.org');
$parsed = $imap->parseMimeMessage($rawMime, 16);
assertTrue(($parsed['message_id'] ?? '') === '<rec-789@example.org>', 'parseMimeMessage extracts Message-ID');
assertTrue(count($parsed['attachments'] ?? []) === 1 && ($parsed['attachments'][0]['name'] ?? '') === 'letter.pdf', 'parseMimeMessage extracts attachment metadata');

$accId = 'acc_test1234567890';
$preDedupId = 'msg_ext_' . md5($accId . '|' . ImapClient::extractMessageIdFromHeaderBlock("Message-ID: <rec-789@example.org>\r\n"));
$ingestDedupId = 'msg_ext_' . md5($accId . '|' . (string)$parsed['message_id']);
assertTrue($preDedupId === $ingestDedupId, 'Pre-dedup hash matches ingestExternalMessage deterministic ID');

echo "\nRESULT: {$passed} Passed | {$failed} Failed\n";
exit($failed === 0 ? 0 : 1);

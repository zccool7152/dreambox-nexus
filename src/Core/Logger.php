<?php
declare(strict_types=1);

namespace Nexus\Core;

/**
 * Pure-PHP Structured File Logger
 *
 * Implements thread-safe file locking (flock) and automated trace_id logging.
 */
class Logger
{
    public const DEBUG = 'DEBUG';
    public const INFO = 'INFO';
    public const NOTICE = 'NOTICE';
    public const WARNING = 'WARNING';
    public const ERROR = 'ERROR';
    public const CRITICAL = 'CRITICAL';

    private string $logPath;

    public function __construct(?string $logPath = null)
    {
        $this->logPath = $logPath ?? dirname(__DIR__, 2) . '/storage/logs/nexus.log';
    }

    public function log(string $level, string $message, array $context = [], ?string $traceId = null): void
    {
        $targetPath = $this->resolveWritablePath($this->logPath);
        if ($targetPath === null) {
            return;
        }

        $timestamp = gmdate('Y-m-d H:i:s');
        $rawTrace = (string)($traceId ?? ($context['trace_id'] ?? 'SYSTEM'));
        $trace = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $rawTrace) ?: 'SYSTEM';
        unset($context['trace_id']);

        $safeMessage = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message) ?? $message;
        if (class_exists(ErrorHandler::class)) {
            $safeMessage = ErrorHandler::redactSensitiveData($safeMessage);
        }
        $safeMessage = self::maskEmailsInText($safeMessage);

        if (!empty($context) && class_exists(\Nexus\Security\DataMasker::class)) {
            $context = \Nexus\Security\DataMasker::maskArray($context);
        }

        $contextJson = !empty($context)
            ? ' ' . (json_encode($context, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) ?: '{}')
            : '';
        if ($contextJson !== '' && class_exists(ErrorHandler::class)) {
            $contextJson = ErrorHandler::redactSensitiveData($contextJson);
        }
        $contextJson = self::maskEmailsInText($contextJson);

        $line = "[{$timestamp} UTC] [{$level}] [{$trace}] {$safeMessage}{$contextJson}\n";

        $isNew = !file_exists($targetPath);
        $fp = @fopen($targetPath, 'ab');
        if ($fp !== false) {
            if (@flock($fp, LOCK_EX)) {
                fwrite($fp, $line);
                fflush($fp);
                @flock($fp, LOCK_UN);
            }
            fclose($fp);
            if ($isNew) {
                @chmod($targetPath, $targetPath === $this->logPath ? 0640 : 0600);
            }
        }
    }

    /**
     * Mask any email address embedded in free-form log text (GDPR Art. 5/25 data minimisation).
     */
    private static function maskEmailsInText(string $text): string
    {
        if ($text === '' || !str_contains($text, '@') || !class_exists(\Nexus\Security\DataMasker::class)) {
            return $text;
        }

        return preg_replace_callback(
            '/[A-Za-z0-9._%+*-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/',
            static fn(array $m): string => \Nexus\Security\DataMasker::maskEmail($m[0]),
            $text
        ) ?? $text;
    }

    private function resolveWritablePath(string $primaryPath): ?string
    {
        $dir = dirname($primaryPath);
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }

        if (!is_link($primaryPath) && (!file_exists($primaryPath) ? is_writable($dir) : is_writable($primaryPath))) {
            return $primaryPath;
        }

        $uid = function_exists('posix_geteuid') ? posix_geteuid() : getmyuid();
        $ext = pathinfo($primaryPath, PATHINFO_EXTENSION) ?: 'log';
        $stem = pathinfo($primaryPath, PATHINFO_FILENAME) ?: 'nexus';
        if (!is_link($dir) && is_dir($dir) && is_writable($dir)) {
            $localFallback = $dir . '/' . $stem . '_' . $uid . '.' . $ext;
            if (!is_link($localFallback)) {
                return $localFallback;
            }
        }

        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . '/nexus_logs_' . $uid;
        if (!is_dir($tmpDir)) {
            @mkdir($tmpDir, 0700, true);
        }
        if (is_link($tmpDir) || !is_dir($tmpDir)) {
            return null;
        }
        $tmpFile = $tmpDir . '/' . basename($primaryPath);
        return is_link($tmpFile) ? null : $tmpFile;
    }

    public function debug(string $message, array $context = [], ?string $traceId = null): void
    {
        $this->log(self::DEBUG, $message, $context, $traceId);
    }

    public function info(string $message, array $context = [], ?string $traceId = null): void
    {
        $this->log(self::INFO, $message, $context, $traceId);
    }

    public function warning(string $message, array $context = [], ?string $traceId = null): void
    {
        $this->log(self::WARNING, $message, $context, $traceId);
    }

    public function error(string $message, array $context = [], ?string $traceId = null): void
    {
        $this->log(self::ERROR, $message, $context, $traceId);
    }

    public function critical(string $message, array $context = [], ?string $traceId = null): void
    {
        $this->log(self::CRITICAL, $message, $context, $traceId);
    }
}


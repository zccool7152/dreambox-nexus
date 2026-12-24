<?php
declare(strict_types=1);

namespace Nexus\Panel\Runtime;

use DateTimeZone;
use InvalidArgumentException;

/**
 * Multi-PHP Version Selector & Allowlisted `.user.ini` Policy
 *
 * Strictly permits only safe per-app PHP directives and blocks dangerous keys
 * (disable_functions, open_basedir, auto_prepend_file, allow_url_include,
 * extension, zend_extension, sendmail_path, etc.).
 */
class PhpIniPolicy
{
    /** @var list<string> */
    public const ALLOWED_PHP_VERSIONS = ['8.2', '8.3', '8.4'];

    /** @var list<string> */
    public const BLOCKED_DIRECTIVES = [
        'disable_functions',
        'disable_classes',
        'open_basedir',
        'auto_prepend_file',
        'auto_append_file',
        'allow_url_include',
        'allow_url_fopen',
        'extension',
        'zend_extension',
        'extension_dir',
        'sendmail_path',
        'include_path',
        'session.save_handler',
        'error_log',
        'expose_php',
    ];

    /** @var array<string, array{type: string, min?: int, max?: int, default: string|int}> */
    public const ALLOWLISTED_DIRECTIVES = [
        'memory_limit' => ['type' => 'size_mb', 'min' => 32, 'max' => 1024, 'default' => '256M'],
        'upload_max_filesize' => ['type' => 'size_mb', 'min' => 1, 'max' => 256, 'default' => '32M'],
        'post_max_size' => ['type' => 'size_mb', 'min' => 1, 'max' => 256, 'default' => '32M'],
        'max_execution_time' => ['type' => 'int', 'min' => 10, 'max' => 300, 'default' => 60],
        'max_input_time' => ['type' => 'int', 'min' => 10, 'max' => 300, 'default' => 60],
        'max_input_vars' => ['type' => 'int', 'min' => 100, 'max' => 10000, 'default' => 2000],
        'display_errors' => ['type' => 'onoff', 'default' => 'Off'],
        'date.timezone' => ['type' => 'timezone', 'default' => 'UTC'],
        'opcache.enable' => ['type' => 'bool01', 'default' => 1],
        'session.gc_maxlifetime' => ['type' => 'int', 'min' => 300, 'max' => 86400, 'default' => 1440],
    ];

    public static function validatePhpVersion(string $version): string
    {
        $v = trim($version);
        if (!in_array($v, self::ALLOWED_PHP_VERSIONS, true)) {
            throw new InvalidArgumentException("Unsupported PHP version '{$v}'. Allowed: " . implode(', ', self::ALLOWED_PHP_VERSIONS) . '.');
        }
        return $v;
    }

    /**
     * @param array<string, mixed> $directives
     * @return array<string, string|int>
     */
    public static function validateDirectives(array $directives): array
    {
        $normalized = [];
        foreach ($directives as $rawKey => $rawVal) {
            $key = strtolower(trim((string)$rawKey));
            if (in_array($key, self::BLOCKED_DIRECTIVES, true) || !array_key_exists($key, self::ALLOWLISTED_DIRECTIVES)) {
                throw new InvalidArgumentException("PHP INI directive '{$key}' is not allowlisted.");
            }

            $valStr = trim((string)$rawVal);
            if ($valStr === '' || preg_match('/[\r\n\0;]/', $valStr) === 1) {
                throw new InvalidArgumentException("Invalid characters in PHP INI directive '{$key}'.");
            }

            $rule = self::ALLOWLISTED_DIRECTIVES[$key];
            switch ($rule['type']) {
                case 'size_mb':
                    if (preg_match('/^(\d+)[mM]$/', $valStr, $m) !== 1) {
                        throw new InvalidArgumentException("Directive '{$key}' must be specified in megabytes (e.g. 256M).");
                    }
                    $mb = (int)$m[1];
                    if ($mb < $rule['min'] || $mb > $rule['max']) {
                        throw new InvalidArgumentException("Directive '{$key}' must be between {$rule['min']}M and {$rule['max']}M.");
                    }
                    $normalized[$key] = $mb . 'M';
                    break;

                case 'int':
                    if (!ctype_digit($valStr)) {
                        throw new InvalidArgumentException("Directive '{$key}' must be a positive integer.");
                    }
                    $n = (int)$valStr;
                    if ($n < $rule['min'] || $n > $rule['max']) {
                        throw new InvalidArgumentException("Directive '{$key}' must be between {$rule['min']} and {$rule['max']}.");
                    }
                    $normalized[$key] = $n;
                    break;

                case 'onoff':
                    $lower = strtolower($valStr);
                    if (!in_array($lower, ['on', 'off', '1', '0', 'true', 'false'], true)) {
                        throw new InvalidArgumentException("Directive '{$key}' must be On or Off.");
                    }
                    $normalized[$key] = in_array($lower, ['on', '1', 'true'], true) ? 'On' : 'Off';
                    break;

                case 'bool01':
                    if (!in_array($valStr, ['0', '1'], true)) {
                        throw new InvalidArgumentException("Directive '{$key}' must be 0 or 1.");
                    }
                    $normalized[$key] = (int)$valStr;
                    break;

                case 'timezone':
                    $validTz = DateTimeZone::listIdentifiers();
                    if (!in_array($valStr, $validTz, true)) {
                        throw new InvalidArgumentException("Invalid timezone '{$valStr}' for date.timezone.");
                    }
                    $normalized[$key] = $valStr;
                    break;
            }
        }

        ksort($normalized);
        return $normalized;
    }

    /**
     * @param array<string, mixed> $directives
     * @return array{php_version: string, directives: array<string, string|int>, content: string, diff_hash: string}
     */
    public static function renderUserIni(string $phpVersion, array $directives): array
    {
        $ver = self::validatePhpVersion($phpVersion);
        $norm = self::validateDirectives($directives);

        $lines = [
            "; Managed by DBPanel Multi-PHP Policy (PHP {$ver})",
        ];
        foreach ($norm as $k => $v) {
            $lines[] = "{$k} = {$v}";
        }
        $content = implode("\n", $lines) . "\n";

        return [
            'php_version' => $ver,
            'directives' => $norm,
            'content' => $content,
            'diff_hash' => hash('sha256', $ver . "\n" . $content),
        ];
    }
}

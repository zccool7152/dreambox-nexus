<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

/**
 * Strict JSON-RPC Parameter Schema Validator (additionalProperties: false)
 *
 * Defends panel-agent against extra fields, shell metacharacters, null bytes,
 * CRLF injection, path traversal (..), and arbitrary absolute filesystem paths.
 */
class SchemaValidator
{
    /**
     * Validate $params against a strict allowlist $schema.
     *
     * @param array<string, mixed> $params
     * @param array<string, array<string, mixed>> $schema
     * @return array{valid: bool, errors: list<string>, sanitized: array<string, mixed>}
     */
    public static function validate(array $params, array $schema): array
    {
        $errors = [];
        $sanitized = [];

        // Reject any unexpected keys (additionalProperties: false)
        foreach (array_keys($params) as $key) {
            if (!array_key_exists((string)$key, $schema)) {
                $errors[] = "Unexpected parameter '{$key}' is not allowed.";
            }
        }

        foreach ($schema as $field => $rules) {
            $required = !empty($rules['required']);
            $exists = array_key_exists($field, $params);

            if (!$exists) {
                if ($required) {
                    $errors[] = "Missing required parameter '{$field}'.";
                }
                continue;
            }

            $value = $params[$field];
            $type = (string)($rules['type'] ?? 'string');

            switch ($type) {
                case 'string':
                    if (!is_string($value)) {
                        $errors[] = "Parameter '{$field}' must be a string.";
                        break;
                    }
                    $strErr = self::validateStringSafety($field, $value, $rules);
                    if ($strErr !== null) {
                        $errors[] = $strErr;
                        break;
                    }
                    $len = strlen($value);
                    if (isset($rules['min']) && $len < (int)$rules['min']) {
                        $errors[] = "Parameter '{$field}' must be at least {$rules['min']} characters.";
                        break;
                    }
                    if (isset($rules['max']) && $len > (int)$rules['max']) {
                        $errors[] = "Parameter '{$field}' exceeds maximum length of {$rules['max']}.";
                        break;
                    }
                    if (isset($rules['enum']) && is_array($rules['enum']) && !in_array($value, $rules['enum'], true)) {
                        $errors[] = "Parameter '{$field}' must be one of the allowed enum values.";
                        break;
                    }
                    if (isset($rules['pattern']) && is_string($rules['pattern']) && preg_match($rules['pattern'], $value) !== 1) {
                        $errors[] = "Parameter '{$field}' failed pattern validation.";
                        break;
                    }
                    $sanitized[$field] = $value;
                    break;

                case 'int':
                    if (!is_int($value)) {
                        $errors[] = "Parameter '{$field}' must be an integer.";
                        break;
                    }
                    if (isset($rules['min']) && $value < (int)$rules['min']) {
                        $errors[] = "Parameter '{$field}' must be >= {$rules['min']}.";
                        break;
                    }
                    if (isset($rules['max']) && $value > (int)$rules['max']) {
                        $errors[] = "Parameter '{$field}' must be <= {$rules['max']}.";
                        break;
                    }
                    if (isset($rules['enum']) && is_array($rules['enum']) && !in_array($value, $rules['enum'], true)) {
                        $errors[] = "Parameter '{$field}' must be one of the allowed enum values.";
                        break;
                    }
                    $sanitized[$field] = $value;
                    break;

                case 'bool':
                    if (!is_bool($value)) {
                        $errors[] = "Parameter '{$field}' must be a boolean.";
                        break;
                    }
                    $sanitized[$field] = $value;
                    break;

                case 'array':
                    if (!is_array($value)) {
                        $errors[] = "Parameter '{$field}' must be an array.";
                        break;
                    }
                    $maxItems = isset($rules['max']) ? (int)$rules['max'] : 64;
                    if (count($value) > $maxItems) {
                        $errors[] = "Parameter '{$field}' exceeds maximum item count of {$maxItems}.";
                        break;
                    }
                    $itemErr = self::validateArraySafety($field, $value, $rules);
                    if ($itemErr !== null) {
                        $errors[] = $itemErr;
                        break;
                    }
                    $sanitized[$field] = $value;
                    break;

                default:
                    $errors[] = "Unsupported schema type '{$type}' for '{$field}'.";
                    break;
            }
        }

        return [
            'valid' => empty($errors),
            'errors' => $errors,
            'sanitized' => $sanitized,
        ];
    }

    /**
     * @param array<string, mixed> $rules
     */
    private static function validateStringSafety(string $field, string $value, array $rules): ?string
    {
        if (str_contains($value, "\0") || str_contains($value, "\r") || str_contains($value, "\n")) {
            return "Parameter '{$field}' contains forbidden control characters (NUL/CR/LF).";
        }

        if (preg_match('/[;|&`$<>]/', $value) === 1 || str_contains($value, '$(') || str_contains($value, '${')) {
            return "Parameter '{$field}' contains forbidden shell metacharacters.";
        }

        if (str_contains($value, '..')) {
            return "Parameter '{$field}' contains forbidden path traversal sequence ('..').";
        }

        if (str_starts_with($value, '/')) {
            $prefixes = is_array($rules['allow_abs_prefix'] ?? null) ? $rules['allow_abs_prefix'] : [];
            $allowed = false;
            foreach ($prefixes as $prefix) {
                if (is_string($prefix) && $prefix !== '' && str_starts_with($value, $prefix)) {
                    $allowed = true;
                    break;
                }
            }
            if (!$allowed) {
                return "Parameter '{$field}' contains disallowed absolute path.";
            }
        }

        return null;
    }

    /**
     * @param array<mixed> $arr
     * @param array<string, mixed> $rules
     */
    private static function validateArraySafety(string $field, array $arr, array $rules): ?string
    {
        foreach ($arr as $k => $v) {
            if (is_string($v)) {
                $err = self::validateStringSafety("{$field}.{$k}", $v, $rules);
                if ($err !== null) {
                    return $err;
                }
            } elseif (is_array($v)) {
                $err = self::validateArraySafety("{$field}.{$k}", $v, $rules);
                if ($err !== null) {
                    return $err;
                }
            } elseif (!is_int($v) && !is_float($v) && !is_bool($v) && $v !== null) {
                return "Parameter '{$field}.{$k}' contains unsupported value type.";
            }
        }
        return null;
    }
}

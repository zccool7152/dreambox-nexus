<?php
declare(strict_types=1);

namespace Nexus\View;

use RuntimeException;

/**
 * Lightweight Safe Server-Side Template Engine
 */
class View
{
    private string $viewsPath;
    private array $sections = [];
    private ?string $currentSection = null;

    public function __construct(?string $viewsPath = null)
    {
        $this->viewsPath = $viewsPath ?? dirname(__DIR__, 2) . '/resources/views';
    }

    public function render(string $view, array $data = [], ?string $cspNonce = null): string
    {
        if (!preg_match('/^[a-zA-Z0-9_.-]+$/', $view) || str_contains($view, '..')) {
            throw new \InvalidArgumentException("Invalid view template identifier.");
        }

        $file = $this->viewsPath . '/' . str_replace('.', '/', $view) . '.php';
        $baseReal = realpath($this->viewsPath);
        $fileReal = realpath($file);
        if (
            $baseReal === false
            || $fileReal === false
            || is_link($file)
            || !str_starts_with($fileReal, $baseReal . DIRECTORY_SEPARATOR)
            || !is_file($fileReal)
        ) {
            throw new RuntimeException("View template [{$view}] not found.");
        }

        $data['nonce'] = $cspNonce ?? \Nexus\Security\Headers::getNonce();
        $data['appBase'] = \Nexus\Core\Request::getAppBase();
        extract($data, EXTR_SKIP);

        ob_start();
        include $fileReal;
        return (string)ob_get_clean();
    }

    public static function escape(mixed $value): string
    {
        return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}


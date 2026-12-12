<?php
declare(strict_types=1);

/**
 * Dreambox Nexus — Unified Zero-Dependency SVG Iconography & Graphical Primitives
 * Standardized 24x24 geometric stroke icons, animated radial SVG gauges, and empty states.
 * 100% CSP-safe (zero inline style="" attributes; all theming via CSS classes & tokens).
 */

if (!function_exists('nx_icon')) {
    function nx_icon(string $name, int $size = 18, string $class = ''): string
    {
        static $paths = [
            'shield'         => '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
            'shield-check'   => '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
            'lock'           => '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
            'key'            => '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>',
            'cpu'            => '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/>',
            'activity'       => '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
            'database'       => '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>',
            'users'          => '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
            'layers'         => '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
            'check-circle'   => '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
            'alert-triangle' => '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
            'clock'          => '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
            'sparkles'       => '<path d="M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2L12 3z"/>',
            'bar-chart'      => '<line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/>',
            'folder'         => '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>',
            'git-branch'     => '<line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/>',
            'zap'            => '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
            'terminal'       => '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
            'file-text'      => '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
            'mail'           => '<path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/>',
            'sliders'        => '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>',
            'arrow-right'    => '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
            'arrow-left'     => '<line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/>',
            'plus'           => '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
            'server'         => '<rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
            'hexagon'        => '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/>',
            'award'          => '<circle cx="12" cy="8" r="7"/><polyline points="8.21 13.89 7 23 12 20 17 23 15.79 13.88"/>',
            'trend-up'       => '<polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/>',
            'bot'            => '<rect x="3" y="11" width="18" height="10" rx="2"/><circle cx="12" cy="5" r="2"/><path d="M12 7v4"/><line x1="8" y1="16" x2="8.01" y2="16"/><line x1="16" y1="16" x2="16.01" y2="16"/>',
            'kanban'         => '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M8 7v7"/><path d="M12 7v4"/><path d="M16 7v10"/>',
            'inbox'          => '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
        ];

        $body = $paths[$name] ?? $paths['hexagon'];
        $cls = trim('nx-svg-icon ' . $class);
        $s = max(12, min(96, $size));

        return '<svg class="' . htmlspecialchars($cls, ENT_QUOTES, 'UTF-8') . '" width="' . $s . '" height="' . $s . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' . $body . '</svg>';
    }
}

if (!function_exists('nx_svg_ring')) {
    /**
     * Render an animated native SVG radial progress ring.
     *
     * @param float  $pct   Percentage 0..100
     * @param string $text  Center label (e.g. "98%")
     * @param string $tone  primary | success | warning | danger | purple
     * @param string $label Accessible aria-label
     */
    function nx_svg_ring(float $pct, string $text = '', string $tone = 'primary', string $label = 'Progress gauge'): string
    {
        $clamped = max(0.0, min(100.0, $pct));
        $circ = 138.23; // 2 * pi * 22
        $arc = round(($clamped / 100.0) * $circ, 2);
        $allowedTones = ['primary', 'success', 'warning', 'danger', 'purple'];
        $safeTone = in_array($tone, $allowedTones, true) ? $tone : 'primary';
        $display = $text !== '' ? $text : ((int)round($clamped) . '%');

        return '<svg class="nx-gauge-ring nx-gauge-ring--' . $safeTone . '" viewBox="0 0 56 56" role="img" aria-label="' . htmlspecialchars($label, ENT_QUOTES, 'UTF-8') . '">'
            . '<circle class="nx-gauge-track" cx="28" cy="28" r="22" fill="none" stroke-width="5"></circle>'
            . '<circle class="nx-gauge-arc" cx="28" cy="28" r="22" fill="none" stroke-width="5" stroke-linecap="round" stroke-dasharray="' . $arc . ' ' . $circ . '" transform="rotate(-90 28 28)"></circle>'
            . '<text class="nx-gauge-text" x="28" y="31.5" text-anchor="middle">' . htmlspecialchars($display, ENT_QUOTES, 'UTF-8') . '</text>'
            . '</svg>';
    }
}

if (!function_exists('nx_svg_sparkline')) {
    /**
     * Render a crisp native SVG sparkline area + stroke graph.
     *
     * @param array<int, int|float> $points
     * @param string                $tone   primary | success | warning | danger | purple
     * @param string                $label  Accessible aria-label
     */
    function nx_svg_sparkline(array $points, string $tone = 'primary', string $label = 'Trend sparkline'): string
    {
        if (count($points) < 2) {
            $points = [20, 35, 30, 50, 46, 62, 58, 72];
        }
        $min = (float)min($points);
        $max = (float)max($points);
        $span = max(0.0001, $max - $min);
        $w = 120.0;
        $h = 34.0;
        $padY = 4.0;
        $count = count($points);
        $coords = [];
        foreach (array_values($points) as $i => $val) {
            $x = round(($i / max(1, $count - 1)) * $w, 1);
            $norm = ((float)$val - $min) / $span;
            $y = round(($h - $padY) - ($norm * ($h - ($padY * 2))), 1);
            $coords[] = $x . ',' . $y;
        }
        $linePts = implode(' ', $coords);
        $areaPts = '0,' . $h . ' ' . $linePts . ' ' . $w . ',' . $h;
        $allowedTones = ['primary', 'success', 'warning', 'danger', 'purple'];
        $safeTone = in_array($tone, $allowedTones, true) ? $tone : 'primary';

        return '<svg class="nx-sparkline nx-sparkline--' . $safeTone . '" viewBox="0 0 120 34" preserveAspectRatio="none" role="img" aria-label="' . htmlspecialchars($label, ENT_QUOTES, 'UTF-8') . '">'
            . '<polygon class="nx-sparkline-area" points="' . $areaPts . '"></polygon>'
            . '<polyline class="nx-sparkline-line" points="' . $linePts . '" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"></polyline>'
            . '</svg>';
    }
}

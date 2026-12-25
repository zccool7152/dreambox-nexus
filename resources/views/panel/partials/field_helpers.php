<?php
declare(strict_types=1);

use Nexus\View\View;

if (!function_exists('dbp_help_btn')) {
    function dbp_help_btn(string $title, string $body): string
    {
        $t = View::escape($title);
        $b = View::escape($body);
        return '<button type="button" class="dbp-help-btn" data-dbp-help-title="' . $t . '" data-dbp-help-body="' . $b . '" aria-label="Help: ' . $t . '" title="What is this?">?</button>';
    }
}

if (!function_exists('dbp_impact_badge')) {
    function dbp_impact_badge(string $level, string $label): string
    {
        $lvl = match (strtolower($level)) {
            'reload' => 'reload',
            'danger' => 'danger',
            default => 'safe',
        };
        return '<span class="dbp-impact-badge is-' . $lvl . '">' . View::escape($label) . '</span>';
    }
}

if (!function_exists('dbp_field_open')) {
    function dbp_field_open(
        string $label,
        string $forId = '',
        string $helpTitle = '',
        string $helpBody = '',
        bool $required = false,
        string $extraClass = ''
    ): string {
        $cls = trim('dbp-field ' . $extraClass);
        $forAttr = $forId !== '' ? ' for="' . View::escape($forId) . '"' : '';
        $reqMark = $required ? ' <span class="dbp-req" aria-hidden="true">*</span>' : '';
        $help = ($helpTitle !== '' && $helpBody !== '') ? dbp_help_btn($helpTitle, $helpBody) : '';
        return '<div class="' . View::escape($cls) . '">'
            . '<div class="dbp-label-row">'
            . '<label class="dbp-label"' . $forAttr . '>' . View::escape($label) . $reqMark . '</label>'
            . $help
            . '</div>';
    }
}

if (!function_exists('dbp_field_close')) {
    function dbp_field_close(string $hint = ''): string
    {
        $hintHtml = $hint !== '' ? '<span class="dbp-hint">' . View::escape($hint) . '</span>' : '';
        return $hintHtml . '</div>';
    }
}

if (!function_exists('dbp_account_select')) {
    /**
     * Render a WHM Customer Account dropdown populated from TenantRepository with a + New quick-create trigger.
     *
     * @param list<array<string, mixed>> $tenants
     */
    function dbp_account_select(
        array $tenants,
        string $defaultTenant = '',
        string $name = 'tenant_slug',
        string $id = '',
        bool $required = true,
        bool $allowCreate = true,
        string $hint = 'Choose which isolated customer account owns this resource (or click + New).'
    ): string {
        $idAttr = $id !== '' ? ' id="' . View::escape($id) . '"' : '';
        $reqAttr = $required ? ' required' : '';
        $hasSelected = false;
        $optionsHtml = '';

        foreach ($tenants as $t) {
            $slug = (string)($t['slug'] ?? '');
            if ($slug === '') {
                continue;
            }
            $osUser = (string)($t['os_username'] ?? $slug);
            $quotaMb = (int)($t['quota_hard_mb'] ?? $t['quota_soft_mb'] ?? 0);
            $label = $slug . ' (' . $osUser . ($quotaMb > 0 ? ', ' . $quotaMb . ' MB' : '') . ')';
            $isSel = ($defaultTenant !== '' && $slug === $defaultTenant);
            if ($isSel) {
                $hasSelected = true;
            }
            $optionsHtml .= '<option value="' . View::escape($slug) . '"' . ($isSel ? ' selected' : '') . '>'
                . View::escape($label)
                . '</option>';
        }

        if ($tenants === []) {
            $placeholder = '<option value="">No customer accounts yet — click + New to create one</option>';
        } else {
            $placeholder = '<option value=""' . ($hasSelected ? '' : ' selected') . '>Select a customer account…</option>';
        }

        $newBtn = $allowCreate
            ? '<button type="button" class="dbp-btn-secondary dbp-btn-sm dbp-account-new-btn" data-dbp-open-new-account title="Create a new isolated customer account">+ New</button>'
            : '';

        return dbp_field_open(
            'Customer Account',
            $id,
            'Customer Account (Tenant)',
            'In WHM style, every website, app, database, and email account belongs to an isolated Customer Account. Each account gets its own Linux user, private home folder (/srv/tenants/<user>), and disk quota so one site cannot affect another.',
            $required
        )
            . '<div class="dbp-account-picker-row">'
            . '<select' . $idAttr . ' name="' . View::escape($name) . '" class="dbp-select dbp-account-select" data-dbp-account-select aria-label="Customer Account"' . $reqAttr . '>'
            . $placeholder . $optionsHtml
            . '</select>'
            . $newBtn
            . '</div>'
            . dbp_field_close($hint);
    }
}

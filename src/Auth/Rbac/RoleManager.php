<?php
declare(strict_types=1);

namespace Nexus\Auth\Rbac;

use Nexus\Database\Database;

class RoleManager
{
    private ?Database $db;

    private array $defaultRoles = [
        'SuperAdmin' => [
            'description' => 'Unrestricted access to all cryptographic, IAM, and compliance systems.',
            'permissions' => ['*'],
        ],
        'SecurityOfficer' => [
            'description' => 'SecOps administration, MFA resets, account lockouts, and audit monitoring.',
            'permissions' => ['users.manage', 'users.view', 'roles.view', 'groups.view', 'audit.view', 'compliance.view', 'server.security.view', 'second_brain.view', 'second_brain.manage', 'panel.view', 'mail.access', 'mail.domain.internal', 'mail.domain.external', 'mail.aliases.manage', 'mail.catchall.manage', 'inquiries.manage', 'pm.projects.view', 'pm.tasks.view', 'pm.agents.manage'],
        ],
        'ComplianceAuditor' => [
            'description' => 'Read-only access to regulatory compliance matrices, audit logs, and reports.',
            'permissions' => ['users.view', 'audit.view', 'compliance.view', 'compliance.export', 'server.security.view', 'second_brain.view', 'panel.view', 'pm.projects.view', 'pm.tasks.view'],
        ],
        'Developer' => [
            'description' => 'API contract explorer, telemetry monitoring, and queue job management.',
            'permissions' => ['routes.view', 'telemetry.view', 'jobs.manage', 'second_brain.view', 'panel.view', 'pm.projects.view', 'pm.projects.create', 'pm.projects.update', 'pm.tasks.view', 'pm.tasks.manage', 'pm.agents.manage'],
        ],
        'Member' => [
            'description' => 'Standard authenticated identity.',
            'permissions' => ['profile.manage', 'pm.projects.view', 'pm.tasks.view', 'pm.tasks.manage'],
        ],
    ];

    private array $defaultPermissions = [
        'users.manage' => 'Create, edit, suspend, or delete user identities.',
        'users.view' => 'View user list and account details.',
        'roles.manage' => 'Create and modify RBAC roles and permissions.',
        'roles.view' => 'View role hierarchy and assigned permissions.',
        'groups.manage' => 'Create and configure organizational identity groups.',
        'groups.view' => 'View organizational identity groups and members.',
        'audit.view' => 'Inspect immutable cryptographic audit trails.',
        'audit.export' => 'Export signed audit compliance packages.',
        'compliance.manage' => 'Execute compliance verification runs.',
        'compliance.view' => 'View regulatory framework breakdown HUD.',
        'server.security.view' => 'Inspect host server security posture, hardening audits, and listening network ports.',
        'second_brain.view' => 'Monitor remote Second Brain SQLite/FTS5/vector database health, documents, and state.',
        'second_brain.manage' => 'Create, edit, and delete Second Brain documents and KV state entries.',
        'panel.view' => 'Inspect DBPanel Tier 0 health, dashboards, and scoped telemetry.',
        'panel.manage' => 'Manage DBPanel tenants, domains, vhosts, tunnels, databases, and apps.',
        'panel.admin' => 'Execute Tier 2 admin-only host broker actions (firewall, packages, kernel).',
        'routes.view' => 'Inspect active route registry.',
        'telemetry.view' => 'View SecOps vital telemetry.',
        'jobs.manage' => 'Dispatch and retry asynchronous jobs.',
        'mail.access' => 'Provision and access Dreambox Nexus Webmail client and ephemeral reader jail.',
        'mail.domain.internal' => 'Provision and use an internal @nexus.local mailbox address.',
        'mail.domain.external' => 'Provision and use a public domain mailbox address (e.g. @example.com).',
        'mail.aliases.manage' => 'Create and manage personal email aliases in Webmail Settings.',
        'mail.catchall.manage' => 'Configure domain catch-all routing and catch-all target mailbox.',
        'inquiries.manage' => 'Inspect, decrypt, and triage encrypted executive briefing inquiries.',
        'pm.projects.view' => 'View accessible Nexus PM project workspaces.',
        'pm.projects.create' => 'Create new Nexus PM project workspaces.',
        'pm.projects.update' => 'Modify Nexus PM project settings, workflow columns, and members.',
        'pm.projects.delete' => 'Archive or soft-delete Nexus PM project workspaces.',
        'pm.tasks.view' => 'View Nexus PM tasks, boards, and backlogs.',
        'pm.tasks.manage' => 'Create, update, transition, and assign Nexus PM tasks.',
        'pm.agents.manage' => 'Provision scoped AI agent tokens, policies, and task leases.',
        'profile.manage' => 'Update personal credentials and MFA tokens.',
    ];

    public function __construct(?Database $db = null)
    {
        $this->db = $db;
    }

    public function getRoles(): array
    {
        if ($this->db !== null && $this->db->isAlive() && $this->db->getDriver() === 'mongodb') {
            $docs = $this->db->mongoFind('roles', []);
            if (!empty($docs)) {
                $roles = [];
                foreach ($docs as $d) {
                    $roles[$d['name']] = [
                        'name' => $d['name'],
                        'description' => $d['description'] ?? '',
                        'permissions' => (array)($d['permissions'] ?? []),
                        'is_system' => !empty($d['is_system']),
                    ];
                }
                return $roles;
            }
        }

        $formatted = [];
        foreach ($this->defaultRoles as $name => $meta) {
            $formatted[$name] = [
                'name' => $name,
                'description' => $meta['description'],
                'permissions' => $meta['permissions'],
                'is_system' => true,
            ];
        }
        return $formatted;
    }

    public function getPermissions(): array
    {
        return $this->defaultPermissions;
    }

    public function getRolePermissions(string $role): array
    {
        $roles = $this->getRoles();
        return $roles[$role]['permissions'] ?? [];
    }

    public function userHasPermission(array $user, string $permission): bool
    {
        if ($permission === 'mail.access' && !empty($user['mail_access'])) {
            return true;
        }

        $mailPerms = is_array($user['mail_permissions'] ?? null) ? $user['mail_permissions'] : [];
        if ($permission === 'mail.domain.internal') {
            if (array_key_exists('internal', $mailPerms)) {
                return !empty($mailPerms['internal']);
            }
            if (!empty($user['mail_access'])) {
                return true;
            }
        }
        if ($permission === 'mail.domain.external' && array_key_exists('external', $mailPerms)) {
            return !empty($mailPerms['external']);
        }
        if ($permission === 'mail.aliases.manage' && array_key_exists('aliases', $mailPerms)) {
            return !empty($mailPerms['aliases']);
        }
        if ($permission === 'mail.catchall.manage' && array_key_exists('catchall', $mailPerms)) {
            return !empty($mailPerms['catchall']);
        }

        $roles = (array)($user['roles'] ?? ['Member']);
        if (in_array('SuperAdmin', $roles, true)) {
            return true;
        }

        foreach ($roles as $rName) {
            $perms = $this->getRolePermissions($rName);
            if (in_array('*', $perms, true) || in_array($permission, $perms, true)) {
                return true;
            }
        }

        return false;
    }

    public function createRole(string $name, string $description, array $permissions): bool
    {
        $name = trim($name);
        if ($this->db !== null && $this->db->isAlive() && $this->db->getDriver() === 'mongodb') {
            $this->db->mongoInsert('roles', [
                'name' => $name,
                'description' => $description,
                'permissions' => $permissions,
                'is_system' => false,
                'created_at' => date('Y-m-d H:i:s'),
            ]);
            return true;
        }

        $this->defaultRoles[$name] = [
            'description' => $description,
            'permissions' => $permissions,
        ];
        return true;
    }
}


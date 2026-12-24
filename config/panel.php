<?php
declare(strict_types=1);

use Nexus\Core\Env;

$panelDbName = (string)Env::get('DBPANEL_MONGO_DATABASE', 'dbpanel');

return [
    'enabled' => filter_var(Env::get('DBPANEL_ENABLED', 'true'), FILTER_VALIDATE_BOOLEAN),
    'version' => '0.1.0-alpha',
    'runtime_user' => (string)Env::get('DBPANEL_RUNTIME_USER', 'panel-sys'),
    'broker_socket' => (string)Env::get('DBPANEL_BROKER_SOCKET', '/run/panel/agent.sock'),
    'broker_group' => (string)Env::get('DBPANEL_BROKER_GROUP', 'panel-sys'),
    'broker_allowed_users' => array_values(array_filter(array_map(
        'trim',
        explode(',', (string)Env::get('DBPANEL_BROKER_ALLOWED_USERS', 'root,panel-sys,www-data'))
    ))),
    'storage_path' => dirname(__DIR__) . '/storage/app/private/panel',

    'database' => [
        'driver' => (string)Env::get('DBPANEL_DB_CONNECTION', Env::get('DB_CONNECTION', 'mongodb')),
        'host' => (string)Env::get('DBPANEL_MONGO_HOST', Env::get('MONGO_HOST', '127.0.0.1')),
        'port' => (int)Env::get('DBPANEL_MONGO_PORT', Env::get('MONGO_PORT', 27017)),
        'database' => $panelDbName,
        'username' => (string)Env::get('DBPANEL_MONGO_USERNAME', Env::get('MONGO_USERNAME', 'dbpanel_app')),
        'password' => (string)Env::get('DBPANEL_MONGO_PASSWORD', Env::get('MONGO_PASSWORD', '')),
        'auth_source' => (string)Env::get('DBPANEL_MONGO_AUTH_SOURCE', $panelDbName),
    ],

    'privilege_tiers' => [
        [
            'tier' => 0,
            'name' => 'panel-web',
            'execution_context' => 'non-root web plane (panel-sys / www-data, zero sudo)',
            'responsibilities' => [
                'UI rendering and unified context switching',
                'Auth, JWT, RBAC, and 2FA enforcement',
                'Scoped telemetry and log reads',
                'Outbound HTTPS API calls (Cloudflare, Proxmox)',
            ],
        ],
        [
            'tier' => 1,
            'name' => 'user-space-scoped-api',
            'execution_context' => 'per-tenant systemd --user, rootless Podman/Docker, scoped Bearer tokens',
            'responsibilities' => [
                'User-namespace isolated applications with cgroup limits',
                'Cloudflare Tunnel and DNS scoped API reconciliation',
                'Horizontal auto-scaling via Cloudflare LB pools',
            ],
        ],
        [
            'tier' => 2,
            'name' => 'panel-agent',
            'execution_context' => 'allowlisted JSON-RPC daemon on /run/panel/agent.sock (0660 root:panel-sys, SO_PEERCRED)',
            'responsibilities' => [
                'Global vhost reload with staging + nginx -t + atomic swap/rollback',
                'SSL certificate issuance and installation',
                'Multi-tenant OS account provisioning and disk quotas',
                'Schema-validated mail stack syncing and admin-only host controls',
            ],
        ],
    ],
];

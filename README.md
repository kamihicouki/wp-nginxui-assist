# wp-nginxui-ctl

WordPress administrator tools for Nginx UI. Development preview. See [日本語](README.ja.md).

## Operations

Manage cache policies and post events, preview changes, inspect jobs, and delegate operations per WordPress role and connection. Nginx UI handles interactive actions. The site agent supports API readback, validation, reload and rollback.

GPL-2.0-or-later. Do not commit credentials, installation-specific rules or customer data.

## Install the preview

Install the plugin ZIP from Releases on a disposable single-site WordPress installation (5.9+, PHP 7.4+). Back up the database. Activate the plugin and grant a specific administrator the rules capability with WP-CLI. No network access is needed for the editor.

    wp plugin activate wp-nginxui-ctl
    wp user add-cap USER_ID wpctl_local_rules

Open **Nginx UI**. The current admin interface is in Japanese. Import by pasting a JSON export, inspect the proposed rules, then save. Policy fields are draft defaults for the configuration form. Changing rules does not reload Nginx. A live preview and separate apply are required. Automatic events are off by default. WP-Cron drives queued work, so schedule regular cron runs for predictable latency. Only path-based permalinks are supported.

Each rule matches an event and post type. Targets are self, home, parent, tax:taxonomy, related:filter or absolute site paths. Register a trusted action that passes a post ID through the wpctl_events filter. Use wpctl_related_NAME to return an array of same-site URLs given an empty array and WP_Post. Never import PHP. The highest priority wins, ties use display order. Old URLs are invalidated on normal post updates. For custom events provide explicit old paths if needed.

## Connection

Use [agent setup](agent/README.md). For a single site, open Nginx UI → 接続設定 as an administrator with plugin installation rights. Enter the UI and agent HTTPS URLs and paste the agent keys JSON (status required, preview and apply for configuration, purge for invalidation). WordPress tests status before saving. This needs PHP sodium and stable WordPress salts. Reconnect after a site URL or salt change. No WordPress configuration file edits or environment variables are required.

For existing multi-site mappings, WPCTL_SITES takes precedence and disables the form. Keep those secrets in server environment variables. Never put the Nginx UI token in WordPress.

    define('WPCTL_SITES', [
        'local' => [
            'endpoint' => 'https://control.example.org',
            'keys' => [
                'status' => getenv('WPCTL_STATUS'),
                'preview' => getenv('WPCTL_PREVIEW'),
                'apply' => getenv('WPCTL_APPLY'),
                'purge' => getenv('WPCTL_PURGE'),
                'purge_all' => getenv('WPCTL_PURGE_ALL'),
            ],
            'ui' => 'https://admin.example.org',
            'links' => ['Nginx UI' => 'https://admin.example.org/'],
        ],
    ]);

Use lowercase site IDs with underscores. Grant wpctl_SITE_ACTION individually or to a trusted role. Actions are view (status), config (preview and apply), rules, purge, purge_all and open (links). Only local supports rules and post events. Optional inventory actions sites, certificates, logs, upstreams and nodes are server-wide. They require matching keys and a separate server administrator connection. The optional monitor capability shows up to 50 queued jobs and the 100 most recent processing steps on local. The management screen supports per-role grants. Keep the inventory connection restricted to trusted server operators. Use log_report for aggregated counts, renewal for delegated automatic certificate renewal settings, and upstream_preview for validation. Each requires its own key. Set ui to the HTTPS base URL for links to interactive tasks. See [agent options](agent/README.md). Authorization in WordPress cannot isolate mutually untrusted PHP code on the same server.

## Tests

Run Python tests from the repository root. The Nginx integration test needs an absolute path in TEST_NGINX. Run the WordPress test only in a fresh disposable database at https://example.test with user 1, the plugin activated and /%postname%/ permalinks. It resets plugin data.

    TEST_NGINX=/usr/sbin/nginx python3 -m unittest discover -s tests
    wp eval-file tests/wordpress.php

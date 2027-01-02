# WP Nginx UI Assist

[日本語の導入・移行・復旧手順](README.ja.md)

Direct Nginx UI integration for single-site WordPress. Install the plugin ZIP and enter the HTTPS panel URL and a dedicated API token. No companion agent is required. The application limits edits to a matching site. A write token can still affect the whole server. Back up the original configuration before applying changes. Test in an isolated environment first.

GPL-2.0-or-later

### Offline security preview

See the [opt-in development guide (Japanese)](docs/security-preview.md). The preview compares redacted examples and simulates recovery in an isolated browser frame. It cannot apply changes. For an isolated test site, the standalone builder packages only the preview.

### Cache generation controls

Administrators with local purge permission can opt into bounded concurrency, a rolling start limit, site-time schedules, priority paths, temporary boost, queue controls, diagnostics and stall notifications. Existing sites keep the legacy mode by default. Parallel regeneration requires verified public HTTPS refresh and cURL multi. Basic authentication stays serial. See the [operations guide](README.ja.md#生成速度と復旧) for limits and recovery.

To start a deployment warm-up, enable a deployment scope in the cache panel and invoke `wp --user="$WP_ADMIN_ID" wpctl deployed "$DEPLOY_UUID"` after a successful deployment. Reuse the same UUID v4 when retrying a deployment.

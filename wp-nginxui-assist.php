<?php
/**
 * Plugin Name: WP Nginx UI Assist
 * Description: Site-scoped Nginx UI controls and portable WordPress cache rules.
 * Version: 0.11.0
 * Requires PHP: 7.4
 * Requires at least: 5.9
 * License: GPL-2.0-or-later
 * Update URI: https://github.com/kamihicouki/wp-nginxui-assist
 */
namespace WPCTL;
defined('ABSPATH') || exit;
// Opt-in diagnostic installations must never start the cache or writer stack.
// An invalid, explicitly supplied flag also fails closed.
if (defined('WPCTL_SECURITY_DRY_RUN') && WPCTL_SECURITY_DRY_RUN !== false) {
    if (WPCTL_SECURITY_DRY_RUN === true) {
        require_once __DIR__.'/includes/security-preview.php';
    }
    return;
}
require_once __DIR__.'/includes/rules.php';
require_once __DIR__.'/includes/speed.php';
require_once __DIR__.'/includes/waves.php';
require_once __DIR__.'/includes/speed-admin.php';
require_once __DIR__.'/includes/jobs.php';
require_once __DIR__.'/includes/crawl.php';
require_once __DIR__.'/includes/connection.php';
require_once __DIR__.'/includes/guidance.php';
require_once __DIR__.'/includes/admin.php';
require_once __DIR__.'/includes/workspace.php';
require_once __DIR__.'/includes/security-redact.php';
require_once __DIR__.'/includes/security-connection.php';
require_once __DIR__.'/includes/security-traffic.php';
require_once __DIR__.'/includes/security-admin.php';
require_once __DIR__.'/includes/operations.php';

require_once __DIR__.'/includes/generation.php';
require_once __DIR__.'/includes/background.php';
require_once __DIR__.'/includes/repair.php';
require_once __DIR__.'/includes/static.php';
require_once __DIR__.'/includes/direct.php';
require_once __DIR__.'/includes/invalidation.php';
require_once __DIR__.'/includes/dependencies.php';
require_once __DIR__.'/includes/assist-api.php';
require_once __DIR__.'/includes/alerts.php';

add_action('admin_menu', __NAMESPACE__.'\\menu');
add_action('admin_post_wpctl', __NAMESPACE__.'\\submit');
add_action('wpctl_tick', __NAMESPACE__.'\\tick');
add_action('init', __NAMESPACE__.'\\register_events', 99);
register_deactivation_hook(__FILE__, function(){ wp_clear_scheduled_hook('wpctl_tick'); wp_clear_scheduled_hook('wpctl_batch'); wp_clear_scheduled_hook('wpctl_speed_watch'); });

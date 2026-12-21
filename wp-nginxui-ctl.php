<?php
/**
 * Plugin Name: wp-nginxui-ctl
 * Description: Site-scoped Nginx UI controls and portable WordPress cache rules.
 * Version: 0.6.0
 * Requires PHP: 7.4
 * Requires at least: 5.9
 * License: GPL-2.0-or-later
 * Update URI: https://github.com/kamihicouki/wp-nginxui-ctl
 */
namespace WPCTL;
defined('ABSPATH') || exit;
require_once __DIR__.'/includes/rules.php';
require_once __DIR__.'/includes/jobs.php';
require_once __DIR__.'/includes/connection.php';
require_once __DIR__.'/includes/guidance.php';
require_once __DIR__.'/includes/admin.php';
require_once __DIR__.'/includes/workspace.php';
require_once __DIR__.'/includes/operations.php';

function sites() {
    return defined('WPCTL_SITES') && is_array(WPCTL_SITES) ? WPCTL_SITES : ['local'=>saved_connection()];
}

function allowed($site, $operation) {
    if (!isset(sites()[$site]) || !preg_match('/^[a-z0-9_]+$/D',$site)) return false;
    return current_user_can('wpctl_'.$site.'_'.$operation);
}

function call_agent($site, $op, $payload = []) {
    return agent_request(sites()[$site] ?? [],$op,$payload);
}

function agent_request($cfg,$op,$payload) {
    if (!empty($cfg['domain'])) {
        ensure($cfg['domain']===site_domain() && in_array($op,['status','preview','apply','purge'],true));
        $payload['_domain']=$cfg['domain'];
        $payload['_path']=$cfg['path'];
    }
    $key = $cfg['keys'][$op] ?? '';
    $base = $cfg['endpoint'] ?? '';
    ensure(is_string($key) && strlen($key) >= 32 && wp_parse_url($base,PHP_URL_SCHEME) === 'https');
    $res = wp_safe_remote_post(rtrim($base,'/').'/'.$op, [
        'headers'=>['Authorization'=>'Bearer '.$key,'Content-Type'=>'application/json'],
        'body'=>wp_json_encode((object)$payload),'redirection'=>0,'timeout'=>90,'limit_response_size'=>131072,
    ]);
    $body = json_decode(wp_remote_retrieve_body($res), true);
    if (wp_remote_retrieve_response_code($res) !== 200 || !is_array($body)) throw new \RuntimeException('Agent error');
    return $body;
}

add_action('admin_menu', __NAMESPACE__.'\\menu');
add_action('admin_post_wpctl', __NAMESPACE__.'\\submit');
add_action('wpctl_tick', __NAMESPACE__.'\\tick');
add_action('init', __NAMESPACE__.'\\register_events', 99);
register_deactivation_hook(__FILE__, function(){ wp_clear_scheduled_hook('wpctl_tick'); wp_clear_scheduled_hook('wpctl_batch'); });

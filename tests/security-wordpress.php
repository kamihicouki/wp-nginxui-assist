<?php
// Run via wp eval-file on the isolated CI installation with the normal plugin active.
if (!defined('WP_CLI') || !WP_CLI || home_url() !== 'https://example.test' || is_multisite()) exit(1);

function preview_check($ok, $label) {
    if (!$ok) throw new RuntimeException($label);
    echo "PASS $label\n";
}

preview_check(!defined('WPCTL_SECURITY_PREVIEW_LOADED') && has_action('admin_menu', 'WPCTL\\menu') !== false,
    'normal plugin does not load the diagnostic preview');
require_once ABSPATH.'wp-admin/includes/admin.php';
wp_set_current_user(1);
set_current_screen('dashboard');
preview_check(is_admin() && current_user_can('manage_options'), 'synthetic administrator');

// Compare the actual plugin options, cron schedule, job queue and crawl data without printing them.
function preview_state() {
    global $wpdb;
    $state = [];
    foreach ([
        "SELECT * FROM {$wpdb->options} WHERE option_name LIKE '%wpctl%' OR option_name = 'cron' ORDER BY option_id",
        "SELECT * FROM {$wpdb->prefix}wpctl_jobs ORDER BY id",
        "SELECT * FROM {$wpdb->prefix}wpctl_crawl ORDER BY run,digest",
    ] as $sql) {
        $state[] = $wpdb->get_results($sql, ARRAY_A);
        if ($wpdb->last_error) throw new RuntimeException('Cannot inspect isolated test database');
    }
    return $state;
}
$before = preview_state();
$requests = $reads = 0;
$marker = 'fixture-'.bin2hex(random_bytes(20));
add_filter('pre_http_request', static function () use (&$requests) {
    $requests++;
    return new WP_Error('test_network_disabled');
}, PHP_INT_MAX);
add_filter('pre_option_wpctl_direct', static function () use (&$reads, $marker) {
    $reads++;
    return $marker;
});

// Run only the newly registered menu callback. Do not initialize other admin pages.
global $wp_filter, $menu;
$previous = $wp_filter['admin_menu']->callbacks[10] ?? [];
require WP_PLUGIN_DIR.'/wp-nginxui-assist/includes/security-preview.php';
$added = array_diff_key($wp_filter['admin_menu']->callbacks[10] ?? [], $previous);
preview_check(defined('WPCTL_SECURITY_PREVIEW_LOADED') && count($added) === 1, 'one preview menu callback');
call_user_func(reset($added)['function']);
$entries = array_filter($menu, static function ($item) { return $item[2] === 'wpctl-security'; });
preview_check(count($entries) === 1 && reset($entries)[1] === 'manage_options' &&
    has_action('load-toplevel_page_wpctl-security') && has_action('toplevel_page_wpctl-security'), 'diagnostics menu requires manage_options');

// Convert wp_die to a status code so a failure cannot terminate the test with a successful exit.
class PreviewTestDie extends RuntimeException {}
add_filter('wp_die_handler', static function () {
    return static function ($message, $title, $args) {
        throw new PreviewTestDie('', (int)($args['response'] ?? 0));
    };
}, PHP_INT_MAX);
function preview_render($method, $fields, $expected = 200) {
    $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $fields;
    $status = 200;
    ob_start();
    try {
        do_action('load-toplevel_page_wpctl-security');
        if ($expected !== 200) throw new RuntimeException('Denied requests must stop before admin output');
        do_action('toplevel_page_wpctl-security');
    } catch (PreviewTestDie $e) {
        $status = $e->getCode();
    } finally {
        $html = ob_get_clean();
    }
    if ($status !== $expected || ($status !== 200 && $html !== '')) throw new RuntimeException('Unexpected preview response');
    return $html;
}

$form = preview_render('GET', []);
preview_check(strpos($form, '<iframe') === false && strpos($form, 'admin.php?page=wpctl-security') !== false &&
    preg_match('/name="wpctl_security_nonce"\s+value="([^"]+)"/', $form, $matches) &&
    wp_verify_nonce($matches[1], 'wpctl_security_open'), 'GET returns the launch form with a valid nonce');
$valid = ['wpctl_security_nonce' => $matches[1], 'token' => $marker];
$withoutAdmin = static function ($caps) {
    unset($caps['manage_options']);
    return $caps;
};
add_filter('user_has_cap', $withoutAdmin);
preview_render('GET', [], 403);
preview_render('POST', $valid, 403);
remove_filter('user_has_cap', $withoutAdmin);
preview_check(current_user_can('manage_options'), 'missing capability rejects GET and even a valid POST');

preview_render('POST', [], 403);
preview_render('POST', ['wpctl_security_nonce' => 'invalid'], 403);
preview_render('POST', ['wpctl_security_nonce' => [$matches[1]]], 403);
echo "PASS missing, invalid and non-string nonces rejected\n";

$page = preview_render('POST', $valid);
preview_check(substr_count($page, '<iframe ') === 1 && strpos($page, 'sandbox="allow-scripts"') !== false &&
    strpos($page, 'referrerpolicy="no-referrer"') !== false && preg_match('/srcdoc="([^"]+)"/', $page, $src),
    'valid POST opens a script-only sandbox');
$inner = html_entity_decode($src[1], ENT_QUOTES | ENT_HTML5, 'UTF-8');
preview_check(strpos($inner, 'ドライラン専用') !== false && strpos($inner, 'WPCTLSecurityModel') !== false &&
    strpos($inner, '<form ') === false && strpos($inner, 'admin-post.php') === false, 'dry-run controls only');
preview_check(preg_match('/<style nonce="([a-zA-Z0-9+\/=]+)">/', $inner, $nonce) &&
    substr_count($inner, '<script') === 3 && substr_count($inner, '<script nonce="'.$nonce[1].'">') === 3,
    'inline scripts and style share a CSP nonce');
$key = $nonce[1];
$policy = "default-src 'none'; script-src 'nonce-$key'; style-src 'nonce-$key'; ".
    "base-uri 'none'; connect-src 'none'; form-action 'none'; object-src 'none'";
preview_check(strpos($inner, '<meta http-equiv="Content-Security-Policy" content="'.$policy.'">') !== false,
    'CSP denies outbound connections, external scripts and form submissions');
preview_check(strpos($form.$page, $marker) === false && strpos($page, $matches[1]) === false && $reads === 0,
    'no credentials read or echoed and no WordPress nonce in the sandbox');
preview_check($requests === 0 && preview_state() === $before, 'no HTTP requests or changes to settings, cron or jobs');

// Verify the integrated normal-mode security tab uses the same authorization and sandbox isolation.
function integrated_open($method, $fields, $expected = 200) {
    $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $fields;
    $status = 200;
    ob_start();
    try {
        WPCTL\security_authorize_open();
        if ($expected !== 200) throw new RuntimeException('Denied integrated security request must stop');
        WPCTL\security_panel('local');
    } catch (PreviewTestDie $e) {
        $status = $e->getCode();
    } finally {
        $html = ob_get_clean();
    }
    if ($status !== $expected || ($status !== 200 && $html !== '')) throw new RuntimeException('Unexpected integrated security response');
    return $html;
}
$tab_form = integrated_open('GET', []);
preview_check(strpos($tab_form, 'id="wc-local-security"') !== false &&
    strpos($tab_form, '<iframe') === false &&
    strpos($tab_form, 'class="wpctl-sec-app is-wp-embedded"') !== false &&
    strpos($tab_form, 'ドライラン専用') !== false &&
    $reads === 0 && $requests === 0 && preview_state() === $before,
    'integrated security tab GET renders inline dashboard with zero network/reads/state changes');
$tab_valid = ['wpctl_security_nonce' => wp_create_nonce('wpctl_security_open'), 'token' => $marker];
add_filter('user_has_cap', $withoutAdmin);
integrated_open('POST', $tab_valid, 403);
remove_filter('user_has_cap', $withoutAdmin);
integrated_open('POST', [], 403);
integrated_open('POST', ['wpctl_security_nonce' => 'invalid'], 403);
$tab_page = integrated_open('POST', $tab_valid);
preview_check(strpos($tab_page, '<iframe') === false &&
    strpos($tab_page, 'class="wpctl-sec-app is-wp-embedded"') !== false &&
    strpos($tab_form.$tab_page, $marker) === false &&
    $reads === 0 && $requests === 0 && preview_state() === $before,
    'integrated security tab POST stays inline with authorization and zero network/reads/state changes');

<?php
// php tests/security-mode.php. Each boot gets its own PHP constants and hooks.
if (PHP_SAPI !== 'cli' || defined('ABSPATH')) exit(1);

function check_mode($ok, $message) {
    if (!$ok) throw new RuntimeException($message);
}

function run_php($file, ...$args) {
    $process = proc_open([PHP_BINARY, $file, ...$args], [1 => ['pipe', 'w'], 2 => STDERR], $pipes);
    check_mode(is_resource($process), 'Cannot start PHP');
    $result = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    check_mode(proc_close($process) === 0 && is_string($result), 'PHP subprocess failed');
    return $result;
}

$mode = $argv[1] ?? 'suite';
$root = dirname(__DIR__);
if ($mode === 'suite') {
    foreach (['invalid', 'front', 'multisite'] as $case) {
        check_mode(run_php(__FILE__, $case) === 'inactive', 'Unexpected output for '.$case);
        echo "PASS inactive $case\n";
    }
    $source = run_php(__FILE__, 'source');
    check_mode(strlen($source) === 64, 'Expected a rendered preview fingerprint');
    echo "PASS opt-in loads only the diagnostic preview\n";
    check_mode(run_php(__FILE__, 'standalone') === $source, 'Standalone and source preview differ');
    echo "PASS deterministic standalone plugin with identical sandbox and assets\n";
    exit(0);
}

// Only the APIs required by a successful preview POST are available.
function is_admin() { return $GLOBALS['mode'] !== 'front'; }
function is_multisite() { return $GLOBALS['mode'] === 'multisite'; }
function current_user_can($cap) { return $cap === 'manage_options'; }
function wp_unslash($value) { return $value; }
function wp_verify_nonce($value, $action) { return $value === 'fixture' && $action === 'wpctl_security_open'; }
function add_action($hook, $callback) {
    check_mode($hook === 'admin_menu' && !isset($GLOBALS['register']), 'Unexpected hook');
    $GLOBALS['register'] = $callback;
}
function add_menu_page($title, $label, $cap, $slug, $callback) {
    check_mode($cap === 'manage_options' && $slug === 'wpctl-security' && !isset($GLOBALS['render']),
        'Unexpected admin menu');
    $GLOBALS['render'] = $callback;
}

define('ABSPATH', __DIR__.'/');
if ($mode === 'standalone') {
    $builder = $root.'/tools/build-preview.php';
    $plugin = run_php($builder);
    check_mode($plugin === run_php($builder), 'Build output changed for the same inputs');
    check_mode(strpos($plugin, '<?php') === 0 && strpos($plugin, 'Plugin Name: WP Nginx UI Assist Security Preview') !== false,
        'Missing standalone plugin header');
    check_mode(strpos($plugin, 'file_get_contents') === false && strpos($plugin, '__DIR__') === false,
        'Standalone plugin still references external assets');
    foreach (token_get_all($plugin, TOKEN_PARSE) as $token) {
        if (is_array($token)) {
            check_mode(!in_array($token[0], [T_REQUIRE, T_REQUIRE_ONCE, T_INCLUDE, T_INCLUDE_ONCE, T_EVAL], true),
                'Unexpected code loading in standalone plugin');
        }
    }
    // No adjacent files. PHP automatically discards this private fixture on exit.
    $temp = tmpfile();
    check_mode($temp && fwrite($temp, $plugin) === strlen($plugin) && fflush($temp), 'Cannot stage preview fixture');
    $entry = stream_get_meta_data($temp)['uri'];
    $expected = [$entry];
} else {
    define('WPCTL_SECURITY_DRY_RUN', $mode === 'invalid' ? 'true' : true);
    $entry = $root.'/wp-nginxui-assist.php';
    $expected = [$entry];
    if ($mode !== 'invalid') $expected[] = $root.'/includes/security-preview.php';
}
$before = get_included_files();
require $entry;
check_mode(array_values(array_diff(get_included_files(), $before)) === array_map('realpath', $expected),
    'Unexpected files loaded during preview boot');
check_mode(!function_exists('WPCTL\\sites') && !function_exists('WPCTL\\allowed') &&
    !function_exists('WPCTL\\commit_site') && !function_exists('WPCTL\\tick') &&
    !function_exists('WPCTL\\api') && !function_exists('WPCTL\\assist_routes'), 'Legacy stack loaded');
if (in_array($mode, ['invalid', 'front', 'multisite'], true)) {
    check_mode(!isset($register), 'Admin hooks must stay inactive');
    if ($mode === 'invalid') check_mode(!defined('WPCTL_SECURITY_PREVIEW_LOADED'), 'Invalid opt-in enabled preview');
    exit('inactive');
}
check_mode(defined('WPCTL_SECURITY_PREVIEW_LOADED') && is_callable($register), 'Missing preview menu');
$register();
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = ['wpctl_security_nonce' => 'fixture'];
ob_start();
$render();
$html = ob_get_clean();
check_mode(strpos($html, 'sandbox="allow-scripts"') !== false && preg_match('/srcdoc="([^"]+)"/', $html, $src),
    'Missing preview sandbox');
$inner = html_entity_decode($src[1], ENT_QUOTES | ENT_HTML5, 'UTF-8');
check_mode(preg_match('/<style nonce="([^"]+)">/', $inner, $nonce) && strlen($nonce[1]) === 24,
    'Missing CSP nonce');
// The nonce is the only intentional per-request variation.
echo hash('sha256', str_replace($nonce[1], 'CSP_NONCE', $inner));

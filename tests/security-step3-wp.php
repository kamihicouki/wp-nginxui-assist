<?php
// wp eval-file で隔離 CI 環境（https://example.test・通常プラグイン有効）にて実行する Step 3 統合テスト。
if (!defined('WP_CLI') || !WP_CLI || home_url() !== 'https://example.test' || is_multisite()) {
    exit(1);
}

function s3_wp_check(bool $ok, string $label): void {
    if (!$ok) {
        throw new RuntimeException('FAIL: '.$label);
    }
    echo "PASS $label\n";
}

require_once ABSPATH.'wp-admin/includes/admin.php';
wp_set_current_user(1);
set_current_screen('dashboard');

global $wpdb;
function s3_wp_state(): array {
    global $wpdb;
    $state = [];
    foreach ([
        "SELECT * FROM {$wpdb->options} WHERE option_name LIKE '%wpctl%' OR option_name = 'cron' ORDER BY option_id",
        "SELECT * FROM {$wpdb->prefix}wpctl_jobs ORDER BY id",
    ] as $sql) {
        $state[] = $wpdb->get_results($sql, ARRAY_A);
        if ($wpdb->last_error) {
            throw new RuntimeException('Cannot inspect isolated DB');
        }
    }
    return $state;
}

$before = s3_wp_state();
$httpCalls = 0;
$directReads = 0;
add_filter('pre_http_request', static function () use (&$httpCalls) {
    $httpCalls++;
    return new WP_Error('test_network_disabled');
}, PHP_INT_MAX);
add_filter('pre_option_wpctl_direct', static function ($val) use (&$directReads) {
    $directReads++;
    return $val;
}, PHP_INT_MAX);

// 1. デフォルト（WPCTL_SECURITY_READ_DEV 未定義）では無効かつ DB / HTTP 無副作用
s3_wp_check(function_exists('WPCTL\\security_read_status'), 'Step 3 connection module loaded in normal mode');
$st = WPCTL\security_read_status();
s3_wp_check($st['enabled'] === false && $st['connected'] === false, 'security read connection disabled by default');
s3_wp_check(WPCTL\security_read_allowed() === false, 'security_read_allowed() is false by default');

// 2. security_connect / security_refresh / security_disconnect が permitted() で拒否される
foreach (['security_connect', 'security_refresh', 'security_disconnect'] as $op) {
    s3_wp_check(WPCTL\permitted('local', $op) === false, "permitted('local', '$op') denied when opt-in disabled");
}

// 3. security_connection_panel() はフォームを描画せず、無効理由と案内のみ出す
ob_start();
WPCTL\security_connection_panel();
$panelHtml = ob_get_clean();
s3_wp_check(strpos($panelHtml, 'wc-sec-conn-fold') !== false && strpos($panelHtml, '<form') === false && strpos($panelHtml, 'WPCTL_SECURITY_DRY_RUN') !== false,
    'disabled security_connection_panel hides token form and shows dry-run note');

// 4. 通常ドライラン表示（wpctl_security_live 未指定）でシード埋め込みなし・直描きダッシュボード表示
$_SERVER['REQUEST_METHOD'] = 'GET';
$_POST = [];
ob_start();
WPCTL\security_panel('local');
$secHtml = ob_get_clean();
s3_wp_check(strpos($secHtml, '<iframe') === false &&
    strpos($secHtml, 'class="wpctl-sec-app is-wp-embedded"') !== false &&
    strpos($secHtml, '<script id="wpctl-security-seed"') === false,
    'integrated security panel renders inline dashboard without live seed on normal GET');

// 4b. 隔離 iframe ヘルパー（security_sandbox_html）も引き続き 3 スクリプト構成を維持
$sandboxHtml = WPCTL\security_sandbox_html(null);
s3_wp_check(preg_match('/srcdoc="([^"]+)"/', $sandboxHtml, $src) === 1, 'security_sandbox_html renders sandbox');
$inner = html_entity_decode($src[1], ENT_QUOTES | ENT_HTML5, 'UTF-8');
s3_wp_check(strpos($inner, '<script id="wpctl-security-seed"') === false && substr_count($inner, '<script') === 3,
    'security_sandbox_html(null) emits no live seed and keeps exactly 3 scripts');

// 5. 無効状態での security_build_live_seed() は安全にエラーコードを返す
$seed = WPCTL\security_build_live_seed();
s3_wp_check($seed['schema'] === 'wpctl_security_seed_v1' && $seed['snapshot'] === null && is_string($seed['error']) && $seed['error'] !== '',
    'security_build_live_seed fails closed when opt-in disabled');

// 6. マスキングと匿名集計関数が WP 環境でも無副作用で機能する
$masked = WPCTL\redact_nginx_config("server {\n    listen 443 ssl;\n    server_name example.test;\n    ssl_certificate_key /etc/ssl/private/site.key;\n}\n", 'example.test');
s3_wp_check($masked['ok'] === true && strpos($masked['redacted'], 'site.key') === false,
    'redact_nginx_config strips secret key path in WP environment');

s3_wp_check($httpCalls === 0 && $directReads === 0 && s3_wp_state() === $before,
    'zero HTTP requests, zero wpctl_direct reads, and DB/cron/jobs byte-for-byte unchanged');

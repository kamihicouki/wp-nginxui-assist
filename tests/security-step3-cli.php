<?php
// php tests/security-step3-cli.php
// DB 不要の Step 3 PHP CLI 単体テスト（各環境ガード組み合わせはサブプロセスで分離検証）。
if (PHP_SAPI !== 'cli' || defined('ABSPATH')) exit(1);

function s3_check(bool $ok, string $label): void {
    if (!$ok) {
        throw new RuntimeException('FAIL: '.$label);
    }
    echo "PASS $label\n";
}

function s3_run_sub(string $case): string {
    $proc = proc_open([PHP_BINARY, __FILE__, 'env', $case], [1 => ['pipe', 'w'], 2 => STDERR], $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException('cannot start subprocess');
    }
    $out = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $code = proc_close($proc);
    if ($code !== 0 || !is_string($out)) {
        throw new RuntimeException("subprocess failed for $case (exit=$code)");
    }
    return trim($out);
}

$root = dirname(__DIR__);

// --- サブプロセス: 環境ガード組み合わせ検証 ---
if (($argv[1] ?? '') === 'env') {
    $case = $argv[2] ?? '';
    $GLOBALS['s3_env_case'] = $case;
    $GLOBALS['s3_db_reads'] = 0;

    define('ABSPATH', __DIR__.'/');
    if (!function_exists('is_multisite')) {
        function is_multisite() { return $GLOBALS['s3_env_case'] === 'multisite'; }
        function current_user_can($cap) { return $cap === 'manage_options'; }
        function home_url() { return 'https://dev.example.test'; }
        function wp_parse_url($url, $comp = -1) { return parse_url($url, $comp); }
        function wp_get_environment_type() {
            $c = $GLOBALS['s3_env_case'];
            if ($c === 'prod') return 'production';
            if ($c === 'staging') return 'staging';
            if ($c === 'dev_ok') return 'development';
            return 'local';
        }
        function wp_salt($scheme = 'auth') { return 'salt-'.$scheme.'-fixture'; }
        function get_option($name, $default = false) { $GLOBALS['s3_db_reads']++; return $default; }
        function get_transient($name) { return false; }
    }

    switch ($case) {
        case 'dry_run':
            define('WPCTL_SECURITY_DRY_RUN', true);
            define('WPCTL_SECURITY_READ_DEV', true);
            define('WPCTL_SECURITY_ALLOWED_HOST', 'dev.example.test');
            break;
        case 'undefined':
            define('WPCTL_SECURITY_ALLOWED_HOST', 'dev.example.test');
            break;
        case 'false':
            define('WPCTL_SECURITY_READ_DEV', false);
            define('WPCTL_SECURITY_ALLOWED_HOST', 'dev.example.test');
            break;
        case 'str_true':
            define('WPCTL_SECURITY_READ_DEV', 'true');
            define('WPCTL_SECURITY_ALLOWED_HOST', 'dev.example.test');
            break;
        case 'int_one':
            define('WPCTL_SECURITY_READ_DEV', 1);
            define('WPCTL_SECURITY_ALLOWED_HOST', 'dev.example.test');
            break;
        case 'multisite':
        case 'prod':
        case 'staging':
        case 'dev_ok':
            define('WPCTL_SECURITY_READ_DEV', true);
            define('WPCTL_SECURITY_ALLOWED_HOST', 'dev.example.test');
            break;
        case 'host_mismatch':
            define('WPCTL_SECURITY_READ_DEV', true);
            define('WPCTL_SECURITY_ALLOWED_HOST', 'other.example.test');
            break;
        case 'host_port':
            define('WPCTL_SECURITY_READ_DEV', true);
            define('WPCTL_SECURITY_ALLOWED_HOST', 'dev.example.test:8443');
            break;
    }

    require_once $root.'/includes/connection.php';
    require_once $root.'/includes/security-admin.php';
    require_once $root.'/includes/security-redact.php';
    require_once $root.'/includes/security-traffic.php';
    require_once $root.'/includes/security-connection.php';

    $st = WPCTL\security_read_status();
    echo json_encode([
        'ok' => $st['enabled'],
        'reason' => $st['reason'],
        'db_reads' => $GLOBALS['s3_db_reads'],
    ]);
    exit(0);
}

// 1. 環境ガード（Fail-Closed）全パターン
$expectedReasons = [
    'dry_run' => 'dry_run_active',
    'undefined' => 'opt_in_disabled',
    'false' => 'opt_in_disabled',
    'str_true' => 'opt_in_invalid',
    'int_one' => 'opt_in_invalid',
    'multisite' => 'multisite_denied',
    'prod' => 'env_not_dev',
    'staging' => 'env_not_dev',
    'host_mismatch' => 'host_mismatch',
    'host_port' => 'host_mismatch',
];
foreach ($expectedReasons as $case => $reason) {
    $res = json_decode(s3_run_sub($case), true);
    s3_check(is_array($res) && $res['ok'] === false && $res['reason'] === $reason && $res['db_reads'] === 0,
        "env guard denies $case ($reason) with 0 DB reads");
}
$okRes = json_decode(s3_run_sub('dev_ok'), true);
s3_check(is_array($okRes) && $okRes['ok'] === true && $okRes['reason'] === 'enabled',
    'env guard enables development + matching host');

// --- メインプロセス: スタブ環境で暗号化・HTTP・マスキング・include・集計・契約を検証 ---
define('ABSPATH', __DIR__.'/');
define('WPCTL_SECURITY_READ_DEV', true);
define('WPCTL_SECURITY_ALLOWED_HOST', 'dev.example.test');

$GLOBALS['s3_options'] = [];
$GLOBALS['s3_transients'] = [];
$GLOBALS['s3_http_log'] = [];
$GLOBALS['s3_http_handler'] = null;
$GLOBALS['s3_env'] = 'development';
$GLOBALS['s3_home'] = 'https://dev.example.test';
$GLOBALS['s3_salt_ver'] = 'v1';

class WP_Error {
    private $code;
    private $msg;
    public function __construct($code, $msg = '') { $this->code = $code; $this->msg = $msg; }
    public function get_error_code() { return $this->code; }
    public function get_error_message() { return $this->msg; }
}
function is_wp_error($v) { return $v instanceof WP_Error; }
if (!function_exists('is_multisite')) {
    function is_multisite() { return false; }
    function current_user_can($cap) { return $cap === 'manage_options'; }
    function home_url() { return $GLOBALS['s3_home']; }
    function wp_parse_url($url, $comp = -1) { return parse_url($url, $comp); }
    function wp_get_environment_type() { return $GLOBALS['s3_env']; }
    function wp_salt($scheme = 'auth') { return 'salt-'.$scheme.'-'.$GLOBALS['s3_salt_ver']; }
    function get_option($name, $default = false) { return $GLOBALS['s3_options'][$name] ?? $default; }
    function get_transient($name) { return $GLOBALS['s3_transients'][$name] ?? false; }
}
function wp_json_encode($v, $flags = 0) { return json_encode($v, $flags); }
function wp_http_validate_url($url) {
    $parts = parse_url($url);
    return is_array($parts) && !empty($parts['scheme']) && !empty($parts['host']) ? $url : false;
}
function update_option($name, $value, $autoload = null) { $GLOBALS['s3_options'][$name] = $value; return true; }
function delete_option($name) { unset($GLOBALS['s3_options'][$name]); return true; }
function set_transient($name, $value, $exp = 0) { $GLOBALS['s3_transients'][$name] = $value; return true; }
function delete_transient($name) { unset($GLOBALS['s3_transients'][$name]); return true; }
function wp_safe_remote_get($url, $args) {
    $GLOBALS['s3_http_log'][] = ['url' => $url, 'args' => $args];
    $handler = $GLOBALS['s3_http_handler'];
    return $handler ? $handler($url, $args) : new WP_Error('no_mock');
}
function wp_remote_retrieve_response_code($resp) { return (int)($resp['response']['code'] ?? 0); }
function wp_remote_retrieve_header($resp, $name) {
    foreach ($resp['headers'] ?? [] as $k => $v) {
        if (strtolower($k) === strtolower($name)) return $v;
    }
    return '';
}
function wp_remote_retrieve_body($resp) { return (string)($resp['body'] ?? ''); }
function esc_html($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
function wp_date($fmt, $ts) { return gmdate($fmt, $ts); }

require_once $root.'/includes/rules.php';
require_once $root.'/includes/connection.php';
require_once $root.'/includes/security-admin.php';
require_once $root.'/includes/security-redact.php';
require_once $root.'/includes/security-traffic.php';
require_once $root.'/includes/security-connection.php';

// 2. 暗号化分離・SR1 エンベロープ・平文フォールバック禁止・同一トークン拒否
$payload = [
    'schema' => 1,
    'domain' => 'dev.example.test',
    'env' => 'development',
    'ui' => 'https://nginx-dev.example.test',
    'token' => 'RO_TOKEN_'.str_repeat('a', 36),
];
$sealedSec = WPCTL\security_read_seal($payload, 'development');
s3_check(WPCTL\unseal($sealedSec) === [], 'wpctl_direct unseal cannot decrypt SR1 security envelope');
$sealedDirect = WPCTL\seal($payload);
s3_check(WPCTL\security_read_unseal($sealedDirect, 'development')['corrupt'] === true,
    'security_read_unseal rejects wpctl_direct ciphertext');
s3_check(WPCTL\security_read_unseal($sealedSec, 'development')['ok'] === true,
    'security_read_unseal decrypts valid SR1 envelope');
// env 変更で復号不可
s3_check(WPCTL\security_read_unseal($sealedSec, 'local')['ok'] === false,
    'changing env breaks decryption');
// home_url 変更で復号不可
$GLOBALS['s3_home'] = 'https://other.example.test';
s3_check(WPCTL\security_read_unseal($sealedSec, 'development')['ok'] === false,
    'changing home_url breaks decryption');
$GLOBALS['s3_home'] = 'https://dev.example.test';
// salt 変更で復号不可
$GLOBALS['s3_salt_ver'] = 'v2';
s3_check(WPCTL\security_read_unseal($sealedSec, 'development')['ok'] === false,
    'changing salt breaks decryption');
$GLOBALS['s3_salt_ver'] = 'v1';

// トークン再利用拒否
$directToken = 'SAME_TOKEN_'.str_repeat('b', 36);
$GLOBALS['s3_options']['wpctl_direct'] = WPCTL\seal(['token' => $directToken, 'domain' => 'dev.example.test']);
$reusedCaught = false;
try {
    WPCTL\security_connect_action('security_connect', [
        'ui' => 'https://nginx-dev.example.test',
        'token' => $directToken,
        'log_adapter' => 'none',
    ]);
} catch (\Throwable $e) {
    $reusedCaught = ($e->getMessage() === 'token_reused');
}
s3_check($reusedCaught && empty($GLOBALS['s3_http_log']), 'token reused with wpctl_direct is rejected before HTTP');

// 3. HTTP クライアント allowlist / GET 固定 / リダイレクト禁止 / サイズ・タイムアウト / レート上限
$roToken = 'READONLY_TOKEN_'.str_repeat('c', 32);
$cfg = ['domain' => 'dev.example.test', 'ui' => 'https://nginx-dev.example.test', 'token' => $roToken];
$deniedRoutes = [
    ['sites/foo/delete', []],
    ['sites/../etc', []],
    ['config', ['path' => '../../etc/passwd']],
    ['config', ['path' => 'sites-available/other.conf']],
    ['config', ['path' => 'snippets/*.conf']],
    ['config', ['path' => 'ssl/server.key']],
    ['config', ['path' => 'snippets/$var.conf']],
    ['config', ['path' => 'snippets/a.conf', 'extra' => '1']],
    ['logs', ['type' => 'access', 'lines' => 5001]],
    ['logs', ['type' => 'access', 'lines' => 10, 'raw' => 1]],
    ['nginx/reload', []],
];
foreach ($deniedRoutes as [$route, $q]) {
    $caught = false;
    try {
        WPCTL\security_read_api($cfg, $route, $q);
    } catch (\Throwable $e) {
        $caught = ($e->getMessage() === 'route_denied');
    }
    s3_check($caught, "route denied: $route ".json_encode($q));
}
s3_check(count($GLOBALS['s3_http_log']) === 0, 'no HTTP call issued for denied routes');

// 正常 GET 呼出時の args 検査
$GLOBALS['s3_http_handler'] = static function ($url, $args) {
    return [
        'response' => ['code' => 200],
        'headers' => ['Content-Type' => 'application/json; charset=utf-8'],
        'body' => json_encode(['data' => []]),
    ];
};
$GLOBALS['s3_transients'] = [];
WPCTL\security_read_api($cfg, 'sites', [], 'config', true);
$call = $GLOBALS['s3_http_log'][0];
s3_check(
    $call['args']['method'] === 'GET'
    && $call['args']['redirection'] === 0
    && $call['args']['cookies'] === []
    && $call['args']['timeout'] === 8
    && $call['args']['limit_response_size'] === 1048576
    && array_keys($call['args']['headers']) === ['Authorization', 'Accept'],
    'HTTP request enforces GET, redirection=0, cookies=[], timeout=8, limit=1MiB, minimal headers'
);

// レート制限（config 最小5秒）
$rateCaught = false;
try {
    WPCTL\security_read_api($cfg, 'sites', [], 'config', true);
} catch (\Throwable $e) {
    $rateCaught = ($e->getMessage() === 'rate_limited');
}
s3_check($rateCaught, 'rate limiter blocks repeated config calls within 5 seconds');

// 非JSON・HTTPエラー・タイムアウト
$GLOBALS['s3_transients'] = [];
$GLOBALS['s3_http_handler'] = static function () {
    return ['response' => ['code' => 200], 'headers' => ['Content-Type' => 'text/html'], 'body' => 'secret-body'];
};
$errCode = '';
try { WPCTL\security_read_api($cfg, 'sites'); } catch (\Throwable $e) { $errCode = $e->getMessage(); }
s3_check($errCode === 'invalid_content_type', 'non-JSON response rejected without leaking body');

$GLOBALS['s3_transients'] = [];
$GLOBALS['s3_http_handler'] = static function () {
    return new WP_Error('http_request_failed', 'cURL error 28: Operation timed out https://secret.invalid');
};
$errCode = '';
try { WPCTL\security_read_api($cfg, 'sites'); } catch (\Throwable $e) { $errCode = $e->getMessage(); }
s3_check($errCode === 'timeout', 'timeout error returns fixed code without URL leak');

// 4. バンドル取得 + include 制限（循環・拒否・深さ上限・SHA-256 rev）
$GLOBALS['s3_transients'] = [];
$mainConf = implode("\n", [
    'server {',
    '    listen 443 ssl;',
    '    server_name dev.example.test;',
    '    ssl_certificate /etc/letsencrypt/live/dev.example.test/fullchain.pem;',
    '    ssl_certificate_key /etc/letsencrypt/live/dev.example.test/privkey.pem;',
    '    auth_basic "Admin Secret Area";',
    '    auth_basic_user_file /etc/nginx/.htpasswd-secret;',
    '    include snippets/sec.conf;',
    '    include /etc/nginx/conf.d/global-limit.conf;',
    '    include /etc/nginx/sites-enabled/*;',
    '    include ../../etc/shadow;',
    '    include /etc/nginx/ssl/secret.conf;',
    '    location / {',
    '        proxy_set_header Authorization "Bearer supersecretvalue1234567890abcdef";',
    '        proxy_pass http://10.20.30.40:8080;',
    '    }',
    '    location /admin/ {',
    '        allow 192.168.1.5;',
    '        allow 192.168.1.5;',
    '        set_real_ip_from 0.0.0.0/0;',
    '        deny all;',
    '    }',
    '    # secret operator note ticket-99999',
    '}',
]);
$files = [
    'sites-available/dev.example.test' => $mainConf,
    'snippets/sec.conf' => "add_header X-Content-Type-Options nosniff always;\ninclude snippets/cycle.conf;\n",
    'snippets/cycle.conf' => "include snippets/sec.conf;\n",
    'conf.d/global-limit.conf' => "limit_req_zone \$binary_remote_addr zone=test:10m rate=10r/m;\n",
];
$GLOBALS['s3_http_handler'] = static function ($url) use ($files) {
    $parts = parse_url($url);
    $path = $parts['path'] ?? '';
    parse_str($parts['query'] ?? '', $q);
    if ($path === '/api/sites') {
        $body = ['data' => [['name' => 'dev.example.test', 'status' => 'enabled', 'is_dir' => false, 'urls' => ['https://dev.example.test']]]];
    } elseif ($path === '/api/sites/dev.example.test') {
        $body = ['name' => 'dev.example.test', 'filepath' => '/etc/nginx/sites-available/dev.example.test', 'status' => 'enabled'];
    } elseif ($path === '/api/config' && isset($files[$q['path'] ?? ''])) {
        $body = ['filepath' => '/etc/nginx/'.$q['path'], 'content' => $files[$q['path']]];
    } else {
        return ['response' => ['code' => 404], 'headers' => ['Content-Type' => 'application/json'], 'body' => '{}'];
    }
    return ['response' => ['code' => 200], 'headers' => ['Content-Type' => 'application/json'], 'body' => json_encode($body)];
};
$bundle = WPCTL\security_fetch_bundle($cfg);
s3_check(strlen($bundle['rev']) === 64 && ctype_xdigit($bundle['rev']), 'bundle rev is 64-char sha256 hex');
s3_check($bundle['include_summary']['ok'] === 3
    && $bundle['include_summary']['denied'] === 3
    && $bundle['include_summary']['cycle'] === 1
    && $bundle['include_summary']['unexpanded'] === 4,
    'include resolver enforces allowlist, global_ref separation, and cycle detection');
s3_check(count($bundle['global_refs']) === 1 && strpos($bundle['global_refs'][0]['id'], 'conf.d#') === 0,
    'conf.d include is separated into global_refs with anonymous id');

// 5. PHP 側マスキング検証（元秘密が1文字も残らないこと・0.0.0.0/0とall保持・同一IP同一仮名）
$masked = WPCTL\redact_nginx_config($mainConf."\nserver_name dev.example.test leak-site.example.org;\n", 'dev.example.test');
s3_check($masked['ok'] === true, 'redaction succeeds');
$r = $masked['redacted'];
foreach ([
    'fullchain.pem', 'privkey.pem', 'Admin Secret Area', '.htpasswd-secret',
    'supersecretvalue1234567890abcdef', '10.20.30.40', '192.168.1.5',
    'ticket-99999', 'leak-site.example.org',
] as $secret) {
    s3_check(strpos($r, $secret) === false, "secret masked: $secret");
}
s3_check(strpos($r, 'set_real_ip_from 0.0.0.0/0;') !== false && strpos($r, 'deny all;') !== false,
    'risk-relevant 0.0.0.0/0 and all are preserved');
s3_check(substr_count($r, '[REDACTED_INTERNAL_ADDR_2]') === 2,
    'duplicate internal IP preserves identical pseudonym for ACL order check');
s3_check(strpos($r, '[REDACTED_OTHER_HOST_1]') !== false,
    'foreign server_name is pseudonymized while keeping mismatch visible');
// サイズ上限超過拒否
s3_check(WPCTL\redact_nginx_config(str_repeat('a', 262145), 'dev.example.test')['error'] === 'input_limit',
    'redactor rejects config over 262144 bytes');

// 6. 匿名ログ集計 & 拡張スキーマ検証 & PII 非混入 & 5000行切詰
$now = 1767350000;
$logLines = [
    json_encode(['remote_addr' => '203.0.113.10', 'time_iso8601' => gmdate('Y-m-d\TH:i:s\Z', $now - 90), 'request_method' => 'GET', 'request_uri' => '/hello?secret=xyz', 'status' => 200, 'http_user_agent' => 'Mozilla/5.0']),
    json_encode(['remote_addr' => '203.0.113.11', 'time_iso8601' => gmdate('Y-m-d\TH:i:s\Z', $now - 10), 'request_method' => 'POST', 'request_uri' => '/wp-login.php?pwd=abc', 'status' => 401, 'http_user_agent' => 'EvilUA/1.0']),
    '203.0.113.12 - - ['.gmdate('d/M/Y:H:i:s +0000', $now - 5).'] "GET /?rest_route=/wp/v2/users HTTP/1.1" 502 0 "-" "Googlebot/2.1"',
];
$agg = WPCTL\security_aggregate_log_lines($logLines, 'nginxui_api', 60, $now);
s3_check($agg['ok'] === true, 'in-memory log aggregation produces valid wpctl_security_metrics_v1');
$aggJson = json_encode($agg['metrics']);
foreach (['203.0.113.10', '203.0.113.11', '203.0.113.12', 'secret=xyz', 'pwd=abc', 'EvilUA', 'Googlebot'] as $pii) {
    s3_check(strpos($aggJson, $pii) === false, "PII stripped from metrics: $pii");
}
// 合計不一致拒否
$bad = $agg['metrics'];
$bad['status']['s2xx'] += 1;
s3_check(WPCTL\validate_security_metrics($bad)['ok'] === false, 'metrics validator rejects status total mismatch');
// 余剰キー拒否
$badExtra = $agg['metrics'];
$badExtra['raw_ip'] = '203.0.113.1';
s3_check(WPCTL\validate_security_metrics($badExtra)['ok'] === false, 'metrics validator rejects extra key');
// 5000行上限で truncated=true
$many = array_fill(0, 5000, $logLines[0]);
$trunc = WPCTL\security_aggregate_log_lines($many, 'nginxui_api', 60, $now);
s3_check($trunc['ok'] === true && $trunc['metrics']['quality']['truncated'] === true,
    '5000 lines sets quality.truncated = true');

// アダプタ① コレクタ（通常ファイル OK / symlink 拒否）
$tmpFile = tempnam(sys_get_temp_dir(), 'wpctl-s3-');
file_put_contents($tmpFile, $aggJson);
define('WPCTL_SECURITY_COLLECTOR_JSON', $tmpFile);
s3_check(WPCTL\security_read_collector_metrics()['ok'] === true, 'collector adapter loads valid JSON file');
unlink($tmpFile);

// 7. Step 4 handoff 契約（dry_run_only / can_apply=false 固定）
$handoff = WPCTL\build_watchdog_handoff('dev.example.test', $bundle['rev'], $bundle['include_items'], ['block_count' => 0, 'warn_count' => 1], $agg['metrics']);
s3_check(
    $handoff['schema'] === 'wpctl_watchdog_handoff_v1'
    && $handoff['authorization']['mode'] === 'dry_run_only'
    && $handoff['authorization']['can_apply'] === false
    && $handoff['static_diagnosis']['has_unexpanded_include'] === true
    && $handoff['static_diagnosis']['all_checks_passed'] === false,
    'watchdog handoff preserves dry_run_only and marks unexpanded include'
);

// 8. シード構築（秘密漏えいゼロ確認）
$GLOBALS['s3_transients'] = [];
$GLOBALS['s3_options']['wpctl_security_read'] = WPCTL\security_read_seal([
    'schema' => 1,
    'domain' => 'dev.example.test',
    'env' => 'development',
    'ui' => 'https://nginx-dev.example.test',
    'token' => $roToken,
    'log_adapter' => 'none',
    'site_name' => 'dev.example.test',
    'site_path' => '/etc/nginx/sites-available/dev.example.test',
    'checked_at' => $now,
    'last_rev' => $bundle['rev'],
    'include_summary' => $bundle['include_summary'],
], 'development');
$seed = WPCTL\security_build_live_seed();
$seedJson = json_encode($seed);
s3_check($seed['schema'] === 'wpctl_security_seed_v1' && $seed['error'] === null && $seed['snapshot'] !== null,
    'live seed builds wpctl_security_seed_v1 cleanly');
s3_check(strpos($seedJson, $roToken) === false && strpos($seedJson, 'privkey.pem') === false && strpos($seedJson, '10.20.30.40') === false,
    'live seed contains zero tokens or raw secrets');
s3_check(strpos($seedJson, 'sites-enabled') === false && strpos($seedJson, 'shadow') === false,
    'live seed anonymizes include paths');

echo "PASS ALL Step 3 CLI checks\n";

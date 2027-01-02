<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// 匿名アクセスログ集計の検証・2アダプタ取得・Step 4 Watchdog 受け渡し契約生成。
// 生ログ・個別 IP・UA 原文・クエリ文字列・ハッシュ化 IP を DB や返却値に一切残さない。
// PHP 7.4+ 互換。

const SECURITY_METRICS_SCHEMA = 'wpctl_security_metrics_v1';
const SECURITY_HANDOFF_SCHEMA = 'wpctl_watchdog_handoff_v1';
const SECURITY_MAX_LOG_LINES = 5000;
const SECURITY_MAX_COLLECTOR_BYTES = 262144;
const SECURITY_MAX_COUNT = 1000000000;

function security_route_keys(): array {
    return [
        'public', 'wp_login', 'wp_admin', 'rest_api', 'forms_ajax',
        'webhook', 'wp_cron', 'static_assets', 'secret_probe', 'other',
    ];
}

function security_status_keys(): array {
    return ['s2xx', 's3xx', 's401_403', 's404', 's429', 's4xx_other', 's502_504', 's5xx_other'];
}

function security_exact_keys($value, array $expected): bool {
    if (!is_array($value) || count($value) !== count($expected)) {
        return false;
    }
    foreach ($expected as $k) {
        if (!array_key_exists($k, $value)) {
            return false;
        }
    }
    return true;
}

function security_int_in($value, int $min, int $max): bool {
    return is_int($value) && $value >= $min && $value <= $max;
}

/**
 * wpctl_security_metrics_v1 スキーマの厳密整合検査（§4.3・§4.4）。
 * 返却: ['ok' => bool, 'metrics' => ?array, 'error' => ?string]
 */
function validate_security_metrics($data): array {
    $topKeys = ['schema', 'adapter', 'windowEnd', 'core', 'routes', 'status', 'signals', 'quality'];
    if (!security_exact_keys($data, $topKeys)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_schema'];
    }
    if ($data['schema'] !== SECURITY_METRICS_SCHEMA) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_schema'];
    }
    if (!in_array($data['adapter'], ['collector', 'nginxui_api'], true)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_adapter'];
    }
    if (!is_string($data['windowEnd']) || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/D', $data['windowEnd']) !== 1) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_window_end'];
    }

    // 第1層: core 7項目
    $coreKeys = ['windowSeconds', 'lagSeconds', 'baseline', 'requests', 'loginFailures', 'errors', 'clients'];
    $core = $data['core'];
    if (!security_exact_keys($core, $coreKeys)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_core'];
    }
    if (!security_int_in($core['windowSeconds'], 10, 3600) || !security_int_in($core['lagSeconds'], 0, 86400)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_core_range'];
    }
    foreach (['baseline', 'requests', 'loginFailures', 'errors', 'clients'] as $k) {
        if (!security_int_in($core[$k], 0, SECURITY_MAX_COUNT)) {
            return ['ok' => false, 'metrics' => null, 'error' => 'invalid_core_range'];
        }
    }

    // 第2層: routes 10カテゴリ
    $routeKeys = security_route_keys();
    $routes = $data['routes'];
    if (!security_exact_keys($routes, $routeKeys)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_routes'];
    }
    $sumCurrent = 0;
    $sumBaseline = 0;
    foreach ($routeKeys as $rk) {
        $row = $routes[$rk];
        if (!security_exact_keys($row, ['current', 'baseline', 'post'])) {
            return ['ok' => false, 'metrics' => null, 'error' => 'invalid_route_row'];
        }
        foreach (['current', 'baseline', 'post'] as $fk) {
            if (!security_int_in($row[$fk], 0, SECURITY_MAX_COUNT)) {
                return ['ok' => false, 'metrics' => null, 'error' => 'invalid_route_range'];
            }
        }
        if ($row['post'] > $row['current']) {
            return ['ok' => false, 'metrics' => null, 'error' => 'inconsistent_post'];
        }
        $sumCurrent += $row['current'];
        $sumBaseline += $row['baseline'];
    }

    // 第2層: status 8分類
    $statusKeys = security_status_keys();
    $status = $data['status'];
    if (!security_exact_keys($status, $statusKeys)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_status'];
    }
    $sumStatus = 0;
    foreach ($statusKeys as $sk) {
        if (!security_int_in($status[$sk], 0, SECURITY_MAX_COUNT)) {
            return ['ok' => false, 'metrics' => null, 'error' => 'invalid_status_range'];
        }
        $sumStatus += $status[$sk];
    }

    // 第2層: signals 4項目
    $signals = $data['signals'];
    if (!security_exact_keys($signals, ['crawlerHintCount', 'topClientMaxRequests', 'sharedIpCandidate', 'postRatioPermille'])) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_signals'];
    }
    if (!security_int_in($signals['crawlerHintCount'], 0, SECURITY_MAX_COUNT)
        || !security_int_in($signals['topClientMaxRequests'], 0, SECURITY_MAX_COUNT)
        || !is_bool($signals['sharedIpCandidate'])
        || !security_int_in($signals['postRatioPermille'], 0, 1000)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_signals_range'];
    }

    // 第2層: quality 7項目
    $quality = $data['quality'];
    if (!security_exact_keys($quality, [
        'truncated', 'missingSamples', 'clockSkewSeconds', 'logRotated',
        'parserDroppedLines', 'totalParsedLines', 'realIpTrusted',
    ])) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_quality'];
    }
    if (!is_bool($quality['truncated'])
        || !is_bool($quality['missingSamples'])
        || !security_int_in($quality['clockSkewSeconds'], -86400, 86400)
        || !is_bool($quality['logRotated'])
        || !security_int_in($quality['parserDroppedLines'], 0, SECURITY_MAX_COUNT)
        || !security_int_in($quality['totalParsedLines'], 0, SECURITY_MAX_COUNT)
        || !is_bool($quality['realIpTrusted'])) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_quality_range'];
    }

    // 合計等式・不等式の整合性検査
    if ($sumCurrent !== $core['requests'] || $sumBaseline !== $core['baseline'] || $sumStatus !== $core['requests']) {
        return ['ok' => false, 'metrics' => null, 'error' => 'inconsistent_totals'];
    }
    if ($status['s502_504'] + $status['s5xx_other'] !== $core['errors']) {
        return ['ok' => false, 'metrics' => null, 'error' => 'inconsistent_errors'];
    }
    if ($core['loginFailures'] > $routes['wp_login']['current'] || $core['loginFailures'] > $core['requests']) {
        return ['ok' => false, 'metrics' => null, 'error' => 'inconsistent_login'];
    }
    if ($core['clients'] > $core['requests'] || ($core['requests'] > 0 && $core['clients'] < 1)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'inconsistent_clients'];
    }
    if ($signals['topClientMaxRequests'] > $core['requests']) {
        return ['ok' => false, 'metrics' => null, 'error' => 'inconsistent_top_client'];
    }
    if ($core['requests'] > 0 && ($signals['topClientMaxRequests'] * $core['clients'] < $core['requests'])) {
        return ['ok' => false, 'metrics' => null, 'error' => 'inconsistent_top_client'];
    }
    if ($signals['crawlerHintCount'] > $core['requests']) {
        return ['ok' => false, 'metrics' => null, 'error' => 'inconsistent_crawler'];
    }

    return ['ok' => true, 'metrics' => $data, 'error' => null];
}

/**
 * パス文字列を閉じた 10 経路カテゴリへ分類し、生パスは即座に破棄する。
 */
function security_classify_route(string $path): string {
    $qpos = strpos($path, '?');
    $p = strtolower($qpos === false ? $path : substr($path, 0, $qpos));
    $q = $qpos === false ? '' : strtolower(substr($path, $qpos + 1));

    if (strpos($p, 'wp-config') !== false || strpos($p, '.env') !== false
        || strpos($p, '.git') !== false || strpos($p, '.htpasswd') !== false
        || strpos($p, '.htaccess') !== false || strpos($p, 'xmlrpc.php') !== false) {
        return 'secret_probe';
    }
    if (strpos($p, 'wp-login.php') !== false) {
        return 'wp_login';
    }
    if (strpos($p, 'admin-ajax.php') !== false || strpos($p, 'admin-post.php') !== false
        || strpos($p, '/contact') !== false || strpos($p, '/inquiry') !== false
        || strpos($p, '/application') !== false || strpos($p, '/form') !== false
        || strpos($p, '/checkout') !== false) {
        return 'forms_ajax';
    }
    if (strpos($p, 'webhook') !== false || strpos($p, '/wc-api/') !== false
        || strpos($p, '/stripe/') !== false || strpos($p, '/paypal/') !== false) {
        return 'webhook';
    }
    if (strpos($p, 'wp-cron.php') !== false) {
        return 'wp_cron';
    }
    if (strpos($p, '/wp-json/') !== false || strpos($q, 'rest_route=') !== false) {
        return 'rest_api';
    }
    if (strpos($p, '/wp-admin') !== false) {
        return 'wp_admin';
    }
    if (preg_match('/\.(?:css|js|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|map)$/i', $p) === 1) {
        return 'static_assets';
    }
    if ($p === '' || $p[0] === '/') {
        return 'public';
    }
    return 'other';
}

/**
 * 1 行のアクセスログ（JSON escape=json または combined 形式）をメモリ内でパースする。
 * 返却は一時配列のみ。呼び出し側で集計直後に unset() して破棄する。
 */
function security_parse_log_line(string $line): ?array {
    $trimmed = trim($line);
    if ($trimmed === '') {
        return null;
    }
    if ($trimmed[0] === '{') {
        $obj = json_decode($trimmed, true);
        if (!is_array($obj)) {
            return null;
        }
        $ip = isset($obj['remote_addr']) && is_string($obj['remote_addr']) ? $obj['remote_addr'] : '';
        $status = isset($obj['status']) ? (int)$obj['status'] : 0;
        $method = isset($obj['request_method']) && is_string($obj['request_method']) ? strtoupper($obj['request_method']) : '';
        $uri = isset($obj['request_uri']) && is_string($obj['request_uri']) ? $obj['request_uri'] : '';
        $ua = isset($obj['http_user_agent']) && is_string($obj['http_user_agent']) ? $obj['http_user_agent'] : '';
        $ts = null;
        if (isset($obj['time_iso8601']) && is_string($obj['time_iso8601'])) {
            $parsed = strtotime($obj['time_iso8601']);
            $ts = $parsed === false ? null : $parsed;
        } elseif (isset($obj['msec']) && is_numeric($obj['msec'])) {
            $ts = (int)$obj['msec'];
        }
        if ($status < 100 || $status > 599) {
            return null;
        }
        return ['ip' => $ip, 'status' => $status, 'method' => $method, 'uri' => $uri, 'ua' => $ua, 'ts' => $ts];
    }

    // combined 形式: <ip> - - [02/Jan/2027:11:20:00 +0000] "GET /path HTTP/1.1" 200 123 "-" "UA"
    $pattern = '/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?/';
    if (preg_match($pattern, $trimmed, $m) !== 1) {
        return null;
    }
    $parsedTs = strtotime($m[2]);
    return [
        'ip' => $m[1],
        'ts' => $parsedTs === false ? null : $parsedTs,
        'method' => strtoupper($m[3]),
        'uri' => $m[4],
        'status' => (int)$m[5],
        'ua' => $m[6] ?? '',
    ];
}

/**
 * 生ログ行の配列からメモリ内即時集計を行い、wpctl_security_metrics_v1 を生成する。
 * 個別 IP・UA・生 URL・クエリは集計後に即時破棄し、結果へ一切含めない。
 */
function security_aggregate_log_lines(
    array $lines,
    string $adapter = 'nginxui_api',
    int $windowSeconds = 60,
    ?int $now = null,
    bool $realIpTrusted = false
): array {
    $nowTs = $now !== null ? $now : time();
    $windowSeconds = max(10, min(3600, $windowSeconds));
    $curStart = $nowTs - $windowSeconds;
    $baseStart = $curStart - $windowSeconds;

    $routes = [];
    foreach (security_route_keys() as $rk) {
        $routes[$rk] = ['current' => 0, 'baseline' => 0, 'post' => 0];
    }
    $status = [];
    foreach (security_status_keys() as $sk) {
        $status[$sk] = 0;
    }

    $requests = 0;
    $baseline = 0;
    $loginFailures = 0;
    $errors = 0;
    $postCount = 0;
    $crawlerHints = 0;
    $dropped = 0;
    $parsedCount = 0;
    $latestTs = 0;
    $truncated = count($lines) >= SECURITY_MAX_LOG_LINES;
    // 一時 IP カウント表（関数終了時に破棄）
    $ipCounts = [];

    $limit = min(count($lines), SECURITY_MAX_LOG_LINES);
    for ($i = 0; $i < $limit; $i++) {
        $rawLine = $lines[$i];
        if (!is_string($rawLine) || trim($rawLine) === '') {
            continue;
        }
        $rec = security_parse_log_line($rawLine);
        unset($rawLine);
        if ($rec === null) {
            $dropped++;
            continue;
        }
        $parsedCount++;
        $ts = $rec['ts'] !== null ? $rec['ts'] : $nowTs;
        if ($ts > $latestTs) {
            $latestTs = $ts;
        }
        // 直前窓または現在窓の外は集計しない
        if ($ts < $baseStart || $ts > $nowTs + 30) {
            unset($rec);
            continue;
        }
        $routeKey = security_classify_route($rec['uri']);
        if ($ts < $curStart) {
            $routes[$routeKey]['baseline']++;
            $baseline++;
            unset($rec);
            continue;
        }

        // 現在窓
        $requests++;
        $routes[$routeKey]['current']++;
        if ($rec['method'] === 'POST') {
            $routes[$routeKey]['post']++;
            $postCount++;
        }
        $code = $rec['status'];
        if ($code >= 200 && $code < 300) {
            $status['s2xx']++;
        } elseif ($code >= 300 && $code < 400) {
            $status['s3xx']++;
        } elseif ($code === 401 || $code === 403) {
            $status['s401_403']++;
        } elseif ($code === 404) {
            $status['s404']++;
        } elseif ($code === 429) {
            $status['s429']++;
        } elseif ($code >= 400 && $code < 500) {
            $status['s4xx_other']++;
        } elseif ($code === 502 || $code === 504) {
            $status['s502_504']++;
            $errors++;
        } elseif ($code >= 500) {
            $status['s5xx_other']++;
            $errors++;
        }
        if ($routeKey === 'wp_login' && ($code === 401 || $code === 403 || ($rec['method'] === 'POST' && $code === 200))) {
            $loginFailures++;
        }
        if ($rec['ua'] !== '' && preg_match('/(?:googlebot|bingbot|slurp|duckduckbot|yandexbot|baiduspider|applebot|crawler|spider)/i', $rec['ua']) === 1) {
            $crawlerHints++;
        }
        $ipKey = $rec['ip'] !== '' ? $rec['ip'] : '__unknown__';
        $ipCounts[$ipKey] = ($ipCounts[$ipKey] ?? 0) + 1;
        unset($rec, $ipKey);
    }

    $clients = count($ipCounts);
    $topClientMax = $ipCounts ? max($ipCounts) : 0;
    // IP 一時表を即時破棄
    $ipCounts = null;
    unset($ipCounts);

    $sharedIpCandidate = $requests >= 20 && $clients >= 1 && $clients <= 5
        && $status['s2xx'] * 10 >= $requests * 7
        && ($requests === 0 || $loginFailures * 10 < $requests);
    $lagSeconds = $latestTs > 0 ? max(0, $nowTs - $latestTs) : $windowSeconds;
    $postRatioPermille = $requests > 0 ? (int)round(($postCount * 1000) / $requests) : 0;
    if ($postRatioPermille > 1000) {
        $postRatioPermille = 1000;
    }

    $metrics = [
        'schema' => SECURITY_METRICS_SCHEMA,
        'adapter' => $adapter === 'collector' ? 'collector' : 'nginxui_api',
        'windowEnd' => gmdate('Y-m-d\TH:i:s\Z', $nowTs),
        'core' => [
            'windowSeconds' => $windowSeconds,
            'lagSeconds' => min(86400, $lagSeconds),
            'baseline' => $baseline,
            'requests' => $requests,
            'loginFailures' => $loginFailures,
            'errors' => $errors,
            'clients' => $clients,
        ],
        'routes' => $routes,
        'status' => $status,
        'signals' => [
            'crawlerHintCount' => $crawlerHints,
            'topClientMaxRequests' => $topClientMax,
            'sharedIpCandidate' => $sharedIpCandidate,
            'postRatioPermille' => $postRatioPermille,
        ],
        'quality' => [
            'truncated' => $truncated,
            'missingSamples' => $parsedCount === 0,
            'clockSkewSeconds' => 0,
            'logRotated' => false,
            'parserDroppedLines' => $dropped,
            'totalParsedLines' => $parsedCount,
            'realIpTrusted' => $realIpTrusted,
        ],
    ];

    return validate_security_metrics($metrics);
}

/**
 * アダプタ①: ホスト側軽量ローカル集計コレクタ JSON を読み取る。
 * シンボリックリンク・過大ファイル・スキーマ違反はすべて拒否する。
 */
function security_read_collector_metrics(): array {
    if (!defined('WPCTL_SECURITY_COLLECTOR_JSON') || !is_string(WPCTL_SECURITY_COLLECTOR_JSON)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'collector_unconfigured'];
    }
    $path = WPCTL_SECURITY_COLLECTOR_JSON;
    if ($path === '' || strpos($path, "\0") !== false) {
        return ['ok' => false, 'metrics' => null, 'error' => 'collector_unconfigured'];
    }
    if (is_link($path) || !is_file($path) || !is_readable($path)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'collector_unreadable'];
    }
    $size = @filesize($path);
    if ($size === false || $size <= 0 || $size > SECURITY_MAX_COLLECTOR_BYTES) {
        return ['ok' => false, 'metrics' => null, 'error' => 'collector_size_limit'];
    }
    $raw = @file_get_contents($path, false, null, 0, SECURITY_MAX_COLLECTOR_BYTES + 1);
    if (!is_string($raw) || strlen($raw) > SECURITY_MAX_COLLECTOR_BYTES) {
        return ['ok' => false, 'metrics' => null, 'error' => 'collector_size_limit'];
    }
    $decoded = json_decode($raw, true);
    unset($raw);
    if (!is_array($decoded)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'collector_invalid_json'];
    }
    return validate_security_metrics($decoded);
}

/**
 * アダプタ②: Nginx UI ログ読取 API（GET / allowlist / 最大5,000行）からメモリ内即時集計する。
 */
function security_read_api_metrics(array $cfg, int $windowSeconds = 60, ?int $now = null): array {
    if (!function_exists(__NAMESPACE__.'\\security_read_api')) {
        return ['ok' => false, 'metrics' => null, 'error' => 'api_unavailable'];
    }
    try {
        $resp = security_read_api($cfg, 'logs', ['type' => 'access', 'lines' => SECURITY_MAX_LOG_LINES], 'logs');
    } catch (\Throwable $e) {
        return ['ok' => false, 'metrics' => null, 'error' => security_public_error_code($e)];
    }

    $lines = [];
    if (isset($resp['lines']) && is_array($resp['lines'])) {
        $lines = $resp['lines'];
    } elseif (isset($resp['content']) && is_string($resp['content'])) {
        $lines = preg_split("/\r\n|\n|\r/", $resp['content']);
    } elseif (isset($resp['data']) && is_array($resp['data'])) {
        $lines = $resp['data'];
    } elseif (isset($resp['data']) && is_string($resp['data'])) {
        $lines = preg_split("/\r\n|\n|\r/", $resp['data']);
    } else {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_logs_response'];
    }
    unset($resp);
    if (!is_array($lines)) {
        return ['ok' => false, 'metrics' => null, 'error' => 'invalid_logs_response'];
    }
    $result = security_aggregate_log_lines($lines, 'nginxui_api', $windowSeconds, $now, false);
    $lines = null;
    unset($lines);
    return $result;
}

/**
 * §6.2 Step 4（独立 Watchdog）受け渡し契約 JSON（wpctl_watchdog_handoff_v1）を生成する。
 * Step 3 では常に authorization.mode = 'dry_run_only' / can_apply = false 固定。
 */
function build_watchdog_handoff(
    string $siteId,
    ?string $rev,
    array $includeItems = [],
    array $staticDiagnosis = [],
    ?array $metrics = null,
    ?array $proposal = null
): array {
    $hasUnexpanded = false;
    $normalizedIncludes = [];
    foreach ($includeItems as $item) {
        if (!is_array($item)) {
            continue;
        }
        $status = (string)($item['status'] ?? 'missing');
        if ($status !== 'ok') {
            $hasUnexpanded = true;
        }
        $entry = [
            'path_norm' => (string)($item['id'] ?? $item['path_norm'] ?? 'unknown'),
            'status' => $status,
        ];
        if (isset($item['sha256']) && is_string($item['sha256']) && preg_match('/^[0-9a-f]{64}$/D', $item['sha256'])) {
            $entry['sha256'] = $item['sha256'];
        }
        $normalizedIncludes[] = $entry;
    }

    $blockCount = isset($staticDiagnosis['block_count']) ? max(0, (int)$staticDiagnosis['block_count']) : 0;
    $warnCount = isset($staticDiagnosis['warn_count']) ? max(0, (int)$staticDiagnosis['warn_count']) : 0;
    if (!empty($staticDiagnosis['has_unexpanded_include'])) {
        $hasUnexpanded = true;
    }

    $trafficSummary = [
        'schema' => SECURITY_METRICS_SCHEMA,
        'level' => 'unknown',
        'lag_seconds' => 0,
        'guardrails' => [],
    ];
    if ($metrics !== null && isset($metrics['core'])) {
        $trafficSummary['lag_seconds'] = (int)$metrics['core']['lagSeconds'];
        $trafficSummary['level'] = isset($metrics['level']) && is_string($metrics['level']) ? $metrics['level'] : 'unknown';
        $trafficSummary['guardrails'] = isset($metrics['guardrails']) && is_array($metrics['guardrails'])
            ? array_values(array_map('strval', $metrics['guardrails']))
            : [];
    }

    $proposalBlock = [
        'kind' => 'limit_req_dry_run',
        'route_category' => 'wp_login',
        'dry_run_required' => true,
        'ttl_seconds' => 120,
    ];
    if ($proposal !== null) {
        if (isset($proposal['route_category']) && is_string($proposal['route_category'])) {
            $proposalBlock['route_category'] = $proposal['route_category'];
        }
        if (isset($proposal['ttl_seconds']) && is_int($proposal['ttl_seconds'])) {
            $proposalBlock['ttl_seconds'] = max(30, min(900, $proposal['ttl_seconds']));
        }
    }

    return [
        'schema' => SECURITY_HANDOFF_SCHEMA,
        'site_id' => $siteId,
        'expected_rev' => is_string($rev) && preg_match('/^[0-9a-f]{64}$/D', $rev) ? $rev : null,
        'main_file' => 'sites-available/'.$siteId,
        'includes' => $normalizedIncludes,
        'static_diagnosis' => [
            'analyzer_version' => 'step3-v1',
            'block_count' => $blockCount,
            'warn_count' => $warnCount,
            'has_unexpanded_include' => $hasUnexpanded,
            'all_checks_passed' => $blockCount === 0 && !$hasUnexpanded,
        ],
        'traffic_baseline' => $trafficSummary,
        'proposal' => $proposalBlock,
        'probes_required' => [
            'home', 'wp_admin_redirect', 'wp_login', 'forms_ajax', 'rest_api', 'static_css',
        ],
        'authorization' => [
            'mode' => 'dry_run_only',
            'can_apply' => false,
        ],
    ];
}

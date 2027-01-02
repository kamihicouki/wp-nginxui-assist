<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// Step 3: 開発専用の読み取り限定 Nginx UI API 接続（wpctl_direct とは完全分離）。
// 本番環境・マルチサイト・オプトイン欠落/不正値・ホスト不一致では Fail-Closed とし、DB アクセスも一切行わない。
// PHP 7.4+ 互換。

const SECURITY_READ_OPTION = 'wpctl_security_read';
const SECURITY_RATE_TRANSIENT = 'wpctl_security_rate';
const SECURITY_SEED_SCHEMA = 'wpctl_security_seed_v1';
const SECURITY_ENVELOPE_PREFIX = 'SR1:';
const SECURITY_MAX_RESPONSE_BYTES = 1048576; // 1 MiB
const SECURITY_HTTP_TIMEOUT = 8;
const SECURITY_MAX_INCLUDE_DEPTH = 3;
const SECURITY_MAX_INCLUDE_FILES = 16;

/**
 * 例外から秘密を含まない固定エラーコードのみを取り出す。
 */
function security_public_error_code(\Throwable $e): string {
    $msg = $e->getMessage();
    if (preg_match('/^[a-z0-9_]{2,48}$/D', $msg) === 1) {
        return $msg;
    }
    return 'security_error';
}

/**
 * 許可ホスト検証（小文字 FQDN、最大253文字、ポート・パス・制御文字なし）。
 */
function security_valid_host(string $host): bool {
    if ($host === '' || strlen($host) > 253) {
        return false;
    }
    if ($host !== strtolower($host)) {
        return false;
    }
    if (strpos($host, ':') !== false || strpos($host, '/') !== false || strpos($host, '\\') !== false) {
        return false;
    }
    $labels = explode('.', $host);
    foreach ($labels as $label) {
        if (preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $label) !== 1) {
            return false;
        }
    }
    return true;
}

/**
 * 開発オプトイン・環境種別・許可ホスト・sodium の AND ガード判定（§2.2）。
 * 返却: ['ok' => bool, 'reason' => string, 'label' => string, 'env' => string, 'host' => string]
 */
function security_env_state(): array {
    $host = function_exists(__NAMESPACE__.'\\site_domain') ? site_domain() : '';
    $deny = static function (string $reason, string $label, string $env = '') use ($host): array {
        return ['ok' => false, 'reason' => $reason, 'label' => $label, 'env' => $env, 'host' => $host];
    };

    if (defined('WPCTL_SECURITY_DRY_RUN') && WPCTL_SECURITY_DRY_RUN !== false) {
        return $deny('dry_run_active', 'ドライラン単独モードが有効なため読取接続は無効です。');
    }
    if (!defined('WPCTL_SECURITY_READ_DEV') || WPCTL_SECURITY_READ_DEV === false) {
        return $deny('opt_in_disabled', 'WPCTL_SECURITY_READ_DEV が未設定または false のため無効です。');
    }
    if (WPCTL_SECURITY_READ_DEV !== true) {
        return $deny('opt_in_invalid', 'WPCTL_SECURITY_READ_DEV が不正値のため安全停止しています（厳密な真偽値 true のみ許可）。');
    }
    if (function_exists('is_multisite') && is_multisite()) {
        return $deny('multisite_denied', 'マルチサイト環境ではセキュリティ読取接続を利用できません。');
    }
    $env = function_exists('wp_get_environment_type') ? wp_get_environment_type() : 'production';
    if (!in_array($env, ['local', 'development'], true)) {
        return $deny('env_not_dev', '環境種別が local / development 以外のため無効です（本番誤用防止）。', (string)$env);
    }
    $allowed = defined('WPCTL_SECURITY_ALLOWED_HOST') && is_string(WPCTL_SECURITY_ALLOWED_HOST)
        ? strtolower(trim(WPCTL_SECURITY_ALLOWED_HOST))
        : '';
    if ($allowed === '' || !security_valid_host($allowed) || $allowed !== $host) {
        return $deny('host_mismatch', 'WPCTL_SECURITY_ALLOWED_HOST が未設定または現在のサイトホストと一致しません。', $env);
    }
    if (!function_exists('sodium_crypto_secretbox') || !function_exists('sodium_crypto_secretbox_open')) {
        return $deny('sodium_missing', 'PHP sodium 拡張が利用できないため暗号化保存できません。', $env);
    }
    return ['ok' => true, 'reason' => 'enabled', 'label' => '開発専用・読取限定（GET のみ）', 'env' => $env, 'host' => $host];
}

function security_read_allowed(): bool {
    return security_allowed() && security_env_state()['ok'];
}

/**
 * wpctl_security_read 専用のドメイン分離・環境束縛 32 バイト鍵（§2.3）。
 */
function security_read_key(string $env): string {
    return hash_hmac(
        'sha256',
        'wpctl_security_read_v1|'.$env.'|'.strtolower(home_url()),
        wp_salt('auth').'|'.wp_salt('secure_auth'),
        true
    );
}

/**
 * SR1: エンベロープ付き sodium_crypto_secretbox 暗号化。
 */
function security_read_seal(array $data, string $env): string {
    if (!function_exists('sodium_crypto_secretbox')) {
        throw new \RuntimeException('sodium_missing');
    }
    $json = function_exists('wp_json_encode') ? wp_json_encode($data) : json_encode($data);
    if (!is_string($json)) {
        throw new \RuntimeException('encode_failed');
    }
    $nonce = random_bytes(24);
    $cipher = sodium_crypto_secretbox($json, $nonce, security_read_key($env));
    return base64_encode(SECURITY_ENVELOPE_PREFIX.$nonce.$cipher);
}

/**
 * SR1: エンベロープ復号（失敗時は空配列。平文フォールバック禁止）。
 * 返却: ['ok' => bool, 'data' => array, 'corrupt' => bool]
 */
function security_read_unseal($encoded, string $env): array {
    if (!is_string($encoded) || $encoded === '') {
        return ['ok' => false, 'data' => [], 'corrupt' => false];
    }
    if (!function_exists('sodium_crypto_secretbox_open')) {
        return ['ok' => false, 'data' => [], 'corrupt' => true];
    }
    try {
        $raw = base64_decode($encoded, true);
        if (!is_string($raw) || strlen($raw) < 4 + 24 + 16) {
            return ['ok' => false, 'data' => [], 'corrupt' => true];
        }
        if (substr($raw, 0, 4) !== SECURITY_ENVELOPE_PREFIX) {
            return ['ok' => false, 'data' => [], 'corrupt' => true];
        }
        $nonce = substr($raw, 4, 24);
        $cipher = substr($raw, 28);
        $plain = sodium_crypto_secretbox_open($cipher, $nonce, security_read_key($env));
        if (!is_string($plain)) {
            return ['ok' => false, 'data' => [], 'corrupt' => true];
        }
        $data = json_decode($plain, true);
        if (!is_array($data)) {
            return ['ok' => false, 'data' => [], 'corrupt' => true];
        }
        if (($data['schema'] ?? null) !== 1
            || ($data['domain'] ?? null) !== site_domain()
            || ($data['env'] ?? null) !== $env) {
            return ['ok' => false, 'data' => [], 'corrupt' => true];
        }
        return ['ok' => true, 'data' => $data, 'corrupt' => false];
    } catch (\Throwable $e) {
        return ['ok' => false, 'data' => [], 'corrupt' => true];
    }
}

/**
 * 開発ガード通過時のみ wpctl_security_read を復号して返す（ガード未通過時は DB を触らない）。
 */
function security_read_load(): array {
    $env = security_env_state();
    if (!$env['ok']) {
        return ['ok' => false, 'data' => [], 'corrupt' => false];
    }
    $encoded = get_option(SECURITY_READ_OPTION, '');
    return security_read_unseal($encoded, $env['env']);
}

/**
 * UI 接続 URL 検証（原則 HTTPS 固定。開発用 loopback 例外のみ定数制御）。
 */
function security_validate_ui_url(string $ui): bool {
    if ($ui === '' || strpbrk($ui, "?#@ \t\r\n") !== false) {
        return false;
    }
    if (!wp_http_validate_url($ui)) {
        return false;
    }
    $scheme = strtolower((string)wp_parse_url($ui, PHP_URL_SCHEME));
    $host = strtolower((string)wp_parse_url($ui, PHP_URL_HOST));
    if ($scheme === 'https') {
        return true;
    }
    if ($scheme === 'http'
        && defined('WPCTL_SECURITY_ALLOW_LOOPBACK_HTTP')
        && WPCTL_SECURITY_ALLOW_LOOPBACK_HTTP === true
        && in_array($host, ['127.0.0.1', 'localhost', '[::1]', '::1'], true)) {
        return true;
    }
    return false;
}

/**
 * config?path=... 用のパス検証（sites-available/<name> または snippets/ / conf.d/）。
 */
function security_validate_config_path(string $path, ?string $allowedSiteName = null): bool {
    if ($path === '' || strpos($path, "\0") !== false || strpos($path, '\\') !== false || strpos($path, '%') !== false) {
        return false;
    }
    if (preg_match('/[*?\[\]$]/', $path) === 1 || strpos($path, '..') !== false) {
        return false;
    }
    if ($path[0] === '/') {
        return false;
    }
    if (preg_match('#(?:^|/)(?:ssl|certs|private|passwd|\.htpasswd)(?:/|$)#i', $path) === 1) {
        return false;
    }
    if (strpos($path, 'sites-available/') === 0) {
        $name = substr($path, strlen('sites-available/'));
        if (preg_match('/^[A-Za-z0-9()._-]{1,128}$/D', $name) !== 1 || strpos($name, '..') !== false) {
            return false;
        }
        // sites-available/ は対象サイト名に明示束縛されている場合のみ許可（他サイト設定の読取防止）
        if ($allowedSiteName === null || $allowedSiteName === '' || $name !== $allowedSiteName) {
            return false;
        }
        return true;
    }
    if (strpos($path, 'snippets/') === 0 || strpos($path, 'conf.d/') === 0) {
        return preg_match('#^(?:snippets|conf\.d)/[A-Za-z0-9()._/-]{1,180}$#D', $path) === 1;
    }
    return false;
}

/**
 * レート上限確認・加算（wpctl_security_rate transient）。
 * 親操作の開始時は $checkMinInterval = true、サブリクエスト時は false で回数のみ確認・加算する。
 */
function security_rate_consume(string $bucket, bool $checkMinInterval = true): void {
    $now = time();
    $limits = $bucket === 'logs'
        ? ['min' => 30, 'hourly' => 120]
        : ['min' => 5, 'hourly' => 60];
    $state = get_transient(SECURITY_RATE_TRANSIENT);
    if (!is_array($state)) {
        $state = [];
    }
    $entry = $state[$bucket] ?? ['window_start' => $now, 'count' => 0, 'last' => 0];
    if (!is_array($entry) || ($now - (int)($entry['window_start'] ?? 0)) >= 3600) {
        $entry = ['window_start' => $now, 'count' => 0, 'last' => 0];
    }
    if ($checkMinInterval && (int)$entry['last'] > 0 && ($now - (int)$entry['last']) < $limits['min']) {
        throw new \RuntimeException('rate_limited');
    }
    if ((int)$entry['count'] >= $limits['hourly']) {
        throw new \RuntimeException('rate_limited');
    }
    $entry['count'] = (int)$entry['count'] + 1;
    if ($checkMinInterval) {
        $entry['last'] = $now;
    }
    $state[$bucket] = $entry;
    if (!set_transient(SECURITY_RATE_TRANSIENT, $state, 3600)) {
        // レート状態保存失敗時は安全側へ倒す
        throw new \RuntimeException('rate_limited');
    }
}

/**
 * ルート allowlist 検査＆クエリ正規化。許可外は例外で即時拒否。
 */
function security_validate_api_route(string $route, array $query, ?string $allowedSiteName = null): string {
    if ($route === '' || strpos($route, "\0") !== false || strpos($route, '..') !== false) {
        throw new \RuntimeException('route_denied');
    }
    if ($route === 'sites') {
        if ($query !== []) {
            throw new \RuntimeException('route_denied');
        }
        return 'sites';
    }
    if (preg_match('#^sites/([A-Za-z0-9()._-]{1,128})$#D', $route, $m) === 1) {
        if ($query !== [] || strpos($m[1], '..') !== false) {
            throw new \RuntimeException('route_denied');
        }
        return 'sites/'.rawurlencode($m[1]);
    }
    if ($route === 'config') {
        if (array_keys($query) !== ['path'] || !is_string($query['path'])) {
            throw new \RuntimeException('route_denied');
        }
        if (!security_validate_config_path($query['path'], $allowedSiteName)) {
            throw new \RuntimeException('route_denied');
        }
        return 'config?path='.rawurlencode($query['path']);
    }
    if ($route === 'logs') {
        foreach (array_keys($query) as $k) {
            if (!in_array($k, ['type', 'lines', 'site'], true)) {
                throw new \RuntimeException('route_denied');
            }
        }
        if (isset($query['type']) && !in_array($query['type'], ['access', 'error'], true)) {
            throw new \RuntimeException('route_denied');
        }
        if (isset($query['lines'])) {
            if (!is_int($query['lines']) || $query['lines'] < 1 || $query['lines'] > 5000) {
                throw new \RuntimeException('route_denied');
            }
        }
        if (isset($query['site'])) {
            if (!is_string($query['site']) || preg_match('/^[A-Za-z0-9()._-]{1,128}$/D', $query['site']) !== 1 || strpos($query['site'], '..') !== false) {
                throw new \RuntimeException('route_denied');
            }
        }
        $qs = http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        return $qs === '' ? 'logs' : 'logs?'.$qs;
    }
    throw new \RuntimeException('route_denied');
}

/**
 * 読み取り専用 HTTP クライアント（GET 固定・allowlist 強制・リダイレクト禁止・Cookie 非送信）。
 */
function security_read_api(
    array $cfg,
    string $route,
    array $query = [],
    string $rateBucket = 'config',
    bool $checkMinInterval = true
): array {
    $env = security_env_state();
    if (!$env['ok']) {
        throw new \RuntimeException($env['reason']);
    }
    if (($cfg['domain'] ?? null) !== site_domain() || !isset($cfg['ui'], $cfg['token'])) {
        throw new \RuntimeException('host_mismatch');
    }
    if (!is_string($cfg['ui']) || !security_validate_ui_url($cfg['ui'])) {
        throw new \RuntimeException('invalid_ui_url');
    }
    if (!is_string($cfg['token']) || preg_match('/^[!-~]{32,512}$/D', $cfg['token']) !== 1) {
        throw new \RuntimeException('invalid_token');
    }

    $allowedSiteName = isset($cfg['site_name']) && is_string($cfg['site_name']) ? $cfg['site_name'] : null;
    $normalizedRoute = security_validate_api_route($route, $query, $allowedSiteName);
    security_rate_consume($rateBucket, $checkMinInterval);

    $url = rtrim($cfg['ui'], '/').'/api/'.$normalizedRoute;
    $args = [
        'method' => 'GET',
        'headers' => [
            'Authorization' => 'Bearer '.$cfg['token'],
            'Accept' => 'application/json',
        ],
        'redirection' => 0,
        'timeout' => SECURITY_HTTP_TIMEOUT,
        'limit_response_size' => SECURITY_MAX_RESPONSE_BYTES,
        'cookies' => [],
    ];
    $resp = wp_safe_remote_get($url, $args);
    if (is_wp_error($resp)) {
        $code = $resp->get_error_code();
        if (strpos((string)$code, 'timeout') !== false || strpos((string)$resp->get_error_message(), 'timed out') !== false) {
            throw new \RuntimeException('timeout');
        }
        throw new \RuntimeException('http_error');
    }
    $httpCode = (int)wp_remote_retrieve_response_code($resp);
    if ($httpCode !== 200) {
        throw new \RuntimeException('http_'.$httpCode);
    }
    $contentType = strtolower((string)wp_remote_retrieve_header($resp, 'content-type'));
    if ($contentType === '' || strpos($contentType, 'application/json') === false) {
        throw new \RuntimeException('invalid_content_type');
    }
    $body = wp_remote_retrieve_body($resp);
    if (!is_string($body) || strlen($body) > SECURITY_MAX_RESPONSE_BYTES) {
        throw new \RuntimeException('size_limit');
    }
    $data = json_decode($body, true);
    unset($body);
    if (!is_array($data)) {
        throw new \RuntimeException('invalid_json');
    }
    return $data;
}

/**
 * include ターゲットのパスを正規化し、許可カテゴリ（snippets/ または conf.d/）を返す。
 * 許可外・危険パスは ['ok' => false, 'category' => string, 'norm' => string] を返す。
 */
function security_normalize_include(string $rawTarget): array {
    $t = trim($rawTarget, "\"' \t\r\n");
    if ($t === '' || strpos($t, "\0") !== false || strpos($t, '\\') !== false || strpos($t, '%') !== false) {
        return ['ok' => false, 'category' => 'denied', 'norm' => $t];
    }
    if (preg_match('/[*?\[\]$]/', $t) === 1 || strpos($t, '..') !== false) {
        return ['ok' => false, 'category' => 'denied', 'norm' => $t];
    }
    if (preg_match('#(?:^|/)(?:ssl|certs|private|passwd|\.htpasswd)(?:/|$)#i', $t) === 1) {
        return ['ok' => false, 'category' => 'secret', 'norm' => $t];
    }
    $rel = $t;
    if (strpos($rel, '/etc/nginx/') === 0) {
        $rel = substr($rel, strlen('/etc/nginx/'));
    } elseif ($rel[0] === '/') {
        return ['ok' => false, 'category' => 'external', 'norm' => $t];
    }
    if (strpos($rel, 'snippets/') === 0) {
        return security_validate_config_path($rel)
            ? ['ok' => true, 'category' => 'snippets', 'norm' => $rel]
            : ['ok' => false, 'category' => 'snippets', 'norm' => $rel];
    }
    if (strpos($rel, 'conf.d/') === 0) {
        return security_validate_config_path($rel)
            ? ['ok' => true, 'category' => 'conf.d', 'norm' => $rel]
            : ['ok' => false, 'category' => 'conf.d', 'norm' => $rel];
    }
    if (strpos($rel, 'sites-available/') === 0 || strpos($rel, 'sites-enabled/') === 0) {
        return ['ok' => false, 'category' => 'sites', 'norm' => $rel];
    }
    return ['ok' => false, 'category' => 'other', 'norm' => $rel];
}

function security_include_anon_id(string $category, string $norm): string {
    return $category.'#'.substr(hash('sha256', $norm), 0, 8);
}

/**
 * 設定文中のコメント外 include ディレクティブ引数を抽出する。
 */
function security_extract_includes(string $text): array {
    $plain = (string)preg_replace('/#[^\n]*/', '', $text);
    if (preg_match_all('/\binclude\s+([^;\r\n{}]+);/i', $plain, $m) < 1) {
        return [];
    }
    return $m[1];
}

/**
 * 対象サイトを一意確定し、主設定・許可範囲内 include・SHA-256 版ハッシュを取得する（§3.1・§3.2）。
 * 原文は返り値（メモリ内）のみで扱い、DB には保存しない。
 */
function security_fetch_bundle(array $cfg): array {
    $host = site_domain();
    if (!security_valid_host($host)) {
        throw new \RuntimeException('host_mismatch');
    }
    $listResp = security_read_api($cfg, 'sites', [], 'config', true);
    $list = $listResp['data'] ?? null;
    if (!is_array($list)) {
        throw new \RuntimeException('invalid_sites');
    }

    $matches = [];
    foreach ($list as $row) {
        if (!is_array($row) || ($row['status'] ?? '') !== 'enabled' || !empty($row['is_dir'])) {
            continue;
        }
        $name = $row['name'] ?? '';
        if (!is_string($name) || preg_match('/^[A-Za-z0-9()._-]{1,128}$/D', $name) !== 1 || strpos($name, '..') !== false) {
            continue;
        }
        $hosts = [];
        foreach ($row['urls'] ?? [] as $u) {
            if (is_string($u)) {
                $hosts[] = strtolower((string)wp_parse_url($u, PHP_URL_HOST));
            }
        }
        if ($hosts && !in_array($host, $hosts, true) && !in_array($name, [$host, $host.'.conf'], true)) {
            continue;
        }
        $tmpCfg = $cfg;
        $tmpCfg['site_name'] = $name;
        $raw = security_read_api($tmpCfg, 'config', ['path' => 'sites-available/'.$name], 'config', false);
        $text = $raw['content'] ?? null;
        $filepath = $raw['filepath'] ?? null;
        if (!is_string($text) || !is_string($filepath) || $filepath === '') {
            continue;
        }
        $plain = (string)preg_replace('/#[^\n]*/', '', $text);
        preg_match_all('/\bserver_name\s+([^;{}]+);/i', $plain, $sm);
        $names = preg_split('/\s+/', strtolower(trim(implode(' ', $sm[1] ?? []))));
        if (!is_array($names) || !in_array($host, $names, true)) {
            continue;
        }
        if (function_exists(__NAMESPACE__.'\\canonical_hosts') && !canonical_hosts($plain, $host)) {
            throw new \RuntimeException('host_boundary_violation');
        }
        if (!empty($row['dir'])) {
            throw new \RuntimeException('host_boundary_violation');
        }
        $matches[] = ['name' => $name, 'path' => $filepath, 'text' => $text];
    }

    if (count($matches) !== 1) {
        throw new \RuntimeException('site_not_unique');
    }
    $main = $matches[0];
    if (isset($cfg['site_name']) && is_string($cfg['site_name']) && $cfg['site_name'] !== $main['name']) {
        throw new \RuntimeException('site_changed');
    }
    if (isset($cfg['site_path']) && is_string($cfg['site_path']) && $cfg['site_path'] !== $main['path']) {
        throw new \RuntimeException('site_changed');
    }
    if (strlen($main['text']) > SECURITY_MAX_CONFIG_BYTES) {
        throw new \RuntimeException('input_limit');
    }

    $siteMeta = security_read_api($cfg, 'sites/'.$main['name'], [], 'config', false);
    if (($siteMeta['name'] ?? '') !== $main['name']
        || ($siteMeta['filepath'] ?? '') !== $main['path']
        || ($siteMeta['status'] ?? '') !== 'enabled'
        || !empty($siteMeta['namespace_id'])
        || !empty($siteMeta['remote_enabled'])
        || !empty($siteMeta['sync_node_ids'])
        || !empty($siteMeta['managed_by'])) {
        throw new \RuntimeException('site_managed_externally');
    }

    $metaAllowed = array_intersect_key($siteMeta, array_flip([
        'description', 'namespace_id', 'sync_node_ids', 'dns_domain_id', 'dns_records',
    ]));

    // include 再帰解決（最大深さ3・最大16ファイル・合計262,144バイト）
    $totalBytes = strlen($main['text']);
    $fetchedCount = 0;
    $visited = [];
    $incRecords = []; // rev 計算用（正規化パス含む）
    $incItems = [];   // 出力用（匿名 ID のみ）
    $globalRefs = []; // conf.d/ 参照別枠
    $summary = ['ok' => 0, 'denied' => 0, 'cycle' => 0, 'limit' => 0, 'missing' => 0, 'unexpanded' => 0];

    $walk = static function (string $sourceText, int $depth, array $stack) use (
        &$walk, $cfg, &$totalBytes, &$fetchedCount, &$visited, &$incRecords, &$incItems, &$globalRefs, &$summary
    ): void {
        foreach (security_extract_includes($sourceText) as $rawInc) {
            $norm = security_normalize_include($rawInc);
            $id = security_include_anon_id($norm['category'], $norm['norm']);
            $scope = $norm['category'] === 'conf.d' ? 'global_ref' : 'site';
            if (!$norm['ok']) {
                $summary['denied']++;
                $summary['unexpanded']++;
                $incRecords[] = ['path_norm' => $norm['norm'], 'sha256' => '', 'status' => 'denied'];
                $incItems[] = ['id' => $id, 'status' => 'denied', 'scope' => $scope];
                continue;
            }
            if (in_array($norm['norm'], $stack, true)) {
                $summary['cycle']++;
                $summary['unexpanded']++;
                $incRecords[] = ['path_norm' => $norm['norm'], 'sha256' => '', 'status' => 'cycle'];
                $incItems[] = ['id' => $id, 'status' => 'cycle', 'scope' => $scope];
                continue;
            }
            if (isset($visited[$norm['norm']])) {
                continue;
            }
            if ($depth > SECURITY_MAX_INCLUDE_DEPTH || $fetchedCount >= SECURITY_MAX_INCLUDE_FILES) {
                $summary['limit']++;
                $summary['unexpanded']++;
                $incRecords[] = ['path_norm' => $norm['norm'], 'sha256' => '', 'status' => 'limit'];
                $incItems[] = ['id' => $id, 'status' => 'limit', 'scope' => $scope];
                continue;
            }
            try {
                $incResp = security_read_api($cfg, 'config', ['path' => $norm['norm']], 'config', false);
                $incContent = $incResp['content'] ?? null;
                if (!is_string($incContent)) {
                    throw new \RuntimeException('missing');
                }
            } catch (\Throwable $e) {
                $errCode = security_public_error_code($e);
                if ($errCode === 'rate_limited') {
                    throw $e;
                }
                $summary['missing']++;
                $summary['unexpanded']++;
                $incRecords[] = ['path_norm' => $norm['norm'], 'sha256' => '', 'status' => 'missing'];
                $incItems[] = ['id' => $id, 'status' => 'missing', 'scope' => $scope];
                continue;
            }
            $bytes = strlen($incContent);
            if ($bytes > SECURITY_MAX_CONFIG_BYTES || ($totalBytes + $bytes) > SECURITY_MAX_CONFIG_BYTES) {
                $summary['limit']++;
                $summary['unexpanded']++;
                $incRecords[] = ['path_norm' => $norm['norm'], 'sha256' => '', 'status' => 'limit'];
                $incItems[] = ['id' => $id, 'status' => 'limit', 'scope' => $scope];
                continue;
            }
            $visited[$norm['norm']] = true;
            $fetchedCount++;
            $totalBytes += $bytes;
            $summary['ok']++;
            $incSha = hash('sha256', $incContent);
            $incRecords[] = ['path_norm' => $norm['norm'], 'sha256' => $incSha, 'status' => 'ok'];
            $incItems[] = ['id' => $id, 'status' => 'ok', 'scope' => $scope, 'sha256' => $incSha];
            if ($scope === 'global_ref') {
                $globalRefs[] = ['id' => $id, 'status' => 'ok', 'text' => $incContent];
            }
            $nextStack = $stack;
            $nextStack[] = $norm['norm'];
            $walk($incContent, $depth + 1, $nextStack);
        }
    };
    $walk($main['text'], 1, ['sites-available/'.$main['name']]);

    usort($incRecords, static function (array $a, array $b): int {
        return strcmp($a['path_norm'], $b['path_norm']);
    });
    $revPayload = [
        'schema' => 1,
        'site_name' => $main['name'],
        'main_sha256' => hash('sha256', $main['text']),
        'includes' => $incRecords,
        'meta_sha256' => hash('sha256', (string)json_encode($metaAllowed)),
    ];
    $rev = hash('sha256', (string)json_encode($revPayload));

    return [
        'site_name' => $main['name'],
        'site_path' => $main['path'],
        'main_text' => $main['text'],
        'global_refs' => $globalRefs,
        'include_items' => $incItems,
        'include_summary' => $summary,
        'rev' => $rev,
    ];
}

/**
 * log_status コード値を表示用日本語ラベルへ変換する。
 */
function security_log_status_label(string $code, string $adapter = 'none'): string {
    if (in_array($code, ['unknown', 'stale', 'pending', 'error'], true)) {
        return '判定保留（遅延・欠測）';
    }
    if ($code === 'ok') {
        if ($adapter === 'collector') {
            return '匿名集計（コレクタ）';
        }
        if ($adapter === 'nginxui_api') {
            return '匿名集計（読取 API）';
        }
    }
    return '手動集計（読取 API 未接続）';
}

/**
 * UI 表示用ステータス（ガード未通過時は DB を一切参照しない）。
 */
function security_read_status(): array {
    $env = security_env_state();
    $base = [
        'enabled' => $env['ok'],
        'reason' => $env['reason'],
        'label' => $env['label'],
        'env' => $env['env'],
        'host' => $env['host'],
        'connected' => false,
        'corrupt' => false,
        'log_adapter' => 'none',
        'log_status' => 'none',
        'log_status_label' => security_log_status_label('none', 'none'),
        'site_name' => '',
        'short_rev' => '',
        'checked_at' => 0,
        'include_summary' => null,
    ];
    if (!$env['ok']) {
        return $base;
    }
    $loaded = security_read_load();
    $base['corrupt'] = $loaded['corrupt'];
    if (!$loaded['ok']) {
        return $base;
    }
    $c = $loaded['data'];
    $base['connected'] = true;
    $base['log_adapter'] = isset($c['log_adapter']) && in_array($c['log_adapter'], ['collector', 'nginxui_api', 'none'], true)
        ? $c['log_adapter'] : 'none';
    $raw_log_status = isset($c['log_status']) && is_string($c['log_status']) ? $c['log_status'] : '';
    if (in_array($raw_log_status, ['none', 'ok', 'unknown', 'stale', 'pending', 'error'], true)) {
        $base['log_status'] = $raw_log_status;
    } else {
        $base['log_status'] = $base['log_adapter'] === 'none' ? 'none' : 'ok';
    }
    $base['log_status_label'] = security_log_status_label($base['log_status'], $base['log_adapter']);
    $base['site_name'] = (string)($c['site_name'] ?? '');
    $base['short_rev'] = isset($c['last_rev']) && is_string($c['last_rev']) ? substr($c['last_rev'], 0, 12) : '';
    $base['checked_at'] = (int)($c['checked_at'] ?? 0);
    $base['include_summary'] = isset($c['include_summary']) && is_array($c['include_summary']) ? $c['include_summary'] : null;
    return $base;
}

/**
 * admin-post 経由のセキュリティ読取接続操作（security_connect / security_refresh / security_disconnect）。
 */
function security_connect_action(string $op, array $data): string {
    if (!security_read_allowed()) {
        throw new \RuntimeException('security_disabled');
    }
    $env = security_env_state();
    if ($op === 'security_disconnect') {
        if (empty($data['confirm'])) {
            throw new \RuntimeException('confirm_required');
        }
        delete_option(SECURITY_READ_OPTION);
        delete_transient(SECURITY_RATE_TRANSIENT);
        return 'セキュリティ読取接続情報を削除しました。Nginx の設定は変更されていません。';
    }

    if ($op === 'security_refresh') {
        $loaded = security_read_load();
        if (!$loaded['ok']) {
            throw new \RuntimeException('not_connected');
        }
        $cfg = $loaded['data'];
        $bundle = security_fetch_bundle($cfg);
        $cfg['checked_at'] = time();
        $cfg['last_rev'] = $bundle['rev'];
        $cfg['include_summary'] = $bundle['include_summary'];
        if (!update_option(SECURITY_READ_OPTION, security_read_seal($cfg, $env['env']), false)) {
            throw new \RuntimeException('save_failed');
        }
        $unexp = (int)$bundle['include_summary']['unexpanded'];
        return '実設定を再取得しました（版 '.substr($bundle['rev'], 0, 12).' ／ 未展開 include '.$unexp.' 件）。設定原文は保存していません。';
    }

    if ($op === 'security_connect') {
        $ui = rtrim(trim((string)($data['ui'] ?? '')), '/');
        $token = trim((string)($data['token'] ?? ''));
        $adapter = (string)($data['log_adapter'] ?? 'none');
        if (!in_array($adapter, ['none', 'collector', 'nginxui_api'], true)) {
            $adapter = 'none';
        }
        if (!security_validate_ui_url($ui)) {
            throw new \RuntimeException('invalid_ui_url');
        }
        if (preg_match('/^[!-~]{32,512}$/D', $token) !== 1) {
            throw new \RuntimeException('invalid_token');
        }
        // 通常版 wpctl_direct と同一トークンの使い回しを定時間比較で拒否
        if (function_exists(__NAMESPACE__.'\\saved_connection')) {
            $direct = saved_connection();
            if (is_array($direct) && isset($direct['token']) && is_string($direct['token']) && $direct['token'] !== '') {
                if (hash_equals($direct['token'], $token)) {
                    throw new \RuntimeException('token_reused');
                }
            }
            unset($direct);
        }
        $cfg = [
            'schema' => 1,
            'domain' => site_domain(),
            'env' => $env['env'],
            'ui' => $ui,
            'token' => $token,
            'log_adapter' => $adapter,
        ];
        $bundle = security_fetch_bundle($cfg);
        $cfg['site_name'] = $bundle['site_name'];
        $cfg['site_path'] = $bundle['site_path'];
        $cfg['checked_at'] = time();
        $cfg['last_rev'] = $bundle['rev'];
        $cfg['include_summary'] = $bundle['include_summary'];
        if (!update_option(SECURITY_READ_OPTION, security_read_seal($cfg, $env['env']), false)) {
            throw new \RuntimeException('save_failed');
        }
        return 'セキュリティ読取接続を確認して保存しました（対象 '.$bundle['site_name'].' ／ 版 '.substr($bundle['rev'], 0, 12).' ／ GET 読取限定）。';
    }

    throw new \RuntimeException('unknown_operation');
}

/**
 * 隔離 iframe へ単方向で埋め込む wpctl_security_seed_v1 JSON 配列を構築する。
 */
function security_build_live_seed(): array {
    $host = site_domain();
    $base = [
        'schema' => SECURITY_SEED_SCHEMA,
        'mode' => 'live_read_only',
        'host' => $host,
        'rev' => null,
        'shortRev' => null,
        'checkedAt' => time(),
        'error' => null,
        'snapshot' => null,
        'metrics' => null,
        'metricsError' => null,
        'handoff' => null,
    ];
    if (!security_read_allowed()) {
        $base['error'] = security_env_state()['reason'];
        return $base;
    }
    $loaded = security_read_load();
    if (!$loaded['ok']) {
        $base['error'] = $loaded['corrupt'] ? 'connection_corrupt' : 'not_connected';
        return $base;
    }
    $cfg = $loaded['data'];

    try {
        $bundle = security_fetch_bundle($cfg);
        $redacted = redact_nginx_config($bundle['main_text'], $host);
        if (!$redacted['ok']) {
            $base['error'] = $redacted['error'] ?? 'redaction_failed';
            return $base;
        }
        $globalRefs = [];
        foreach ($bundle['global_refs'] as $ref) {
            $rRef = redact_nginx_config($ref['text'], $host);
            if ($rRef['ok']) {
                $globalRefs[] = [
                    'id' => $ref['id'],
                    'status' => 'ok',
                    'redacted' => $rRef['redacted'],
                    'length' => strlen($rRef['redacted']),
                ];
            } else {
                $globalRefs[] = [
                    'id' => $ref['id'],
                    'status' => $rRef['error'] ?? 'redaction_failed',
                    'redacted' => '',
                    'length' => 0,
                ];
            }
        }
        // handoff 用に include アイテムから sha256 を分離して公開アイテムを整理
        $publicItems = [];
        foreach ($bundle['include_items'] as $it) {
            $publicItems[] = ['id' => $it['id'], 'status' => $it['status'], 'scope' => $it['scope']];
        }
        $base['rev'] = $bundle['rev'];
        $base['shortRev'] = substr($bundle['rev'], 0, 12);
        $base['snapshot'] = [
            'redacted' => $redacted['redacted'],
            'length' => strlen($redacted['redacted']),
            'warnings' => $redacted['warnings'],
            'includes' => array_merge($bundle['include_summary'], ['items' => $publicItems]),
            'globalRefs' => $globalRefs,
        ];

        // 匿名ログ集計アダプタ取得（失敗しても設定診断は継続し metricsError のみ添える）
        $adapter = (string)($cfg['log_adapter'] ?? 'none');
        if ($adapter === 'collector') {
            $mRes = security_read_collector_metrics();
            if ($mRes['ok']) {
                $base['metrics'] = $mRes['metrics'];
            } else {
                $base['metricsError'] = $mRes['error'];
            }
        } elseif ($adapter === 'nginxui_api') {
            $mRes = security_read_api_metrics($cfg);
            if ($mRes['ok']) {
                $base['metrics'] = $mRes['metrics'];
            } else {
                $base['metricsError'] = $mRes['error'];
            }
        }

        if (function_exists(__NAMESPACE__.'\\build_watchdog_handoff')) {
            $base['handoff'] = build_watchdog_handoff(
                $host,
                $bundle['rev'],
                $bundle['include_items'],
                ['has_unexpanded_include' => $bundle['include_summary']['unexpanded'] > 0],
                $base['metrics']
            );
        }
    } catch (\Throwable $e) {
        $base['error'] = security_public_error_code($e);
    }

    return $base;
}

/**
 * 「4. 接続・システム」パネルに配置する分離型セキュリティ読取接続 UI（既定閉じの折りたたみ）。
 * 開発ガード未通過時は URL/トークン入力フォームを一切描画しない。
 */
function security_connection_panel(): void {
    if (!security_allowed()) {
        return;
    }
    $st = security_read_status();
    $summary = $st['enabled']
        ? 'セキュリティ読取接続（開発専用・読取限定／GET のみ）'
        : 'セキュリティ読取接続（開発専用・無効）';
    echo '<details class="wc-fold wc-sec-conn-fold"><summary>'.esc_html($summary).'</summary><div class="wc-fold-body">';
    if (!$st['enabled']) {
        echo '<p>通常版のキャッシュ運用接続（<code>wpctl_direct</code>）とは分離された、開発専用の読み取り限定接続です。</p>';
        echo '<p><strong>現在の状態：無効</strong>（理由：'.esc_html($st['label']).'）</p>';
        echo '<p class="wc-note">有効化には <code>wp-config.php</code> 等で <code>WPCTL_SECURITY_READ_DEV === true</code>、<code>WPCTL_SECURITY_ALLOWED_HOST</code>（対象ホスト一致）、および環境種別 <code>local</code> / <code>development</code> が必要です。ドライラン単独モードでは <code>WPCTL_SECURITY_DRY_RUN === true</code> を使用してください。</p>';
        echo '</div></details>';
        return;
    }

    echo '<div class="wc-card"><h3>セキュリティ読取接続 <span class="wc-state is-muted">GET 読取限定・書込不可</span></h3>';
    echo '<p>環境種別 <strong>'.esc_html($st['env']).'</strong> ／ 対象ホスト <strong>'.esc_html($st['host']).'</strong>（キャッシュ用接続とは別保存・別鍵・別トークン）</p>';
    if ($st['corrupt']) {
        echo '<p class="wc-danger">保存済みのセキュリティ読取接続情報を復号できません。再登録してください。</p>';
    } elseif ($st['connected']) {
        $unexp = is_array($st['include_summary']) ? (int)($st['include_summary']['unexpanded'] ?? 0) : 0;
        echo '<p>設定先 <code>'.esc_html($st['site_name']).'</code> ／ 版 <code>'.esc_html($st['short_rev']).'</code> ／ 最終確認 '.esc_html(wp_date('Y-m-d H:i', $st['checked_at'])).' ／ 未展開 include '.esc_html((string)$unexp).' 件</p>';
        echo '<div class="wc-inline-actions">';
        form('local', 'security_refresh');
        button('実設定を再確認（GET のみ）');
        echo '</div>';
    }

    echo '<details class="wc-fold"><summary>'.($st['connected'] ? '読取接続先の変更・解除' : '読取専用トークンを登録').'</summary><div class="wc-fold-body">';
    form('local', 'security_connect');
    echo '<p><label>Nginx UI の URL（HTTPS 必須）<br><input class="regular-text" type="url" name="ui" required placeholder="https://nginx-dev.example.test"></label></p>';
    echo '<p><label>読取専用アクセストークン（キャッシュ用と別発行）<br><input class="regular-text" type="password" name="token" required autocomplete="new-password"></label></p>';
    echo '<p><label>アクセスログ集計アダプタ<br><select name="log_adapter">'.
        '<option value="none"'.($st['log_adapter'] === 'none' ? ' selected' : '').'>未設定（手動集計のみ）</option>'.
        '<option value="collector"'.($st['log_adapter'] === 'collector' ? ' selected' : '').'>ホスト側軽量コレクタ（推奨）</option>'.
        '<option value="nginxui_api"'.($st['log_adapter'] === 'nginxui_api' ? ' selected' : '').'>Nginx UI ログ読取 API（開発限定）</option>'.
        '</select></label></p>';
    button('読取接続を確認して保存');
    if ($st['connected']) {
        form('local', 'security_disconnect');
        echo '<label><input type="checkbox" name="confirm" required> 保存した読取専用トークンを削除</label> ';
        button('読取接続を解除');
    }
    echo '</div></details>';
    echo '</div></div></details>';
}

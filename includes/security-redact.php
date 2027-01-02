<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// 実設定の秘匿化（マスキング）を担当する。
// PHP 7.4+ 互換。仮名マップは関数ローカルのみで保持し、外部へは一切出力しない。

const SECURITY_MAX_CONFIG_BYTES = 262144;

/**
 * WPCTLSecurityAnalysis が差分表示・解析に用いる既知ディレクティブ集合。
 * これ以外のディレクティブの引数は安全側で [REDACTED_VALUE] へ置換する。
 */
function security_visible_directives(): array {
    static $set = null;
    if ($set !== null) {
        return $set;
    }
    $list = '
        server location if limit_except
        http stream events upstream map geo log_format limit_req_zone limit_conn_zone proxy_cache_path fastcgi_cache_path worker_processes load_module
        listen server_name include root alias index try_files error_page rewrite return set
        access_log error_log autoindex allow deny satisfy auth_basic auth_basic_user_file auth_request internal
        limit_req limit_conn limit_req_status limit_conn_status limit_req_dry_run limit_conn_dry_run
        add_header add_header_inherit proxy_set_header proxy_pass fastcgi_pass fastcgi_param
        proxy_cache fastcgi_cache proxy_cache_key fastcgi_cache_key proxy_cache_bypass fastcgi_cache_bypass
        proxy_no_cache fastcgi_no_cache proxy_ignore_headers fastcgi_ignore_headers
        ssl_certificate ssl_certificate_key ssl_trusted_certificate ssl_client_certificate ssl_password_file ssl_protocols
        client_max_body_size real_ip_header set_real_ip_from uwsgi_pass
    ';
    $set = [];
    foreach (preg_split('/\s+/', trim($list)) as $name) {
        if ($name !== '') {
            $set[$name] = true;
        }
    }
    return $set;
}

/**
 * 値が IPv4 / IPv6（CIDR 含む）の内部・予約・プライベートアドレスか判定する。
 * リスク判定に必須の 0.0.0.0/0 と ::/0 と all は false を返して保持させる。
 */
function security_is_internal_address(string $raw): bool {
    $val = trim($raw, "\"'");
    if ($val === '' || $val === 'all' || $val === '0.0.0.0/0' || $val === '::/0') {
        return false;
    }
    $ip = $val;
    if (strpos($val, '/') !== false) {
        $parts = explode('/', $val, 2);
        $ip = $parts[0];
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $long = ip2long($ip);
        if ($long === false) {
            return false;
        }
        // RFC 1918, loopback (127/8), link-local (169.254/16), CGNAT (100.64/10)
        $ranges = [
            ['10.0.0.0', '10.255.255.255'],
            ['172.16.0.0', '172.31.255.255'],
            ['192.168.0.0', '192.168.255.255'],
            ['127.0.0.0', '127.255.255.255'],
            ['169.254.0.0', '169.254.255.255'],
            ['100.64.0.0', '100.127.255.255'],
        ];
        $u = (float)sprintf('%u', $long);
        foreach ($ranges as $r) {
            $lo = (float)sprintf('%u', ip2long($r[0]));
            $hi = (float)sprintf('%u', ip2long($r[1]));
            if ($u >= $lo && $u <= $hi) {
                return true;
            }
        }
        return false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $bin = @inet_pton($ip);
        if ($bin === false || strlen($bin) !== 16) {
            return false;
        }
        // ::1 (loopback)
        if ($bin === str_repeat("\0", 15)."\1") {
            return true;
        }
        $first = ord($bin[0]);
        $second = ord($bin[1]);
        // fc00::/7 (ULA)
        if (($first & 0xfe) === 0xfc) {
            return true;
        }
        // fe80::/10 (link-local)
        if ($first === 0xfe && ($second & 0xc0) === 0x80) {
            return true;
        }
        return false;
    }
    return false;
}

/**
 * 仮名マッピングを割り当てて返す（同一原文には同一番号を返す）。
 */
function security_pseudonym(array &$map, string $prefix, string $key): string {
    $norm = strtolower($key);
    if (!isset($map[$norm])) {
        $map[$norm] = '['.$prefix.'_'.(count($map) + 1).']';
    }
    return $map[$norm];
}

/**
 * 高エントロピーな長いトークン様文字列や Bearer/Basic 資格情報を置換する。
 */
function security_mask_secret_tokens(string $token, bool &$warned): string {
    $t = $token;
    if (preg_match('/^(Bearer|Basic)\s+.+$/i', $t)) {
        $warned = true;
        return '"[REDACTED_SECRET]"';
    }
    // クエリ文字列内の秘密パラメータ値を伏せる（例: ?token=xxxx&a=1）
    if (strpos($t, '?') !== false && preg_match('/([?&](?:token|key|sig|signature|secret|auth|password|api_key|access_token)=)([^&\s"\';]+)/i', $t)) {
        $warned = true;
        $t = (string)preg_replace(
            '/([?&](?:token|key|sig|signature|secret|auth|password|api_key|access_token)=)([^&\s"\';]+)/i',
            '$1[REDACTED]',
            $t
        );
    }
    // 32文字以上の英数字・-_+=列（Nginx 変数やプレースホルダや通常の長めパスを除く）
    if (strpos($t, '[REDACTED') === false && strpos($t, '/') === false && preg_match('/^[A-Za-z0-9._+\/=-]{32,}$/', $t)) {
        $hasDigit = preg_match('/[0-9]/', $t) === 1;
        $hasLetter = preg_match('/[A-Za-z]/', $t) === 1;
        if ($hasDigit && $hasLetter) {
            $warned = true;
            return '"[REDACTED_SECRET]"';
        }
    }
    return $t;
}

/**
 * 文字列トークン 1 個（引用符なし値または引用符付き本体）をディレクティブ文脈に応じて秘匿化する。
 */
function security_redact_arg(
    string $directive,
    int $argIndex,
    array $allArgs,
    string $rawArg,
    string $canonicalHost,
    array &$addrMap,
    array &$hostMap,
    array &$warnings
): string {
    $lowerDir = strtolower($directive);
    $trimmed = trim($rawArg);
    $unquoted = $trimmed;
    $wasQuoted = false;
    if (strlen($trimmed) >= 2 && (($trimmed[0] === '"' && substr($trimmed, -1) === '"') || ($trimmed[0] === "'" && substr($trimmed, -1) === "'"))) {
        $unquoted = substr($trimmed, 1, -1);
        $wasQuoted = true;
    }

    // 1. TLS 証明書・秘密鍵パス
    if (in_array($lowerDir, ['ssl_certificate', 'ssl_trusted_certificate', 'ssl_client_certificate'], true)) {
        return '"[REDACTED_CERT_PATH]"';
    }
    if (in_array($lowerDir, ['ssl_certificate_key', 'ssl_password_file'], true)) {
        return '"[REDACTED_KEY_PATH]"';
    }

    // 2. Basic 認証ファイル・領域名（off はリスク判定のため保持）
    if ($lowerDir === 'auth_basic_user_file') {
        return '"[REDACTED_AUTH_FILE]"';
    }
    if ($lowerDir === 'auth_basic') {
        return strtolower($unquoted) === 'off' ? 'off' : '"[REDACTED_AUTH_REALM]"';
    }

    // 3. 認証ヘッダー・トークン・鍵
    if ($lowerDir === 'proxy_set_header') {
        $hdr = strtolower(trim($allArgs[0] ?? '', "\"'"));
        if ($argIndex >= 1 && in_array($hdr, ['authorization', 'proxy-authorization', 'x-api-key', 'cookie'], true)) {
            return '"[REDACTED_SECRET]"';
        }
    }
    if ($lowerDir === 'fastcgi_param') {
        $var = strtoupper(trim($allArgs[0] ?? '', "\"'"));
        if ($argIndex >= 1 && (
            $var === 'HTTP_AUTHORIZATION'
            || strpos($var, 'AUTH_') === 0
            || preg_match('/(?:_KEY|_TOKEN|_SECRET|_PASS|_PASSWORD)$/', $var) === 1
        )) {
            return '"[REDACTED_SECRET]"';
        }
    }

    // 4. 内部アドレス・上流ホスト（allow/deny/set_real_ip_from/proxy_pass/fastcgi_pass/uwsgi_pass）
    if (in_array($lowerDir, ['allow', 'deny', 'set_real_ip_from'], true)) {
        if ($unquoted === 'all' || $unquoted === '0.0.0.0/0' || $unquoted === '::/0') {
            return $unquoted;
        }
        if (security_is_internal_address($unquoted)) {
            return security_pseudonym($addrMap, 'REDACTED_INTERNAL_ADDR', $unquoted);
        }
        // 公開 IP や不明なアドレス値も仮名化して漏えいを防ぎつつ重複/順序判定を維持する
        return security_pseudonym($addrMap, 'REDACTED_ADDR', $unquoted);
    }
    if (in_array($lowerDir, ['proxy_pass', 'fastcgi_pass', 'uwsgi_pass'], true)) {
        // 変数を含む転送先（$var）はリスク判定（upstream_change）のため $ の存在を残す
        if (strpos($unquoted, '$') !== false) {
            return '"[REDACTED_UPSTREAM_$VAR]"';
        }
        $scheme = '';
        $hostPort = $unquoted;
        if (preg_match('#^(https?|unix|fastcgi|uwsgi)://([^/\s]+)(/.*)?$#i', $unquoted, $m)) {
            $scheme = strtolower($m[1]).'://';
            $hostPort = $m[2];
        } elseif (strpos($unquoted, 'unix:') === 0) {
            return '"unix:[REDACTED_INTERNAL_ADDR_SOCK]"';
        }
        $hostOnly = $hostPort;
        if (strpos($hostPort, '[') === 0 && preg_match('/^\[([^\]]+)\](?::\d+)?$/', $hostPort, $im)) {
            $hostOnly = $im[1];
        } elseif (preg_match('/^([^:]+):(\d+)$/', $hostPort, $hm)) {
            $hostOnly = $hm[1];
        }
        $lowerHost = strtolower($hostOnly);
        $allowedHosts = [$canonicalHost, 'www.'.$canonicalHost];
        if (in_array($lowerHost, $allowedHosts, true)) {
            return $wasQuoted ? '"'.$unquoted.'"' : $unquoted;
        }
        $label = security_is_internal_address($hostOnly) ? 'REDACTED_INTERNAL_ADDR' : 'REDACTED_ADDR';
        $pseudo = security_pseudonym($addrMap, $label, $unquoted);
        return $scheme !== '' ? '"'.$scheme.$pseudo.'"' : $pseudo;
    }

    // 5. ログ・パス上の秘密（off は保持）
    if (in_array($lowerDir, ['access_log', 'error_log'], true)) {
        if ($argIndex === 0) {
            return strtolower($unquoted) === 'off' ? 'off' : '"[REDACTED_LOG_PATH]"';
        }
        return '"[REDACTED_VALUE]"';
    }
    if (in_array($lowerDir, ['root', 'alias'], true)) {
        return '"[REDACTED_ROOT_PATH]"';
    }
    if ($lowerDir === 'include') {
        $rel = $unquoted;
        $cat = 'other';
        if (strpos($rel, '/etc/nginx/') === 0) {
            $rel = substr($rel, strlen('/etc/nginx/'));
        }
        if (strpos($rel, '..') !== false || preg_match('/[*?\[\]$]/', $rel) === 1 || strpos($rel, '%') !== false) {
            $cat = 'denied';
        } elseif (preg_match('#(?:^|/)(?:ssl|certs|private|passwd|\.htpasswd)(?:/|$)#i', $rel) === 1) {
            $cat = 'secret';
        } elseif (strpos($rel, 'snippets/') === 0) {
            $cat = 'snippets';
        } elseif (strpos($rel, 'conf.d/') === 0) {
            $cat = 'conf.d';
        } elseif (strpos($rel, 'sites-available/') === 0 || strpos($rel, 'sites-enabled/') === 0) {
            $cat = 'sites';
        }
        return '"'.$cat.'#'.substr(hash('sha256', $rel), 0, 8).'"';
    }

    // 6. server_name（対象ホストと www.<host> 以外は仮名化し別サイト混在検出を維持）
    if ($lowerDir === 'server_name') {
        $lowerVal = strtolower($unquoted);
        if ($canonicalHost !== '' && ($lowerVal === $canonicalHost || $lowerVal === 'www.'.$canonicalHost)) {
            return $lowerVal;
        }
        return security_pseudonym($hostMap, 'REDACTED_OTHER_HOST', $lowerVal);
    }

    // 7. location 正規表現・パス内の長い秘密トークン様文字列
    if ($lowerDir === 'location' && $argIndex === count($allArgs) - 1) {
        if (preg_match('/[A-Za-z0-9_-]{32,}/', $unquoted)) {
            $warnings['redaction_warning'] = true;
            $masked = (string)preg_replace('/[A-Za-z0-9_-]{32,}/', '[REDACTED_TOKEN_IN_PATH]', $unquoted);
            return $wasQuoted ? '"'.$masked.'"' : $masked;
        }
        return $trimmed;
    }

    // 8. 未知ディレクティブの引数（on/off/単純数値フラグ以外は伏せる）
    $visible = security_visible_directives();
    if (!isset($visible[$lowerDir])) {
        if (preg_match('/^(?:on|off|\d+[kKmMgGsShHdD]?)$/i', $unquoted)) {
            return $unquoted;
        }
        return '"[REDACTED_VALUE]"';
    }

    // 既知ディレクティブ内の Bearer/Basic・クエリ秘密値・長大トークン様文字列
    $tokenWarn = false;
    $masked = security_mask_secret_tokens($unquoted, $tokenWarn);
    if ($tokenWarn) {
        $warnings['redaction_warning'] = true;
        if ($masked === '"[REDACTED_SECRET]"') {
            return $masked;
        }
        return $wasQuoted ? '"'.$masked.'"' : $masked;
    }

    // 既知ディレクティブ内に裸の IP が混在している場合も仮名化（0.0.0.0/0, ::/0 は維持）
    if (filter_var($unquoted, FILTER_VALIDATE_IP) && $unquoted !== '0.0.0.0' && $unquoted !== '::') {
        return security_pseudonym($addrMap, security_is_internal_address($unquoted) ? 'REDACTED_INTERNAL_ADDR' : 'REDACTED_ADDR', $unquoted);
    }

    return $trimmed;
}

/**
 * 1行以上の Nginx 設定文をトークン単位で走査し、構文構造と行番号を保ったまま秘匿化する。
 * 返却: ['ok' => bool, 'redacted' => string, 'warnings' => string[], 'error' => ?string]
 */
function redact_nginx_config(string $raw, string $canonicalHost): array {
    $host = strtolower(trim($canonicalHost));
    if (strlen($raw) > SECURITY_MAX_CONFIG_BYTES) {
        return ['ok' => false, 'redacted' => '', 'warnings' => [], 'error' => 'input_limit'];
    }
    if (strpos($raw, "\0") !== false) {
        return ['ok' => false, 'redacted' => '', 'warnings' => [], 'error' => 'syntax'];
    }

    $len = strlen($raw);
    $out = '';
    $addrMap = [];
    $hostMap = [];
    $warnings = [];

    // 現在の文（ディレクティブ名＋引数リスト）を ';' または '{' 到達時に秘匿化して出力する
    $statement = []; // 各要素: ['raw' => string, 'ws' => string]
    $pendingWs = '';
    $quote = '';
    $i = 0;

    $flushStatement = static function (string $terminator) use (
        &$statement, &$pendingWs, &$out, $host, &$addrMap, &$hostMap, &$warnings
    ): void {
        if (!$statement) {
            $out .= $pendingWs.$terminator;
            $pendingWs = '';
            return;
        }
        $directive = $statement[0]['raw'];
        $args = [];
        for ($k = 1, $n = count($statement); $k < $n; $k++) {
            $args[] = $statement[$k]['raw'];
        }
        $out .= $statement[0]['ws'].$directive;
        for ($k = 1, $n = count($statement); $k < $n; $k++) {
            $maskedArg = security_redact_arg(
                $directive,
                $k - 1,
                $args,
                $statement[$k]['raw'],
                $host,
                $addrMap,
                $hostMap,
                $warnings
            );
            $out .= $statement[$k]['ws'].$maskedArg;
        }
        $out .= $pendingWs.$terminator;
        $statement = [];
        $pendingWs = '';
    };

    while ($i < $len) {
        $ch = $raw[$i];

        // コメント（行番号ズレ防止のため # [REDACTED_COMMENT] に置換、改行はそのまま残す）
        if ($quote === '' && $ch === '#') {
            if ($statement) {
                $pendingWs .= '';
            }
            $out .= $pendingWs.'# [REDACTED_COMMENT]';
            $pendingWs = '';
            while ($i < $len && $raw[$i] !== "\n") {
                $i++;
            }
            continue;
        }

        // 空白
        if ($quote === '' && ($ch === ' ' || $ch === "\t" || $ch === "\r" || $ch === "\n")) {
            $pendingWs .= $ch;
            $i++;
            continue;
        }

        // 区切り記号
        if ($quote === '' && ($ch === ';' || $ch === '{')) {
            $flushStatement($ch);
            $i++;
            continue;
        }
        if ($quote === '' && $ch === '}') {
            $flushStatement('}');
            $i++;
            continue;
        }

        // トークン読み取り（引用符とバックスラッシュを考慮）
        $token = '';
        $wsBefore = $pendingWs;
        $pendingWs = '';
        while ($i < $len) {
            $c = $raw[$i];
            if ($c === '\\' && $i + 1 < $len) {
                $token .= $c.$raw[$i + 1];
                $i += 2;
                continue;
            }
            if ($quote !== '') {
                $token .= $c;
                $i++;
                if ($c === $quote) {
                    $quote = '';
                    // クォート閉じ直後が空白や区切りならトークン終了
                    if ($i >= $len || strpos(" \t\r\n;{}#", $raw[$i]) !== false) {
                        break;
                    }
                }
                continue;
            }
            if ($c === '"' || $c === "'") {
                $quote = $c;
                $token .= $c;
                $i++;
                continue;
            }
            if (strpos(" \t\r\n;{}#", $c) !== false) {
                break;
            }
            $token .= $c;
            $i++;
        }
        $statement[] = ['ws' => $wsBefore, 'raw' => $token];
    }

    // 末尾に残ったトークン・空白（不完全な入力でも構文情報は破壊せず出力）
    if ($statement) {
        $flushStatement('');
    } else {
        $out .= $pendingWs;
    }

    if (strlen($out) > SECURITY_MAX_CONFIG_BYTES) {
        return ['ok' => false, 'redacted' => '', 'warnings' => array_keys($warnings), 'error' => 'redacted_limit'];
    }

    return [
        'ok' => true,
        'redacted' => $out,
        'warnings' => array_keys($warnings),
        'error' => null,
    ];
}

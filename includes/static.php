<?php
namespace WPCTL;

// PHP と Nginx は同じ公開パスの許可リストを使う。
function asset_pattern() {
    return '/(?:wp-includes/|wp-content/(?:themes/|plugins/|uploads/[0-9]{4}/[0-9]{2}/))(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*[.](?:css|js|mjs|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf)(?:[?](?:v|ver)=[A-Za-z0-9._-]+)?';
}

function asset_revision($root,$uri) {
    if (!preg_match('~^'.asset_pattern().'$~D',$uri)) return false;
    $file=$root.explode('?',$uri,2)[0];
    if (realpath($file)!==$file || !is_file($file) || !is_readable($file)) return false;
    return @hash_file('sha256',$file);
}

// 公開サイトでは対象ファイルだけを内部照合し、HTML は従来の経路に戻す。
function public_install_path() {
    if (!function_exists('site_url')) return '';
    $prefix=rtrim((string)parse_url(site_url(),PHP_URL_PATH),'/');
    ensure(preg_match('~^(?:/[a-zA-Z0-9_-]+)*$~D',$prefix));
    return $prefix;
}
function asset_freshness($text) {
    return strpos($text,'# wpctl freshness swr')!==false?'swr':'strict';
}

// 引用符、エスケープ、コメントを除き、対象 location と同じ親の直下だけを読む。
function asset_server_directives($text,$offset) {
    $stack=[''];
    $scope=null;
    $depth=0;
    for ($i=0,$n=strlen($text);$i<$n;$i++) {
        if ($i===$offset) $scope=$depth;
        $c=$text[$i];
        if ($c==='#') {
            $i+=strcspn($text,"\n",$i)-1;
        } elseif ($c==='"' || $c==="'") {
            while (++$i<$n && $text[$i]!==$c) if ($text[$i]==='\\') $i++;
            ensure($i<$n);
            $stack[$depth].='?';
        } elseif ($c==='\\') {
            $i++;
            $stack[$depth].='?';
        } elseif ($c==='{') {
            $stack[++$depth]='';
        } elseif ($c==='}') {
            if ($depth===$scope) return $stack[$depth];
            ensure($depth>0);
            $stack[--$depth].=";\n";
        } else $stack[$depth].=$c;
    }
    ensure($scope===0 && $depth===0);
    return $stack[0];
}
function check_asset_background($server,$body) {
    foreach (['background_update'=>'on','use_stale'=>'updating'] as $key=>$value) {
        $pattern='/(?:^|;)\s*proxy_cache_'.$key.'\s+([^;]+);/';
        ensure(preg_match($pattern,$body,$m) || preg_match($pattern,$server,$m));
        ensure(trim($m[1])===$value);
    }
}
function restored_asset_config($text) {
    if (asset_freshness($text)!=='swr') return $text;
    $text=preg_replace('/set \$wpctl_variant swr-[a-f0-9]{16};/', 'set $wpctl_variant swr-'.bin2hex(random_bytes(8)).';',$text,-1,$count);
    ensure($count===1);
    return $text;
}

function public_asset_gate($base,$body,$fallback=false) {
    ensure(preg_match('~^\s*proxy_pass\s+(https?://[a-zA-Z0-9_.:-]+/?);~m',$body,$m));
    ensure(!preg_match('/^\s*auth_request\s/m',$base) && !preg_match('/^\s*proxy_cache_key\s/m',$body));
    ensure(strpos($base,'/__wpctl_asset')===false);
    $gate=<<<'NGINX'
# wpctl auth begin
location = /__wpctl_asset {
    internal;
    if ($wpctl_asset = 0) { return 204; }
    proxy_cache off;
    proxy_method GET;
    proxy_pass_request_body off;
    proxy_pass_request_headers off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $host;
    proxy_set_header X-WPCTL-Path $request_uri;
    proxy_pass UPSTREAM/wp-content/plugins/wp-nginxui-assist/includes/public-revision.php;
}
# wpctl auth end
NGINX;
    if ($fallback) {
        ensure(strpos($base,'/__wpctl_origin')===false);
        // auth_request の子リクエストは親と変数を共有する。失敗時は読み書きの両方を止める。
        $guard=<<<'NGINX'
    proxy_intercept_errors on;
    error_page 404 429 500 502 503 504 = /__wpctl_origin;
NGINX;
        $origin=<<<'NGINX'
location = /__wpctl_origin {
    internal;
    if ($wpctl_static != 1) { return 500; }
    set $wpctl_skip 1;
    return 204;
}
NGINX;
        $gate=str_replace('    proxy_cache off;', $guard."\n    proxy_cache off;",$gate);
        $gate=str_replace('# wpctl auth end',$origin."\n# wpctl auth end",$gate);
    }
    return explode("\n",str_replace('UPSTREAM',rtrim($m[1],'/').public_install_path(),$gate));
}

function public_asset_pattern() {
    return '(?!.*?/(?i:private|protected|restricted)/)'.asset_pattern();
}

function public_cookie_block() {
    return "    # wpctl cookies begin\n".
        '    set $wpctl_cookie $http_cookie;'."\n".
        '    set $wpctl_request "$request_method:$http_authorization:$request_uri";'."\n".
        '    if ($wpctl_request ~ "^(GET|HEAD)::'.public_install_path().public_asset_pattern().'$") { set $wpctl_cookie ""; }'."\n".
        '    proxy_set_header Cookie $wpctl_cookie;'."\n".
        "    # wpctl cookies end\n";
}

// 認証サブリクエストで server の rewrite が再実行されても除外先には元の Cookie を渡す。
function asset_cookie_exclusions($block,$paths) {
    $restore='    if ($request_uri ~* "'.excluded_uri_pattern().'") { set $wpctl_cookie $http_cookie; }'."\n";
    foreach ($paths as $path) {
        $restore.='    if ($request_uri ~* "^'.$path.'") { set $wpctl_cookie $http_cookie; }'."\n";
    }
    $anchor='    proxy_set_header Cookie';
    return str_replace($anchor,$restore.$anchor,$block);
}

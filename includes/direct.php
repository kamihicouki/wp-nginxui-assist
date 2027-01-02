<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function diagnose($text) {
    if (!preg_match('/^\s*(proxy|fastcgi)_cache\s+(?!off;)[\w-]+;/m',$text)) return 'キャッシュ無効または領域未確認。保存期間だけでは有効になりません。';
    if (cache_ready()) return '個別削除の連携あり。検証用ページで削除前後を確認してください。';
    return '個別削除は未確認。期限切れまで旧ページが残る可能性があります。非公開化前にキャッシュを除外してください。';
}
// 管理ブロック内だけを読み、別の location の値をフォームへ持ち込まない。
function managed_fields($text) {
    if (!preg_match('~^[ \t]*# wpctl begin\R(.*?)^[ \t]*# wpctl end$~ms',$text,$block)) return [];
    $body=$block[1];
    preg_match('/^\s*(?:proxy|fastcgi)_cache_valid 200 (\d+)m;/m',$body,$ttl);
    preg_match('/^\s*(?:proxy|fastcgi)_cache (?!off;)([\w-]+);/m',$body,$zone);
    preg_match('/PHPSESSID\|([a-zA-Z0-9_-]+)\)"/',$body,$cookie);
    preg_match('/^\s*gzip (on|off);/m',$body,$gzip);
    preg_match('~if \(\$uri = (/[a-zA-Z0-9_/-]+)\) \{ return 302 (/[a-zA-Z0-9_/-]+); \}~',$body,$redirect);
    preg_match_all('~^\s*if \(\$uri \~\* "\^(/[a-zA-Z0-9_/-]+)"\) \{ set \$wpctl_skip 1; \}$~m',$body,$paths);
    return ['minutes'=>(int)($ttl[1]??10),'zone'=>$zone[1]??'','cookie'=>$cookie[1]??'',
        'gzip'=>$gzip[1]??'','from'=>$redirect[1]??'','to'=>$redirect[2]??'','exclude'=>$paths[1]];
}
function browser_mode($text) {
    return preg_match('/^ *# wpctl browser (validate|fingerprint)$/m',$text,$match)?$match[1]:'strict';
}
function direct_panel($c) {
    $draft=unseal(get_transient('wpctl_diff_'.get_current_user_id()));
    $state=unseal(get_transient('wpctl_edit_'.get_current_user_id()));
    echo '<details class="wc-fold"'.($draft?' open':'').'><summary>Nginx サイト設定の取得・反映・復元（'.esc_html($c['name']).'）</summary><div class="wc-fold-body">';
    echo '<p>対象 <code>'.esc_html(site_domain()).'</code> ／ 反映時には Nginx 全体が再読み込みされます。</p>';
    form('local','status');button('最新の設定を取得');
    if ($state && permitted('local','preview') && $state['binding']===binding($c)) {
        $s=$state['snapshot'];
        $fields=managed_fields($s['text'])+config()['policy'];
        echo '<p>'.esc_html(diagnose($s['text'])).'</p>';
        echo '<p>反映前に原文を安全な場所に保存してください。管理画面が開けない場合は Nginx UI でこのサイトを開き、原文に戻して検証・再読み込みします。</p>';
        form('local','download');
        echo '<input type="hidden" name="revision" value="'.esc_attr($s['rev']).'">';
        button('復元用の設定ファイルをダウンロード');
        form('local','preview');
        echo '<input type="hidden" name="revision" value="'.esc_attr($s['rev']).'">
        <fieldset><legend>編集方法</legend><label><input type="radio" name="mode" value="simple" checked>かんたん設定</label>
        <label><input type="radio" name="mode" value="detail">詳細設定</label>';
        if (allowed('local','engineer') && legacy_file($s['text'])) echo '<label><input type="radio" name="mode" value="migrate">旧版の除外設定を取り込む（初回のみ）</label>';
        if (allowed('local','engineer')) echo '<label><input type="radio" name="mode" value="raw">エンジニア設定</label>';
        echo '</fieldset><p>かんたん設定では設定済みの保存期間を使い、ログイン・管理画面・フォームを除外します。既存のキャッシュ領域が必要です。</p>
        <label>キャッシュ <select name="cache"><option value="keep">現在の領域を維持</option><option value="off">停止</option><option value="on">公開サイトで有効化（既存領域）</option><option value="basic">Basic 認証を毎回確認して有効化</option></select></label>
        <p>Basic 認証モードは転送先の認証が必須です。裏で置換する場合は認証済み利用者が同じ公開HTMLを共有します。利用者ごとに内容が異なるサイトでは有効にしないでください。停止してからプラグインを削除してください。</p>
        <p><input type="hidden" name="pages" value="off"><label><input type="checkbox" name="pages" value="on" '.checked(strpos($s['text'],'# wpctl public pages')!==false,true,false).'> 公開サイトのページを URL ごとに更新する</label></p>
        <p>外部 PURGE は不要です。下の「公開HTMLを裏で置換する」を有効にすると、通常のHTML取得時に転送先への世代確認が不要になります。反映後に動作を検証してください。Basic 認証モードでは専用の世代管理を使います。</p>
        <p><input type="hidden" name="assets" value="off"><label><input type="checkbox" name="assets" value="on" '.checked(strpos($s['text'],'# wpctl static')!==false,true,false).'> ログイン中も公開画像・CSS・JavaScript・フォントをキャッシュする</label></p>
        <p><label>公開ファイルの鮮度 <select name="freshness">
        <option value="strict">厳密（毎回照合・障害時は配信元から取得）</option>
        <option value="swr" '.selected(asset_freshness($s['text']),'swr',false).'>速度優先（期限切れでも先に返して裏で更新）</option></select></label>
        <br>速度優先は公開サイト専用です。Nginx のバックグラウンド更新が必要です。初回は取得を待ち、同じ URL の変更や削除は更新まで反映されません。</p>
        <p><label>公開ファイルのブラウザ保存 <select name="browser">
        <option value="strict">即時反映（保存しない）</option>
        <option value="validate" '.selected(browser_mode($s['text']),'validate',false).'>毎回再検証（推奨）</option>
        <option value="fingerprint" '.selected(browser_mode($s['text']),'fingerprint',false).'>ハッシュ付きファイルだけ長期保存</option></select></label>
        <br>再検証では配信元の ETag 等を使用します。長期保存は app.0123456789abcdef.js のように内容ごとに名前を変える場合のみ選択してください。Basic 認証時は保存しません。</p>
        <p>通常の公開サイトと Basic 認証の両方で使えます。固定の転送先とキャッシュ領域、Nginx の auth_request が必要です。テーマ、プラグイン、wp-includes、年月別の uploads が対象です。閲覧制限付きのファイルがある場合は有効にしないでください。</p>
        <p><input type="hidden" name="refresh" value="off"><label><input type="checkbox" name="refresh" value="on" '.checked(strpos($s['text'],'# wpctl refresh')!==false,true,false).'> 公開HTMLを裏で置換する</label></p>
        <p>公開ページ設定またはBasic認証のバックグラウンド生成が必要です。更新時は旧版を配信し、生成に成功した圧縮方式から切り替えます。削除のみのルールも新しい内容で置換します。非公開化やURL変更時はNginx UIで旧URLを除外し、再読み込みします。除外に失敗した場合は保存を止めます。</p>
        <details><summary>詳細設定の入力項目</summary><p>「詳細設定」を選ぶと反映されます。既存の独自設定は保持します。</p>
        <p><label>既存の領域名 <input name="zone" value="'.esc_attr($fields['zone']??'').'" pattern="[a-zA-Z0-9_-]+"></label>
        <label>保存期間（分） <input type="number" name="minutes" min="1" max="1440" value="'.esc_attr($fields['minutes']).'"></label></p>
        <p><label>除外パス（1行ずつ）<br><textarea name="exclude" rows="4">'.esc_textarea(implode("\n",$fields['exclude'])).'</textarea></label></p>
        <label><input type="checkbox" name="replace_excludes" value="1"> 一覧から削除したパスの除外を解除する</label>
        <p>通常は以前の除外も維持します。解除すると対象ページが共有される可能性があります。管理画面や決済などの常時除外は残ります。</p>
        <label>追加で除外する Cookie 名 <input name="cookie" value="'.esc_attr($fields['cookie']??'').'" pattern="[A-Za-z0-9_-]+"></label>
        <label>圧縮 <select name="gzip"><option value="">既存設定</option><option '.selected($fields['gzip']??'','on',false).'>on</option><option '.selected($fields['gzip']??'','off',false).'>off</option></select></label>
        <p>同一サイト内での転送（302） <input aria-label="転送元" name="from" value="'.esc_attr($fields['from']??'').'" placeholder="/old/"> → <input aria-label="転送先" name="to" value="'.esc_attr($fields['to']??'').'" placeholder="/new/"></p></details>';
        if (allowed('local','engineer')) echo '<details><summary>エンジニア設定・原文</summary><p>「エンジニア設定」を選び、サイト内の設定を編集します。転送先サーバーや共有定義の変更は制限されます。</p><textarea class="large-text code" rows="20" name="raw">'.esc_textarea($s['text']).'</textarea></details>';
        button('変更前と変更後を確認');
        if ($draft && $draft['rev']===$s['rev'] && permitted('local','apply')) {
            echo '<h4>変更前</h4><pre>'.esc_html($s['text']).'</pre><h4>変更後</h4><pre>'.esc_html($draft['new']).'</pre>';
            form('local','apply');echo '<input type="hidden" name="key" value="'.esc_attr($draft['key']).'">';button('検証して反映');
        }
    }
    if (permitted('local','restore') && (get_option('wpctl_backup') || get_option('wpctl_pending_backup'))) {
        form('local','restore');echo '<label><input name="confirm" required type="checkbox"> 前回反映直前の内容に戻す</label> ';button('復元する');
    }
    echo '</div></details>';
}
function binding($c) {return hash('sha256',serialize($c));}
function protected_text($text) {
    // 構造と対象外の行は固定し、単独行の安全な値だけを編集する。
    ensure(!preg_match('/[\x00-\x08\x0b-\x1f]/',$text));
    return preg_replace('~^[ \t]*(?:(?:proxy|fastcgi)_cache_valid 200 [1-9][0-9]{0,3}m|gzip (?:on|off)|client_max_body_size [0-9]+[mk]?|(?:proxy|fastcgi)_(?:read|send|connect)_timeout [0-9]+s|# [A-Za-z0-9 _.-]+)(?:;)?[ \t]*\r?\n~m','',$text);
}
function legacy_file($text) {
    $pattern='~^[ \t]*include[ \t]+/etc/nginx/(wpctl/([a-zA-Z0-9_-]+)(?:/\2)?\.conf);[ \t]*$~m';
    return preg_match_all($pattern,$text,$matches)===1 ? [$matches[0][0],$matches[1][0]] : [];
}
function migrate_text($text,$c) {
    ensure(allowed('local','engineer'));
    $file=legacy_file($text);
    ensure($file && substr_count($text,'/wpctl/')===1 && strpos($text,'# wpctl begin')===false);
    $source=api($c,'config?path='.rawurlencode($file[1]))['content']??'';
    ensure(strpos($source,"# wp-nginxui-ctl v1\n")===0);
    preg_match_all('~^if \(\$uri \~\* "\^(/[a-zA-Z0-9_/-]+)"\) \{ set \$wpctl_skip 1; \}$~m',$source,$paths);
    ensure(preg_match('/^(proxy|fastcgi)_cache_valid 200 ([0-9]+)m;$/m',$source,$ttl));
    $base=str_replace($file[0],'',$text);
    $next=candidate($base,['mode'=>'detail','cache'=>'keep','minutes'=>$ttl[2],'exclude'=>implode("\n",$paths[1])]);
    ensure(preg_match('/^\s*'.$ttl[1].'_pass\s/m',$base));
    ensure(trim($source)===legacy_rules($ttl[1],$ttl[2],$paths[1]));
    return $next;
}

// v1 の原文を当時の出力順で検証する。新しいテンプレートの変更には依存させない。
function legacy_rules($mode,$ttl,$paths) {
    $original=<<<'V1'
# wp-nginxui-ctl v1
set $wpctl_skip 0;
if ($request_method !~ "^(GET|HEAD)$") { set $wpctl_skip 1; }
if ($http_authorization != "") { set $wpctl_skip 1; }
if ($http_cookie ~* "(wordpress_|wp-postpass_|comment_author_|woocommerce_|wp_woocommerce_session_|PHPSESSID)") { set $wpctl_skip 1; }
if ($args != "") { set $wpctl_skip 1; }
if ($uri ~* "/(wp-admin|wp-login[.]php|wp-json|xmlrpc[.]php|cart|checkout|my-account)(/|$)") { set $wpctl_skip 1; }
V1;
    foreach ($paths as $path) $original.="\n".'if ($uri ~* "^'.$path.'") { set $wpctl_skip 1; }';
    return $original."\n".$mode.'_cache_bypass $wpctl_skip $http_cache_control;'.
        "\n".$mode.'_no_cache $wpctl_skip $http_cache_control $upstream_http_set_cookie;'.
        "\n".$mode.'_cache_valid 200 '.$ttl.'m;';
}
require_once __DIR__.'/refresh.php';
// 明示された保存禁止を優先し、HTML の Cache-Control はそのまま返す。
function browser_variable() {
    return '$wpctl_cc_'.substr(hash('sha256',site_url()),0,16);
}
function browser_map() {
    $map=<<<'NGINX'
map "$wpctl_browser_policy:$wpctl_skip:$status:$upstream_http_cache_control" VARIABLE {
    volatile;
    default $upstream_http_cache_control;
    ~^private[^:]*:0:(200|304):$ $wpctl_browser_policy;
    ~*^private[^:]*:0:(200|304):[^:]*(no-store|no-cache|private|max-age=0) "private, no-store";
    ~^private[^:]*:0:(200|304): $wpctl_browser_policy;
    ~^private "private, no-store";
}
NGINX;
    return str_replace('VARIABLE',browser_variable(),$map)."\n";
}
function candidate($text,$d) {
    if (($d['mode']??'')==='raw') return base_candidate($text,$d);
    $map=($d["browser"]??"strict")!=="strict" || browser_mode($text)!=="strict" ? browser_map() : "";
    if ($map && strpos($text,$map)===0) $text=substr($text,strlen($map));
    $out=refresh_candidate($text,$d);
    return (browser_mode($out)==='strict'?'':$map).$out;
}
function base_candidate($text,$d) {
    ensure(substr_count($text,'# wpctl begin')===substr_count($text,'# wpctl end'));
    ensure(!preg_match('/^\\s*include\\s+[^;]*\\/wpctl\\//m',$text) || $d['mode']==='raw');
    if ($d['mode']==='raw') {
        ensure(allowed('local','engineer'));
        $new=str_replace("\r\n","\n",$d['raw']);
        ensure(substr_count($new,'# wpctl begin')===substr_count($text,'# wpctl begin') && substr_count($new,'# wpctl end')===substr_count($text,'# wpctl end'));
        ensure(protected_text($new)===protected_text(str_replace("\r\n","\n",$text)));
        return $new;
    }
    $detail=$d['mode']==='detail';
    ensure($detail || $d['mode']==='simple');
    $begin='# wpctl begin';$end='# wpctl end';
    $cookies=<<<'CONF'
    # wpctl cookies begin
    set $wpctl_cookie $http_cookie;
    if ($http_x_wpctl_view = public) { set $wpctl_cookie ""; }
    proxy_set_header Cookie $wpctl_cookie;
    proxy_set_header X-WPCTL-View "";
    # wpctl cookies end
CONF;
    $cookies.="\n";
    $assetCookies=str_replace('    proxy_set_header Cookie', '    if ($request_uri ~ "^'.asset_pattern().'$") { set $wpctl_cookie ""; }'."\n".'    proxy_set_header Cookie',$cookies);
    $oldPaths=managed_fields($text)['exclude']??[];
    $text=str_replace([asset_cookie_exclusions($assetCookies,$oldPaths),asset_cookie_exclusions(public_cookie_block(),$oldPaths),$assetCookies,$cookies,public_cookie_block()],'',$text);
    ensure(strpos($text,'# wpctl cookies')===false);
    $authPattern='~^[ \t]*# wpctl auth begin\R.*?^[ \t]*# wpctl auth end\R~ms';
    ensure(substr_count($text,'# wpctl auth begin')===substr_count($text,'# wpctl auth end') && substr_count($text,'# wpctl auth begin')<=1);
    $hasGate=preg_match($authPattern,$text,$authBlock);
    ensure($hasGate===substr_count($text,'# wpctl auth begin'));
    $wasPublic=$hasGate && strpos($authBlock[0],'location = /__wpctl_asset {')!==false;
    $wasGated=$hasGate && !$wasPublic;
    if ($hasGate) {
        if ($wasGated) ensure(preg_match('/^\\s*proxy_cache ([\\w-]+);/m',explode('# wpctl begin',$text,2)[1]??'',$oldZone));
        $text=preg_replace($authPattern,'',$text);
        if ($wasGated && $d['cache']==='keep') { $d['cache']='basic'; $d['zone']=$oldZone[1]; }
    }
    $gated=$d['cache']==='basic';
    $assets=$d['cache']!=='off' && (($d['assets']??(strpos($text,'# wpctl static')!==false?'on':'off'))==='on');
    $pages=!$gated && $d['cache']!=='off' && (($d['pages']??(strpos($text,'# wpctl public pages')!==false?'on':'off'))==='on');
    $public=($pages || $assets) && !$gated;
    $freshness=$d['freshness']??asset_freshness($text);
    ensure(in_array($freshness,['strict','swr'],true));
    $swr=$public && $assets && $freshness==='swr';
    $inspect=$gated || $public;
    $pattern='~^[ \t]*# wpctl begin\R.*?^[ \t]*# wpctl end\R~ms';
    ensure(substr_count($text,$begin)===substr_count($text,$end) && substr_count($text,$begin)<=1);
    if (preg_match($pattern,$text,$block)) {
        ensure(!preg_match('/^\s*(?!#|set |if |gzip |auth_request(?:_set)? |add_header (?:X-WPCTL-Cache|Cache-Control) |proxy_hide_header Cache-Control;$|proxy_set_header Cookie |(?:proxy|fastcgi)_(?:cache|no_cache))\S/m',$block[0]));
        ensure(!preg_match('/[{}].*(?:server_name|include|_pass)\b/',$block[0]));
    }
    $base=preg_replace($pattern,'',$text);
    ensure(strpos($base,$begin)===false);
    // 正規ホストへの固定転送は管理範囲外に残す。それ以外のネストは扱わない。
    $redirect='(?:[ \t]*(?:\#[^\r\n]*)?\R)*[ \t]*if\s*\(\$host\s*=\s*"www[.][a-zA-Z0-9.-]+"\s*\)\s*\{\s*return 301 https://[a-zA-Z0-9.-]+\$request_uri;\s*\}[ \t]*\R';
    $rx='~^([ \t]*)location\s+/\s*\{[ \t]*\R(?:'.$redirect.')?([^{}]*?)^([ \t]*)\}~m';
    ensure(preg_match_all($rx,$base,$loc,PREG_SET_ORDER|PREG_OFFSET_CAPTURE)>=1);
    $loc=array_values(array_filter($loc,static function($match) {
        return preg_match('/^\s*(proxy|fastcgi)_pass\s+/m',$match[2][0]);
    }));
    ensure(count($loc)===1);
    $body=$loc[0][2][0];$offset=$loc[0][2][1];
    ensure(preg_match('/^\s*(proxy|fastcgi)_pass\s+/m',$body,$m));
    $mode=$m[1];
    if ($wasPublic || $public) {
        ensure($mode==='proxy');
        $publicGate=public_asset_gate($base,$body);
        if ($wasPublic) {
            $prefix=$loc[0][1][0].'    ';
            $previous=strpos($authBlock[0],'location = /__wpctl_origin {')!==false?public_asset_gate($base,$body,true):$publicGate;
            ensure($authBlock[0]===$prefix.implode("\n".$prefix,$previous)."\n");
        }
    }
    if ($wasGated || $gated) {
        ensure($mode==='proxy');
        $gate=gated_text($base,$body,$wasGated?$oldZone[1]:$d['zone']);
        if ($wasGated) {
            $prefix=$loc[0][1][0].'    ';
            $expected=$prefix.implode("\n".$prefix,$gate)."\n";
            $oldGate=str_replace('proxy_set_header X-WPCTL-Bypass $wpctl_skip;', 'if ($wpctl_skip) { return 204; }',$expected);
            $previous=str_replace($prefix.'    proxy_set_header X-WPCTL-Encoding $http_accept_encoding;'."\n",'',$oldGate);
            $legacy=str_replace($prefix.'    proxy_set_header X-WPCTL-Warm $http_x_wpctl_warm;'."\n",'',$previous);
            ensure(in_array($authBlock[0],[$expected,$oldGate,$previous,$legacy],true));
        }
    }
    if ($gated) {
        ensure(preg_match('/^[a-zA-Z0-9_-]+$/D',$d['zone']) && $d['zone']!=='off');
        $anchor='    proxy_set_header Authorization $http_authorization;'."\n";
        ensure(substr_count($base,$anchor)===1 && strpos($base,$anchor)<$offset);
        ensure(!preg_match('/^    proxy_set_header (?:Cookie|X-WPCTL-View) /mi',$base) && strpos($body,'proxy_set_header')===false);
    }
    $fields=managed_fields($text);
    if (!$detail) $d=array_merge($d,$fields+['gzip'=>'','from'=>'','to'=>'']);
    $ttl=$detail?(int)$d['minutes']:($fields['minutes']??config()['policy']['minutes']);
    ensure($ttl>=1 && $ttl<=1440);
    $lines=[$begin];
    if ($d['cache']==='keep' && preg_match('/# wpctl begin\R\s*((?:proxy|fastcgi)_cache [\w-]+;)/',$text,$prev)) $lines[]=$prev[1];
    if ($d['cache']!=='keep') {
        if (preg_match('/^\s*\w+_cache\s/m',$body)) {
            $clean=preg_replace('/^[ \t]*'.$mode.'_cache[ \t]+[\w-]+;[ \t]*\R/m','',$body,-1,$count);
            ensure($count===1 && !preg_match('/^\s*\w+_cache\s/m',$clean));
            $base=substr_replace($base,$clean,$offset,strlen($body));
        }
        $zone=$d['cache']==='off'?'off':trim($d['zone']??'');
        ensure(preg_match('/^[A-Za-z0-9_-]+$/D',$zone));
        $lines[]=$mode.'_cache '.$zone.';';
    }
    $policies=preg_replace('/^\h*proxy_cache_valid (?:200|404|500) 0s;\h*$/m','',$base);
    ensure(!preg_match('/^\s*(?:proxy|fastcgi)_(?:cache_valid|cache_bypass|no_cache)\s/m',$policies));
    ensure(!preg_match('/^\s*proxy_cache_valid\s/m',$body));
    if ($public) {
        ensure(preg_match('/^\s*proxy_cache (?!off;)[\w-]+;/m',implode("\n",$lines)."\n".$body));
        $lines[]='set $wpctl_asset 0;';
        $gate=$assets && !$swr?public_asset_gate($base,$body,true):$publicGate;
        if ($assets) $lines[]='set $wpctl_static 0;';
    }
    if ($public && $assets) {
        // 既存の proxy_set_header が属する階層を保ち、他のヘッダーを落とさない。
        $before=substr($base,0,$loc[0][0][1]);
        preg_match_all('/^\s*server\s*\{/m',$before,$servers,PREG_OFFSET_CAPTURE);
        $start=$servers[0]?end($servers[0])[1]:0;
        $prefix=substr($before,$start);
        if ($swr) {
            check_asset_background(asset_server_directives($base,$loc[0][0][1]),$body);
            $lines[]='# wpctl freshness swr';
            $lines[]='set $wpctl_variant "";';
        }
        ensure(!preg_match('/^\s*proxy_set_header\s+Cookie\s/im',$body."\n".$prefix));
        $atServer=!preg_match('/^\s*proxy_set_header\s/m',$body) &&
            preg_match('/^'.preg_quote($loc[0][1][0],'/').'proxy_set_header\s+/m',$prefix);
        if (!$atServer) {
            $lines[]='set $wpctl_cookie $http_cookie;';
            $lines[]='set $wpctl_request "$request_method:$http_authorization:$request_uri";';
            $lines[]='proxy_set_header Cookie $wpctl_cookie;';
        }
    }
    if ($inspect) {
        // location への add_header 追加で明示された上位ヘッダーを消さない。
        ensure(!preg_match('/^\s*add_header\s/m',substr($base,0,$offset)) || preg_match('/^\s*add_header\s/m',$body));
        $lines[]=$gated?'auth_request /__wpctl_auth;':'auth_request /__wpctl_asset;';
        $lines[]='auth_request_set $wpctl_readonly $upstream_http_x_wpctl_readonly;';
        $lines[]=$swr?'auth_request_set $wpctl_rev "$wpctl_variant$upstream_http_x_wpctl_revision";':'auth_request_set $wpctl_rev $upstream_http_x_wpctl_revision;';
        $lines[]='proxy_cache_key "'.($gated?'wpctl':(preg_match('/^\s*proxy_ignore_headers\s+Vary;/m',$base)?'wpctl-public:$http_accept_encoding':'wpctl-public')).':$scheme:$host:$request_uri:$wpctl_rev";';
        $lines[]='add_header X-WPCTL-Cache $upstream_cache_status always;';
    }
    $lines[]='set $wpctl_skip 0;';
    $cookie=$detail?trim($d['cookie']??''):($fields['cookie']??'');
    ensure(preg_match('/^[a-zA-Z0-9_-]*$/D',$cookie));
    if ($inspect) {
        $lines[]='if ($uri ~ "[.]") { set $wpctl_skip 1; }';
        $lines[]='if ($request_uri ~ "[?]") { set $wpctl_skip 1; }';
        if ($assets) {
            if ($public) $lines[]='if ($uri ~* "^'.public_install_path().'/(wp-content|wp-includes)/") { set $wpctl_skip 1; }';
            $lines[]='# wpctl static';
            $lines[]='set $wpctl_browser_policy "";';
            $match=$public?'$wpctl_request ~ "^(GET|HEAD)::'.public_install_path().public_asset_pattern():'$request_uri ~ "^'.asset_pattern();
            $browser=$public?($d['browser']??browser_mode($text)):'strict';
            ensure(in_array($browser,['strict','validate','fingerprint'],true));
            $policy=$browser==='strict'?'private, no-store':'private, no-cache, must-revalidate';
            if ($browser!=='strict') $lines[]='# wpctl browser '.$browser;
            $lines[]='if ('.$match.'$") { '.($public?'set $wpctl_asset 1; set $wpctl_static 1; ':'').'set $wpctl_skip 0; set $wpctl_cookie ""; set $wpctl_browser_policy "'.$policy.'"; }';
            if ($browser==='fingerprint') {
                $lines[]='set $wpctl_fingerprint "$wpctl_browser_policy:$uri";';
                $lines[]='if ($wpctl_fingerprint ~ "^private, no-cache, must-revalidate:.*[.][a-f0-9]{16,64}[.][^.]+$") { set $wpctl_browser_policy "private, max-age=31536000, immutable"; }';
            }
            if ($browser==='strict') $lines[]='add_header Cache-Control $wpctl_browser_policy always;';
            else {
                ensure(!preg_match('/^\s*proxy_(hide|pass)_header\s+Cache-Control\s*;/mi',$base));
                $lines[]='proxy_hide_header Cache-Control;';
                $lines[]='add_header Cache-Control '.browser_variable().' always;';
            }
        }
    }
    if ($gated) {
        $lines[]='if ($http_authorization !~* "^Basic ") { set $wpctl_skip 1; }';
        $lines[]='if ($http_x_wpctl_warm ~ "^[a-f0-9]{64}$") { set $wpctl_skip 0; }';
    } else $lines[]='if ($http_authorization != "") { set $wpctl_skip 1; }';
    $conditions=['$request_method !~ "^(GET|HEAD)$"',
        '$http_cookie ~* "(wordpress_|wp-postpass_|comment_author_|woocommerce_|wp_woocommerce_session_|PHPSESSID'.($cookie?'|'.$cookie:'').')"',
        '$uri ~* "'.excluded_uri_pattern().'"'];
    if (!$inspect) $conditions[]='$args != ""';
    foreach ($conditions as $rule) $lines[]='if ('.($public && $assets?str_replace('$http_cookie','$wpctl_cookie',$rule):$rule).') { set $wpctl_skip 1; }';
    $paths=$detail?preg_split('/\s+/',trim($d['exclude']),-1,PREG_SPLIT_NO_EMPTY):($fields['exclude']??config()['policy']['exclude']);
    if (!$detail || ($d['replace_excludes']??'')!=='1') $paths=array_merge($paths,$fields['exclude']??[]);
    $paths=array_unique($paths);
    ensure(count($paths)<=64);
    foreach ($paths as $path) {
        ensure(preg_match('~^/[a-zA-Z0-9_/-]{1,180}$~D',$path));
        $lines[]='if ($uri ~* "^'.$path.'") { set $wpctl_skip 1; }';
    }
    $lines[]='if ($http_cache_control ~* "(^|,)[ ]*(no-store|no-cache)([ ,=]|$)") { set $wpctl_skip 1; }';
    if ($pages) {
        $lines[]='# wpctl public pages';
        $lines[]='if ($wpctl_skip = 0) { set $wpctl_asset 1; }';
    }
    if ($assets) $lines[]='if ($wpctl_skip = 1) { set $wpctl_cookie $http_cookie;'.($public?' set $wpctl_asset 0;':'').' }';
    if ($swr) {
        // 方式を再度切り替えたときに以前の速度優先の内容を再利用しない。
        $id=preg_match('/set \$wpctl_variant swr-([a-f0-9]{16});/',$text,$m)?$m[1]:bin2hex(random_bytes(8));
        $lines[]='if ($wpctl_static = 1) { set $wpctl_asset 0; set $wpctl_variant swr-'.$id.'; }';
    }
    if (!preg_match('/^\s*'.$mode.'_cache_lock\s/m',$base)) $lines[]=$mode.'_cache_lock on;';
    $lines[]=$mode.'_cache_bypass $wpctl_skip;';
    $lines[]=$mode.'_no_cache $wpctl_skip $upstream_http_set_cookie'.($inspect?' $wpctl_readonly':'').';';
    $lines[]=$mode.'_cache_valid 200 '.$ttl.'m;';
    if (!empty($d['gzip'])) {
        ensure(in_array($d['gzip'],['on','off'],true));
        $lines[]='gzip '.$d['gzip'].';';
    }
    if (!empty($d['from'])) {
        foreach (['from','to'] as $key) ensure(preg_match('~^/[a-zA-Z0-9_-][a-zA-Z0-9_/-]*$~D',$d[$key]));
        ensure($d['from']!==$d['to']);
        $lines[]='if ($uri = '.$d['from'].') { return 302 '.$d['to'].'; }';
    }
    $lines[]=$end;
    if ($inspect) $lines=array_merge($lines,$gate);
    $indent=$loc[0][1][0].'    ';
    $result=substr_replace($base,$indent.implode("\n".$indent,$lines)."\n",$offset,0);
    if ($public) {
        if ($assets && $atServer) $result=substr_replace($result,asset_cookie_exclusions(public_cookie_block(),$paths),$loc[0][0][1],0);
        return $result;
    }
    if (!$gated) return $result;
    $result=substr_replace($result,$assets?asset_cookie_exclusions($assetCookies,$paths):$cookies,strpos($result,$anchor)+strlen($anchor),0);
    return str_replace('if ($http_cookie ~*','if ($wpctl_cookie ~*',$result);
}
function probe() {
    $r=wp_safe_remote_get(home_url('/'),['timeout'=>8,'redirection'=>0,'limit_response_size'=>65536,'cookies'=>[]]);
    $code=(int)wp_remote_retrieve_response_code($r);
    ensure($code===200 || ($code===401 && stripos(wp_remote_retrieve_header($r,'www-authenticate'),'basic')===0));
    return $code;
}
function write_site($c,$s,$text) {
    // サイト側の検証付き書き込みが失敗しても直接 API には戻さない。
    if (defined('WPCTL_SITE_WRITER')) {
        ensure(is_callable(WPCTL_SITE_WRITER) && call_user_func(WPCTL_SITE_WRITER,$s,$text)===true);
        return;
    }
    api($c,'sites/'.rawurlencode($s['name']),['content'=>$text,'overwrite'=>true,'post_action'=>'reload_nginx']+$s['meta']);
}
function commit_site($c,$old,$text,$recoveryCode=null) {
    global $wpdb;
    $lock='wpctl_write_'.md5(home_url());
    ensure($wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$lock)));
    try {
        $code=$recoveryCode??probe();
        if (strpos($text,'location = /__wpctl_asset {')!==false) ensure($code===200);
        if (strpos($text,'# wpctl auth begin')!==false) {
            ensure(realpath(ABSPATH).'/wp-content/plugins/wp-nginxui-assist/includes'===__DIR__);
        }
        ensure(binding(saved_connection())===binding($c) && snapshot($c)['rev']===$old['rev']);
        $backup=['snapshot'=>$old,'domain'=>$c['domain'],'ui'=>$c['ui'],'new'=>$text,'code'=>$code];
        ensure(update_option('wpctl_pending_backup',seal($backup),false));
        try {
            write_site($c,$old,$text);
            $current=snapshot($c);
            ensure($current['text']===$text && $current['meta']===$old['meta'] && probe()===$code);
            if (strpos($text,'# wpctl static')!==false) {
                $asset=wp_safe_remote_get(site_url('/wp-content/plugins/wp-nginxui-assist/assets/admin.css'),['timeout'=>8,'redirection'=>0,'cookies'=>[],'limit_response_size'=>524288]);
                ensure(wp_remote_retrieve_response_code($asset)===$code);
                if ($code===200) ensure(hash_file('sha256',dirname(__DIR__).'/assets/admin.css')===hash('sha256',wp_remote_retrieve_body($asset)));
            }
            ensure(update_option('wpctl_backup',seal($backup),false));
            preg_match_all('/^ *if \(\$uri = "([^"]+)"\) .*# wpctl private$/m',$text,$blocked);
            update_option('wpctl_blocked_paths',$blocked[1],false);
            if (strpos($text,'# wpctl refresh')!==false) update_option('wpctl_refresh_domain',site_domain(),false);
            else delete_option('wpctl_refresh_domain');
            delete_option('wpctl_pending_backup');
            if (!empty($c['public_pages']) && strpos($text,'# wpctl public pages')===false) {
                unset($c['public_pages']);
                update_option('wpctl_direct',seal($c),false);
            }
            if (isset($c['generation']) && strpos($text,'location = /__wpctl_auth {')===false) {
                unset($c['generation'],$c['background']);
                update_option('wpctl_direct',seal($c),false);
            }
            return '反映後の原文とサイト応答を確認しました。HTTP '.$code.' ／ '.diagnose($text);
        } catch (\Throwable $e) {
            $current=snapshot($c);
            if ($current['rev']===$old['rev']) {
                delete_option('wpctl_pending_backup');
                return '反映されませんでした。旧設定を確認しました。権限と構文を確認してください。';
            }
            ensure($current['text']===$text && $current['meta']===$old['meta']);
            write_site($c,$current,$old['text']);
            ensure(snapshot($c)['rev']===$old['rev'] && probe()===$code);
            delete_option('wpctl_pending_backup');
            return '異常を検出し、直前の設定とサイト応答を復元しました。';
        }
    } finally { $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$lock)); }
}
function direct_action($op,$d) {
    $c=saved_connection();
    $uid=get_current_user_id();
    $edit='wpctl_edit_'.$uid;$diff='wpctl_diff_'.$uid;
    $s=snapshot($c);
    if ($op==='download') {
        ensure($s['rev']===$d['revision']);
        nocache_headers();
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="wpctl-backup.conf"');
        echo $s['text']; exit;
    }
    if ($op==='status') {
        delete_transient($diff);
        if (permitted('local','preview')) set_transient($edit,seal(['snapshot'=>$s,'binding'=>binding($c)]),600);
        return '設定を取得しました。'.diagnose($s['text']);
    }
    if ($op==='restore') {
        $b=unseal(get_option('wpctl_pending_backup'));
        if (!$b || $b['new']!==$s['text']) $b=unseal(get_option('wpctl_backup'));
        ensure(!empty($d['confirm']) && $b && $b['ui']===$c['ui'] && $b['domain']===$c['domain'] && $b['new']===$s['text']
            && $b['snapshot']['path']===$s['path'] && $b['snapshot']['meta']===$s['meta']);
        foreach (get_option('wpctl_blocked_paths',[]) as $uri) {
            ensure(strpos($b['snapshot']['text'],'if ($uri = "'.$uri.'") { set $wpctl_skip 1; } # wpctl private')!==false);
        }
        return commit_site($c,$s,restored_asset_config($b['snapshot']['text']),$b['code']??null);
    }
    $state=unseal(get_transient($edit));
    ensure($state && $state['binding']===binding($c) && $state['snapshot']['rev']===$s['rev']);
    if ($op==='preview') {
        delete_transient($diff);
        ensure($d['revision']===$s['rev']);
        if (($d['refresh']??'')==='on' && ($d['cache']==='basic' || ($d['cache']==='keep' && strpos($s['text'],'location = /__wpctl_auth {')!==false))) ensure(background_active());
        $new=$d['mode']==='migrate'?migrate_text($s['text'],$c):candidate($s['text'],$d);
        if ($new===$s['text']) return '変更はありません。';
        set_transient($diff,seal(['key'=>wp_generate_uuid4(),'rev'=>$s['rev'],'new'=>$new,'raw'=>in_array($d['mode'],['raw','migrate'],true)]),600);
        return '変更内容を確認してください。まだ反映されていません。';
    }
    $draft=unseal(get_transient($diff));
    ensure($op==='apply' && $draft && $draft['key']===$d['key'] && $draft['rev']===$s['rev'] && (!$draft['raw'] || allowed('local','engineer')));
    delete_transient($edit);delete_transient($diff);
    return commit_site($c,$s,$draft['new']);
}

<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function refresh_active() {
    return get_option('wpctl_refresh_domain')===site_domain();
}

// 旧設定と新設定のどちらも同じ生成器で検証できるよう、追加分を可逆にする。
function refresh_candidate($text,$d) {
    preg_match_all('/^ *if .*# wpctl private$/m',$text,$protected);
    // Vary を統合するのは Accept-Encoding だけ。他の応答は保存しない。
    if (strpos($text,'# wpctl refresh')===false && ($d['refresh']??'')!=='on') return base_candidate($text,$d);
    $guard='$wpctl_guard_'.substr(hash('sha256',site_url()),0,16);
    $map='map "$upstream_status:$upstream_http_vary" '.$guard." {\n".
        "    volatile;\n    default 1;\n    ~*^200:(accept-encoding)?$ 0;\n}\n";
    if (strpos($text,$map)===0) $text=substr($text,strlen($map));
    $on=strpos($text,'# wpctl refresh')!==false;
    $enable=($d['refresh']??($on?'on':'off'))==='on';
    $headers="    proxy_set_header Accept-Encoding \$wpctl_encoding;\n";
    if ($on) {
        $text=preg_replace('/^ *proxy_ignore_headers Vary; # wpctl vary\R/m','',$text);
        $text=str_replace('proxy_set_header X-WPCTL-Rebuild "v1:$http_x_wpctl_rebuild";','proxy_set_header X-WPCTL-Rebuild $http_x_wpctl_rebuild;',$text);
        $text=preg_replace('/^ *proxy_set_header (?:Accept-Encoding \$wpctl_encoding|X-WPCTL-Rebuild \$http_x_wpctl_rebuild);\R/m','',$text);
    }
    $out=base_candidate($text,$d);
    if (!$enable || $d['cache']==='off') return $out;
    $basic=strpos($out,'location = /__wpctl_auth {')!==false;
    if (!$basic && strpos($out,'# wpctl public pages')===false) return $out;
    ensure(!preg_match('/^\s*proxy_set_header (Accept-Encoding|X-WPCTL-Rebuild) /mi',$out));
    // 同一階層の既存 proxy_set_header を残し、HTML の圧縮方式を2通りに統一。
    $anchor='proxy_set_header Cookie $wpctl_cookie;';
    if (strpos($out,$anchor)===false) {
        // 画像を対象にしない構成でも、既存の転送ヘッダーを失わない位置に追加する。
        $pre=explode('# wpctl begin',$out,2)[0];
        $post=explode('# wpctl auth end',$out,2)[1];
        $body=explode('}',$post,2)[0];
        if (preg_match('/^ *proxy_set_header [^;]+;/m',$body,$match)) {
            $anchor=$match[0];
            $offset=strpos($out,$anchor,strpos($out,'# wpctl auth end'));
        } else {
            $server=substr($pre,(int)strrpos($pre,'server {'));
            if (preg_match('/^    proxy_set_header [^;]+;/m',$server,$match)) {
                $anchor=$match[0];
                $offset=strrpos($pre,$anchor);
            } else {
                ensure(strpos($server,'proxy_set_header')===false);
                $anchor='# wpctl begin';
                $offset=strpos($out,$anchor);
            }
        }
    } else {
        ensure(substr_count($out,$anchor)===1);
        $offset=strpos($out,$anchor);
    }
    $out=substr_replace($out,"\n".rtrim($headers),$offset+strlen($anchor),0);
    $out=preg_replace_callback('/^( *)proxy_set_header X-WPCTL-Path \$request_uri;/m',static function($m){
        return $m[1].'proxy_set_header X-WPCTL-Rebuild "v1:$http_x_wpctl_rebuild";'."\n".$m[0];
    },$out);
    $out=str_replace('if ($wpctl_skip = 0) { set $wpctl_asset 1; }','if ($http_x_wpctl_rebuild != "") { set $wpctl_asset 1; }',$out);
    $out=str_replace('proxy_cache_bypass $wpctl_skip;', 'proxy_cache_bypass $wpctl_skip $wpctl_refresh;',$out);
    $out=str_replace('proxy_no_cache $wpctl_skip','proxy_no_cache '.$guard.' $wpctl_skip',$out);
    $key=<<<'CONF'
# wpctl refresh
proxy_ignore_headers Vary; # wpctl vary
auth_request_set $wpctl_refresh $upstream_http_x_wpctl_refresh;
set $wpctl_encoding $http_accept_encoding;
set $wpctl_format "";
if ($http_accept_encoding ~* "(^|,)[ ]*gzip[ ]*(,|$)") { set $wpctl_format gzip; }
proxy_cache_key "assist-v2:$scheme:$host:$request_uri:$wpctl_encoding:$wpctl_rev";
CONF;
    $epoch=preg_match('/proxy_cache_key "assist-v2-([a-f0-9]{16}):/',$text,$found)?$found[1]:bin2hex(random_bytes(8));
    $key=str_replace('assist-v2:', 'assist-v2-'.$epoch.':',$key);
    $out=preg_replace_callback('/^( *)proxy_cache_key "wpctl[^;]+;/m',static function($m)use($key){
        return $m[1].str_replace("\n","\n".$m[1],$key);
    },$out,-1,$n);
    ensure($n===1);

    $before=<<<'CONF'
set $wpctl_html "$wpctl_skip:$uri";
if ($wpctl_html ~ "^0:/[^.]*$") { set $wpctl_encoding $wpctl_format; }
CONF;
    if ($protected[0]) $before=implode("\n",array_map('trim',$protected[0]))."\n".$before;
    return $map.preg_replace_callback('/^( *)proxy_cache_bypass \$wpctl_skip \$wpctl_refresh;/m',static function($m)use($before){
        return $m[1].str_replace("\n","\n".$m[1],$before)."\n".$m[0];
    },$out);
}

// リクエスト固有の識別子を再取得して、古い HIT を成功と誤認しない。
add_action('send_headers',static function(){
    $nonce=$_SERVER['HTTP_X_WPCTL_REBUILD']??'';
    if (preg_match('/^[a-f0-9]{64}$/D',$nonce)) header('X-WPCTL-Build: '.hash('sha256',$nonce));
});
function refresh_html($path) {
    ensure(ticket_path($path) && can_warm($path,array_merge(config(),['warm'=>true])));
    $report=[];
    foreach (['gzip, deflate, br, zstd','identity'] as $encoding) {
        $nonce=bin2hex(random_bytes(32));
        $expected=hash('sha256',$nonce);
        foreach ([true,false] as $write) {
            $file=ticket_dir().'/refresh-'.hash('sha256',$nonce."\n".$path);
            if (!is_dir(ticket_dir())) ensure(wp_mkdir_p(ticket_dir()));
            if ($write) ensure(file_put_contents($file,'1',LOCK_EX)===1);
            try {
                if (background_active()) {
                    $status=ticket_request($path,$encoding,$write?$nonce:'',$expected);
                } else {
                    $headers=['Accept-Encoding'=>$encoding];
                    if ($write) $headers['X-WPCTL-Rebuild']=$nonce;
                    $r=wp_safe_remote_get(home_url($path),['headers'=>$headers,'cookies'=>[],'timeout'=>warm_timeout(config()),
                        'decompress'=>false,'redirection'=>0,'limit_response_size'=>8388608]);
                    ensure(wp_remote_retrieve_response_code($r)===200 && wp_remote_retrieve_header($r,'X-WPCTL-Build')===$expected);
                    $status=wp_remote_retrieve_header($r,'X-WPCTL-Cache');
                }
                ensure($status===($write?'BYPASS':'HIT'));
            } finally { if ($write && is_file($file)) unlink($file); }
        }
        $report[]='BYPASS → HIT';
    }
    return implode(' ／ ',$report);
}

// 非公開化では旧版を返さない。DB変更前に対象をNginxの除外へ移す。
function protect_html($id,$data=null) {
    if (!refresh_active()) return;
    $post=get_post($id);
    if (!$post || $post->post_status!=='publish' || !is_post_type_viewable($post->post_type)) return;
    if (is_array($data) && ($data['post_status']??'publish')==='publish' && empty($data['post_password'])
        && ($data['post_name']??$post->post_name)===$post->post_name && (int)($data['post_parent']??$post->post_parent)===(int)$post->post_parent) return;
    $path=path_of(get_permalink($post));
    if (!$path || !valid_path($path) || strpos($path,'.')!==false) return;
    try {
        $c=saved_connection();
        $site=snapshot($c);
        $text=$site['text'];
        ensure(strpos($text,'# wpctl refresh')!==false);
        $uri=rawurldecode($path);
        ensure(!preg_match('/[\x00-\x20"$\\\\;]/',$uri));
        $line='if ($uri = "'.$uri.'") { set $wpctl_skip 1; } # wpctl private';
        if (strpos($text,$line)!==false) return;
        $next=str_replace('set $wpctl_html ', $line."\n        set \$wpctl_html ",$text,$n);
        ensure($n===1);
        commit_site($c,$site,$next);
        ensure(snapshot($c)['text']===$next);
    } catch (\Throwable $e) {
        wp_die('キャッシュの公開停止を確認できないため変更を中断しました。Nginx UI の接続と対象 URL の除外設定を確認してください。','',['response'=>503]);
    }
}
add_action('pre_post_update',__NAMESPACE__.'\\protect_html',1,2);
add_action('before_delete_post',__NAMESPACE__.'\\protect_html',1,1);

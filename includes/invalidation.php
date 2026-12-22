<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// 操作鍵と Nginx UI の管理トークンは用途を分離する。
function cache_request($path,$key='') {
    ensure(valid_path($path) && wp_parse_url(home_url(),PHP_URL_SCHEME)==='https');
    $home=wp_parse_url(home_url());
    $url='https://'.$home['host'].(isset($home['port'])?':'.$home['port']:'').$path;
    $args=['redirection'=>0,'timeout'=>$key==='' ? warm_timeout(config()) : 10,'cookies'=>[],'limit_response_size'=>2097152];
    if ($key!=='') {
        $args['method']='PURGE';
        $args['headers']=['X-WPCTL-Purge'=>$key];
    }
    $r=wp_safe_remote_request($url,$args);
    $code=wp_remote_retrieve_response_code($r);
    if ($key!=='') {ensure($code===204);return 'accepted';}
    ensure($code===200);
    $status=wp_remote_retrieve_header($r,'X-WPCTL-Cache');
    if (!$status) $status=wp_remote_retrieve_header($r,'X-Cache');
    return is_string($status)?strtoupper(trim($status)):'';
}
function verify_purge($c,$path,$key) {
    ensure(!empty($c['token']) && preg_match('/^[A-Za-z0-9_-]{32,128}$/D',$key) && $key!==$c['token']);
    ensure(can_warm($path,config()) && valid_path($path));
    cache_request($path);
    ensure(cache_request($path)==='HIT');
    cache_request($path,$key);
    ensure(cache_request($path)==='MISS' && cache_request($path)==='HIT');
    ensure(binding(saved_connection())===binding($c));
    $c['purge_key']=$key;
    ensure(update_option('wpctl_direct',seal($c),false));
    return '個別削除後の MISS と再生成後の HIT を確認しました。';
}
function verify_public_pages($c,$path) {
    ensure(!empty($c['token']) && empty($c['generation']) && can_warm($path,config()) && strpos($path,'.')===false);
    $site=snapshot($c);
    ensure(strpos($site['text'],'# wpctl public pages')!==false && $c['domain']===site_domain());
    cache_request($path);
    ensure(cache_request($path)==='HIT');
    if (refresh_active()) refresh_html($path);
    else rotate_page($path);
    ensure(refresh_active() || cache_request($path)==='MISS' && cache_request($path)==='HIT');
    ensure(binding(saved_connection())===binding($c) && snapshot($c)['rev']===$site['rev']);
    if (empty($c['public_pages'])) {
        $c['public_pages']=true;
        unset($c['purge_key']);
        ensure(update_option('wpctl_direct',seal($c),false));
    }
    if (refresh_active()) return '圧縮・非圧縮の置換と HIT を確認しました。';
    return '世代の変更後に MISS → HIT を確認し、公開ページの個別更新を有効にしました。';
}
function invalidate($path) {
    ensure(valid_path($path));
    $c=saved_connection();
    if (generation_active() || !empty($c['public_pages'])) {
        ensure(($c['domain']??'')===site_domain());
        if (refresh_active()) return '旧版を維持して再生成を予約しました';
        rotate_page($path);
        return '旧キャッシュを無効化しました';
    }
    if (!empty($c['purge_key'])) {
        ensure($c['domain']===site_domain());
        cache_request($path,$c['purge_key']);
        return '削除を受理（配信結果は未確認）';
    }
    ensure(apply_filters('wpctl_direct_purge',false,$path)===true);
    return '削除成功';
}

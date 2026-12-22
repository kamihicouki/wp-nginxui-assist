<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// 認証はオリジン側で毎回行う。世代ファイルには乱数以外を書き込まない。
function rotate_page($path) {
    ensure(valid_path($path));
    $dir=dirname(__DIR__,3).'/cache/wpctl';
    ensure(is_dir($dir) || wp_mkdir_p($dir));
    $tmp=tempnam($dir,'pending');
    ensure($tmp && dirname($tmp)===realpath($dir));
    try {
        ensure(file_put_contents($tmp,bin2hex(random_bytes(16)))===32);
        ensure(rename($tmp,$dir.'/'.hash('sha256',$path)));
    } finally { if (is_file($tmp)) unlink($tmp); }
}

function gated_text($base,$body,$zone) {
    ensure(preg_match('/^[a-zA-Z0-9_-]+$/D',$zone) && $zone!=='off');
    ensure(preg_match('~^\s*proxy_pass (https://[a-zA-Z0-9.:-]+);~m',$body,$m));
    ensure(strpos($base,'auth_request ')===false && strpos($base,'/__wpctl_auth')===false);
    $gate=<<<'NGINX'
# wpctl auth begin
location = /__wpctl_auth {
    internal;
    proxy_set_header X-WPCTL-Bypass $wpctl_skip;
    proxy_cache off;
    proxy_method GET;
    proxy_pass_request_body off;
    proxy_pass_request_headers off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $host;
    proxy_set_header Authorization $http_authorization;
    proxy_set_header X-WPCTL-Encoding $http_accept_encoding;
    proxy_set_header X-WPCTL-Warm $http_x_wpctl_warm;
    proxy_set_header X-WPCTL-Path $request_uri;
    proxy_pass UPSTREAM/wp-content/plugins/wp-nginxui-assist/includes/check-basic.php;
}
# wpctl auth end
NGINX;
    return explode("\n",str_replace('UPSTREAM',$m[1],$gate));
}
function generation_active() {
    return !empty(saved_connection()['generation']);
}

add_action('admin_enqueue_scripts',function($hook){
    if ((!generation_active() && $hook!=='toplevel_page_wpctl') || !allowed('local','purge')) return;
    wp_enqueue_script('wpctl-browser',plugin_dir_url(dirname(__DIR__).'/wp-nginxui-assist.php').'assets/browser.js',[],filemtime(dirname(__DIR__).'/assets/browser.js'),true);
    wp_localize_script('wpctl-browser','wpctlBrowser',['nonce'=>wp_create_nonce('wpctl_browser'),'active'=>generation_active() && !background_active()]);
});
add_action('wp_ajax_wpctl_browser',function(){
    global $wpdb;
    check_ajax_referer('wpctl_browser');
    if (!allowed('local','purge')) wp_send_json_error(null,403);
    $op=$_POST['step']??'';
    $table=$wpdb->prefix.'wpctl_jobs';
    if ($op==='verify' || $op==='enable') {
        if (!permitted('local','connect') || !permitted('local','status')) wp_send_json_error(null,403);
        $path=wp_unslash($_POST['path']??'');
        $c=saved_connection();
        if (!can_warm($path,config()) || strpos(snapshot($c)['text'],'location = /__wpctl_auth {')===false) wp_send_json_error('設定とパスを確認してください');
        if ($op==='verify') {
            if (basic_anonymous($path)!==401) wp_send_json_error('未認証で401になりません');
            rotate_page($path);
            set_transient('wpctl_probe_'.get_current_user_id(),[$path,binding($c)],120);
        } else {
            if (get_transient('wpctl_probe_'.get_current_user_id())!==[$path,binding($c)]) wp_send_json_error('再検証してください');
            delete_transient('wpctl_probe_'.get_current_user_id());
            $c['generation']=true;
            unset($c['purge_key']);
            ensure(update_option('wpctl_direct',seal($c),false));
        }
        wp_send_json_success();
    }
    if (!generation_active() || background_active()) wp_send_json_error();
    if ($op==='queue') {
        if ($wpdb->get_var("SELECT 1 FROM $table WHERE phase!='warm' AND due<=UNIX_TIMESTAMP() AND attempts<5 LIMIT 1")) tick();
        $list=[];
        foreach ($wpdb->get_results("SELECT * FROM $table WHERE phase='warm' AND due<=UNIX_TIMESTAMP() AND attempts<5 ORDER BY priority DESC LIMIT 10") as $j) {
            if (can_warm($j->path,config()) && ($j->owner?user_can($j->owner,'wpctl_local_purge'):config()['enabled'])) {
                $list[]=['path'=>$j->path,'generation'=>$j->generation];
            } elseif ($wpdb->delete($table,['id'=>$j->id,'generation'=>$j->generation])) {
                record_job($j,'再生成の対象外');
            }
        }
        wp_send_json_success($list);
    }
    if ($op==='done') {
        $j=$wpdb->get_row($wpdb->prepare("SELECT * FROM $table WHERE generation=%s AND phase='warm'",$_POST['generation']));
        if ($j) {
            $where=['id'=>$j->id,'generation'=>$j->generation];
            $status=$_POST['status']??'';
            if (in_array($status,['MISS','EXPIRED','HIT'],true)) {
                if ($wpdb->delete($table,$where)) record_job($j,'ブラウザ確認 '.$status.' → HIT');
            } else {
                $wpdb->update($table,['attempts'=>$j->attempts+1,'due'=>time()+60],$where);
                record_job($j,'再生成を確認できません');
            }
        }
        wp_send_json_success();
    }
    wp_send_json_error();
});
function basic_anonymous($path) {
    return (int)wp_remote_retrieve_response_code(wp_safe_remote_get('https://'.site_domain().$path,['cookies'=>[],'redirection'=>0,'timeout'=>8]));
}

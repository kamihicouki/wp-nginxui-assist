<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function cache_ready() {
    $c=saved_connection();
    return !empty($c['generation']) || !empty($c['public_pages']) || !empty($c['purge_key']) || (bool)has_filter('wpctl_direct_purge');
}

// テーマや他のプラグインからも使える。呼び出し元で操作権限を検証する。
function purge_url($url,$warm=false) {
    $path=path_of($url);
    if (!$path || !cache_ready() || !permitted('local','purge')) return false;
    if ($warm && !can_warm($path,config())) return false;
    return enqueue([$path=>['priority'=>999,'action'=>$warm?'now':'purge']],get_current_user_id());
}

function toolbar($bar) {
    if (!permitted('local','purge') && !permitted('local','draft')) return;
    $args=['page'=>'wpctl'];
    if (!is_admin() && permitted('local','purge')) {
        $path=wp_parse_url(wp_unslash($_SERVER['REQUEST_URI'] ?? ''),PHP_URL_PATH);
        if (valid_path($path)) $args['target']=$path;
    }
    $bar->add_node(['id'=>'wpctl-cache','title'=>isset($args['target'])?'このページのキャッシュを更新':'キャッシュ管理',
        'href'=>add_query_arg($args,admin_url('admin.php'))]);
}
add_action('admin_bar_menu',__NAMESPACE__.'\\toolbar',999);

function workspace_assets($hook) {
    if ($hook!=='toplevel_page_wpctl') return;
    $base=plugin_dir_url(dirname(__DIR__).'/wp-nginxui-assist.php');
    wp_enqueue_style('wpctl',$base.'assets/admin.css',[],'0.11.2');
    wp_enqueue_script('wpctl',$base.'assets/admin.js',[],'0.11.2',true);
    if (function_exists(__NAMESPACE__.'\\security_allowed') && security_allowed()) {
        wp_enqueue_style('wpctl-security-preview',$base.'assets/security-preview.css',['wpctl'],'0.11.2');
        wp_enqueue_script('wpctl-security-analysis',$base.'assets/security-analysis.js',[],'0.11.2',true);
        wp_enqueue_script('wpctl-security-model',$base.'assets/security-model.js',[],'0.11.2',true);
        wp_enqueue_script('wpctl-security-preview',$base.'assets/security-preview.js',['wpctl-security-analysis','wpctl-security-model'],'0.11.2',true);
    }
}
add_action('admin_enqueue_scripts',__NAMESPACE__.'\\workspace_assets');

function workspace_header($id,$ops) {
    $local=$id==='local';
    $ready=$local && cache_ready();
    $c=config();
    $tabs=[];
    if ($local && array_intersect(['purge','draft','monitor'],$ops)) $tabs['home']='キャッシュ運用';
    if ($local && security_allowed()) $tabs['security']='セキュリティ';
    if (in_array('draft',$ops,true)) $tabs['rules']='更新ルール';
    if (array_intersect($ops,array_merge(['connect','permissions','preview','status','open','purge_all'],array_keys(resources()))) || manage_roles() || ($local && security_allowed())) $tabs['system']='接続・システム';
    echo '<section class="wc-site"><div class="wc-head"><h2>'.esc_html($local?wp_parse_url(home_url(),PHP_URL_HOST):$id).'</h2><div class="wc-badges">';
    if ($local && (array_intersect(['draft','purge','monitor','connect','status'],$ops))) {
        $conn=$ready?'連携済み':(saved_connection()?'個別更新未設定':'未接続');
        echo '<span class="wc-state'.($ready?' is-ok':'').'">キャッシュ接続: '.esc_html($conn).'</span>';
    }
    if ($local && array_intersect(['draft','purge','monitor'],$ops)) {
        $auto=$ready && $c['enabled']?(($c['automatic']??true)?'おまかせ':'指定のみ'):'停止中';
        echo '<span class="wc-state'.($ready && $c['enabled']?' is-ok':'').'">自動更新: '.esc_html($auto).'</span>';
    }
    if ($local && security_allowed()) {
        $sec_live=function_exists(__NAMESPACE__.'\\security_read_status') && !empty(security_read_status()['connected']);
        echo '<span class="wc-state is-muted">'.esc_html($sec_live?'セキュリティ: 読取診断（書込不可）':'セキュリティ: 診断ドライラン').'</span>';
    }
    echo '</div></div><nav aria-label="操作メニュー">';
    foreach ($tabs as $slug=>$title) echo '<a href="#wc-'.esc_attr($id.'-'.$slug).'">'.esc_html($title).'</a>';
    echo '</nav>';
}
function workspace_home_summary($id) {
    $ready=$id==='local' && cache_ready();
    $c=config();
    echo '<div class="wc-stats">';
    if (permitted($id,'draft')) {
        metric('自動更新',$ready && $c['enabled']?(($c['automatic']??true)?'おまかせ':'指定のみ'):'停止中');
    }
    if (permitted($id,'monitor') || permitted($id,'purge')) {
        global $wpdb;
        $counts=$wpdb->get_row("SELECT SUM(attempts<5) waiting, SUM(attempts>=5) failed FROM {$wpdb->prefix}wpctl_jobs");
        metric('待機中',(int)$counts->waiting.' 件');
        metric('失敗',(int)$counts->failed.' 件');
    }
    echo '</div>';
    if (!$ready) {
        echo '<div class="wc-guide"><h3>キャッシュ更新を始めるには</h3><p>「接続・システム」で Nginx UI を登録します。個別削除が使えない場合は期限切れまで古い内容が残ります。</p>';
        if (permitted($id,'connect')) echo '<a class="button button-secondary" href="#wc-'.esc_attr($id).'-system">接続設定を開く</a> ';
        echo '<a href="https://github.com/kamihicouki/wp-nginxui-assist/blob/main/README.ja.md" target="_blank" rel="noopener noreferrer">接続手順 ↗</a></div>';
    }
    if (permitted($id,'draft') && !($c['automatic']??true)) {
        $missingTypes=array_diff(get_post_types(['public'=>true]),array_column($c['rules'],'type'),['attachment']);
        if ($missingTypes) echo '<p>自動更新の対象外です。'.esc_html(implode('、',$missingTypes)).' の更新ルールを確認してください。</p>';
    }
}
function metric($title,$value) {
    echo '<div><span>'.esc_html($title).'</span><strong>'.esc_html($value).'</strong></div>';
}
function panel($id,$slug) {
    echo '<div class="wc-panel" id="wc-'.esc_attr($id.'-'.$slug).'">';
}
function requested_path() {
    $path=wp_unslash($_GET['target'] ?? '/');
    return valid_path($path)?$path:'/';
}

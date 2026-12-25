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
    wp_enqueue_style('wpctl',$base.'assets/admin.css',[],'0.11.0');
    wp_enqueue_script('wpctl',$base.'assets/admin.js',[],'0.11.0',true);
}
add_action('admin_enqueue_scripts',__NAMESPACE__.'\\workspace_assets');

function workspace_header($id,$ops) {
    $local=$id==='local';
    $ready=$local && cache_ready();
    $c=config();
    $tabs=[];
    if ($local && array_intersect(['purge','draft','monitor'],$ops)) $tabs['home']='キャッシュ';
    if (in_array('draft',$ops,true)) $tabs['rules']='更新ルール';
    if (in_array('monitor',$ops,true)) $tabs['history']='処理履歴';
    if (array_intersect($ops,array_merge(['preview','status','open','purge_all'],array_keys(resources())))) $tabs['server']='サーバー管理';
    if (in_array('connect',$ops,true)) $tabs['link']='接続設定';
    if (in_array('permissions',$ops,true)) $tabs['access']='権限設定';
    echo '<section class="wc-site"><div class="wc-head"><h2>'.esc_html($local?wp_parse_url(home_url(),PHP_URL_HOST):$id).'</h2>';
    if ($local && array_intersect(['draft','purge','monitor'],$ops)) echo '<span class="wc-state">'.($ready?'連携先を設定済み':(saved_connection()?'接続済み・パージ未設定':'連携先が未設定')).'</span>';
    echo '</div><nav aria-label="操作メニュー">';
    foreach ($tabs as $slug=>$title) echo '<a href="#wc-'.esc_attr($id.'-'.$slug).'">'.esc_html($title).'</a>';
    echo '</nav>';
    if (!isset($tabs['home'])) return;
    panel($id,'home');
    echo '<div class="wc-stats">';
    if (permitted($id,'draft')) {
        metric('自動更新',$ready && $c['enabled']?(($c['automatic']??true)?'おまかせ':'指定のみ'):'停止中');
        metric('更新ルール',count($c['rules']).' 件');
        metric('事前生成の除外',count($c['policy']['exclude']).' 件');
    }
    if (permitted($id,'monitor') || permitted($id,'purge')) {
        global $wpdb;
        $counts=$wpdb->get_row("SELECT SUM(attempts<5) waiting, SUM(attempts>=5) failed FROM {$wpdb->prefix}wpctl_jobs");
        metric('待機中',(int)$counts->waiting.' 件');
        metric('失敗',(int)$counts->failed.' 件');
    }
    echo '</div>';
    if (!$ready) echo '<div class="wc-guide"><h3>キャッシュ更新を始めるには</h3><p>「接続設定」で Nginx UI を登録します。個別削除が使えない場合は期限切れまで古い内容が残ります。</p><a href="https://github.com/kamihicouki/wp-nginxui-assist/blob/main/README.ja.md" target="_blank" rel="noopener noreferrer">接続手順を開く ↗</a></div>';
    if (permitted($id,'draft')) {
        if (!($c['automatic']??true)) {
            $missingTypes=array_diff(get_post_types(['public'=>true]),array_column($c['rules'],'type'),['attachment']);
            if ($missingTypes) echo '<p>自動更新の対象外です。'.esc_html(implode('、',$missingTypes)).' の更新ルールを確認してください。</p>';
        }
        echo '<p>REST API と管理画面の保存を監視します。保存後の処理状況は更新履歴で確認できます。</p>';
        echo '<h3>投稿を保存すると、どこが更新されますか？</h3><p>投稿 ID を指定すると、対象ページと処理内容を確認できます。試算ではキャッシュを変更しません。</p>';
        form($id,'test');
        echo '<label>投稿 ID <input type="number" name="post_id" min="1" required></label> <label>操作 <select name="event">';
        foreach(events() as $event) echo '<option value="'.esc_attr($event).'">'.esc_html(event_label($event)).'</option>';
        echo '</select></label> ';
        button('対象を試算');
    }
    if (!permitted($id,'purge')) echo '</div>';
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

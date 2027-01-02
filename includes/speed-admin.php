<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function speed_allowed() {
    return current_user_can('manage_options') && permitted('local','purge');
}

function speed_deploy($id) {
    ensure(speed_allowed() && wp_is_uuid($id,4));
    $scope=speed_config()['deploy'];
    ensure($scope!=='off');
    $state=crawl_control(['command'=>'start','scope'=>$scope,'mode'=>'force','request_id'=>$id]);
    if ($state['state']==='running') {
        schedule(time());
        ensure(wp_next_scheduled('wpctl_tick'));
    }
    return $state;
}

add_action('wpctl_deployed',__NAMESPACE__.'\\speed_deploy');
if (defined('WP_CLI') && WP_CLI) {
    \WP_CLI::add_command('wpctl deployed',function($args){
        try {
            $s=speed_deploy($args[0]??'');
            \WP_CLI::success('巡回 '.$s['run']);
        } catch (\Throwable $e) {
            \WP_CLI::error('権限、デプロイ設定、UUID、実行中の巡回を確認してください。');
        }
    });
}

function speed_retry($id,$run,$generation=null) {
    global $wpdb;
    ensure($id==='all' || preg_match('/^[a-f0-9]{64}$/D',$id));
    $table=$wpdb->prefix.'wpctl_jobs';
    if (!$run) {
        if ($id!=='all') ensure(is_string($generation) && wp_is_uuid($generation,4));
        $where=$id==='all'?'':$wpdb->prepare(' AND id=%s AND generation=%s',$id,$generation);
        ensure($wpdb->query("UPDATE $table SET attempts=0,due=UNIX_TIMESTAMP() WHERE attempts>=5$where"));
    } else {
        $lock='wpctl_'.md5(DB_NAME.$table);
        $ctl='assist_ctl_'.md5(DB_NAME.crawl_table());
        ensure($wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$lock)));
        try {
            ensure($wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$ctl)));
            try {
                $s=crawl_state();
                ensure(($s['run']??'')===$run && in_array($s['state'],['running','done'],true));
                $where=$id==='all'?'':$wpdb->prepare(' AND digest=%s',$id);
                $key='wpctl_scan_'.$run;
                $scan=get_option($key,[]);
                unset($scan['finished'],$scan['errors'],$scan['after']);
                // 中断時にも失敗行が残り、同じ操作を再試行できる順序で巡回を開く。
                update_option($key,$scan,false);
                ensure(get_option($key,[])===$scan);
                schedule(time());
                ensure(wp_next_scheduled('wpctl_tick'));
                ensure($wpdb->query($wpdb->prepare("UPDATE ".crawl_table()." SET result='waiting',attempts=0,due=0 WHERE run=%s AND result='failed'".$where,$run)));
            } finally { $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$ctl)); }
        } finally { $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$lock)); }
    }
    schedule(time());
}

function speed_diagnose($path) {
    ensure(crawl_safe($path) && home_url()==='https://'.site_domain() && !generation_active());
    $out=[];
    foreach (['gzip','identity'] as $enc) {
        $r=speed_http([speed_request($path,$enc)])[0];
        $state=$r['cache']??'';
        $out[]=$enc.' '.($r['code']??'通信エラー').' '.(in_array($state,['HIT','STALE','MISS','EXPIRED','UPDATING','BYPASS'],true)?$state:'―');
    }
    return implode(' ／ ',$out);
}

add_action('admin_post_wpctl_speed',function(){
    if (!speed_allowed()) wp_die('Forbidden','',['response'=>403]);
    check_admin_referer('wpctl_speed');
    $in=wp_unslash($_POST);
    $msg='変更を反映しました。';
    try {
        switch ($in['op']??'') {
            case 'save':
                $s=speed_settings($in);
                update_option('wpctl_speed',$s,false);
                if (!$s['alerts']) wp_clear_scheduled_hook('wpctl_speed_watch');
                elseif (!wp_next_scheduled('wpctl_speed_watch')) ensure(wp_schedule_event(time()+300,'wpctl_five_minutes','wpctl_speed_watch'));
                break;
            case 'pause': update_option('wpctl_speed_pause',1,false); break;
            case 'resume': delete_option('wpctl_speed_pause'); schedule(time()); break;
            case 'boost': update_option('wpctl_boost',time()+HOUR_IN_SECONDS,false); schedule(time()); break;
            case 'normal': delete_option('wpctl_boost'); break;
            case 'retry':
                $parts=explode(':',$in['digest'],2);
                speed_retry($parts[0],$in['run']??'',$parts[1]??null);
                break;
            case 'probe': $msg=speed_diagnose($in['path']); break;
            default: ensure(false);
        }
    } catch (\Throwable $e) { $msg='操作できませんでした。入力、権限、処理中のジョブを確認してください。'; }
    set_transient('wpctl_speed_notice_'.get_current_user_id(),$msg,60);
    wp_safe_redirect(admin_url('admin.php?page=wpctl#wc-local-home'));exit;
});

add_action('wp_ajax_wpctl_progress',function(){
    check_ajax_referer('wpctl_progress');
    if (!speed_allowed()) wp_send_json_error(null,403);
    wp_send_json_success(speed_progress());
});

function speed_form($op) {
    echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
    wp_nonce_field('wpctl_speed');
    echo '<input type="hidden" name="action" value="wpctl_speed"><input type="hidden" name="op" value="'.esc_attr($op).'">';
}

function speed_failures($run='') {
    global $wpdb;
    $rows=$run?$wpdb->get_results($wpdb->prepare("SELECT digest id,path FROM ".crawl_table()." WHERE run=%s AND result='failed' LIMIT 50",$run)):
        $wpdb->get_results("SELECT id,path,generation FROM {$wpdb->prefix}wpctl_jobs WHERE attempts>=5 LIMIT 50");
    if (!$rows) return;
    echo '<details><summary>'.($run?'巡回':'通常更新').'の失敗（最大50件表示）</summary>';
    $results=get_option('wpctl_results',[]);
    speed_form('retry');
    echo '<input type="hidden" name="run" value="'.esc_attr($run).'"><button class="button" name="digest" value="all">失敗した全件を再試行</button>';
    foreach ($rows as $row) {
        $reason=$run?get_option('wpctl_crawl_reasons',[])[$run][$row->id]??'再試行上限':($results[$row->generation]['status']??'再試行上限');
        echo '<p><button class="button" name="digest" value="'.esc_attr($row->id.($run?'':':'.$row->generation)).'">再試行</button> '.esc_html($row->path.' ／ '.$reason).'</p>';
    }
    echo '</form></details>';
}

function speed_probe_panel() {
    if (!speed_allowed() || generation_active() || home_url()!=='https://'.site_domain()) return;
    echo '<h4>キャッシュ診断（圧縮あり・なし）</h4>';
    speed_form('probe');
    echo '<label>確認パス <input name="path" required placeholder="/"></label> ';
    button('圧縮あり・なしを確認');
}

function speed_panel() {
    if (!speed_allowed()) return;
    $s=speed_config();
    $pause=get_option('wpctl_speed_pause');
    $boost=get_option('wpctl_boost',0)>time();
    $key='wpctl_speed_notice_'.get_current_user_id();
    echo '<div class="wc-card">';
    if ($msg=get_transient($key)) { echo '<p role="status">'.esc_html($msg).'</p>';delete_transient($key); }
    echo '<h3>生成速度と進捗 <span class="wc-state'.($pause?' is-muted':($boost?' is-ok':'')).'">'.($pause?'一時停止中':($boost?'集中生成中':'通常運転')).'</span></h3>';
    $progress=speed_progress();
    $primary_keys=['残りURL','巡回待ち','失敗','推定残り分'];
    $detail_items=array_diff_key($progress,array_flip($primary_keys));
    echo '<div id="wpctl-progress" data-nonce="'.esc_attr(wp_create_nonce('wpctl_progress')).'">';
    echo '<div class="wc-stats">';
    foreach ($primary_keys as $key) {
        if (!array_key_exists($key,$progress)) continue;
        echo '<div><span>'.esc_html($key).'</span><strong data-counter="'.esc_attr($key).'">'.esc_html($progress[$key]).'</strong></div>';
    }
    echo '</div>';
    // 詳細指標も同じコンテナ内に保持し、進捗ポーリングの全 counter 更新と直後 status の隣接関係を維持する。
    if ($detail_items) {
        echo '<details class="wc-fold wc-sub-fold"><summary>詳細指標を表示（'.count($detail_items).'項目）</summary><div class="wc-stats">';
        foreach ($detail_items as $key=>$value) {
            echo '<div><span>'.esc_html($key).'</span><strong data-counter="'.esc_attr($key).'">'.esc_html($value).'</strong></div>';
        }
        echo '</div></details>';
    }
    echo '</div><p role="status" hidden>進捗を取得できません。次回自動で再試行します。</p>';
    echo '<div class="wc-inline-actions">';
    foreach ([$pause?'resume':'pause'=>$pause?'再開':'一時停止',$boost?'normal':'boost'=>$boost?'集中生成を終了':'集中生成（最大1時間）'] as $op=>$label) {
        speed_form($op);button($label);
    }
    echo '</div>';
    echo '<details class="wc-fold"><summary>速度・優先順位・デプロイ設定</summary><div class="wc-fold-body">';
    echo '<p>公開 HTTPS の再生成で並列処理します。遅延やエラーで自動減速し、連続時は60秒休止します。</p>';
    speed_form('save');
    $modes=['eco'=>'省負荷 1並列・12件/分','normal'=>'標準 2並列・60件/分','fast'=>'高速 4並列・120件/分','custom'=>'詳細設定'];
    foreach (['mode'=>'通常','night'=>'指定時間帯','deploy'=>'デプロイ後の生成'] as $key=>$label) {
        $choices=$key==='deploy'?['off'=>'無効','popular'=>'人気ページ','all'=>'全ページ']:['legacy'=>$key==='mode'?'従来どおり':'通常設定を使用']+$modes;
        echo '<p><label>'.esc_html($label).' <select name="'.$key.'">';
        foreach ($choices as $value=>$text) echo '<option value="'.$value.'" '.selected($s[$key],$value,false).'>'.esc_html($text).'</option>';
        echo '</select></label></p>';
    }
    foreach (['from'=>'開始時（0〜23）','to'=>'終了時（0〜23）','parallel'=>'同時生成URL数（1〜6）','rate'=>'毎分の開始上限（1〜600）','slow'=>'減速する所要秒数（1〜60）'] as $key=>$label)
        echo '<p><label>'.esc_html($label).' <input type="number" required name="'.$key.'" value="'.(int)$s[$key].'"></label></p>';
    echo '<p>サイトの現地時刻を使用します。日をまたぐ指定も可能です。同時刻は無効です。</p>';
    echo '<label>優先パス（1行1件、最大50件）<br><textarea rows="4" name="priority">'.esc_textarea(implode("\n",$s['priority'])).'</textarea></label>';
    echo '<p><label><input type="checkbox" name="alerts" value="1" '.checked($s['alerts'],1,false).'> 5分超の遅延と巡回失敗も既存の通知先に送信</label></p>';
    button('生成設定を保存');
    echo '</div></details>';
    speed_failures();
    $state=crawl_state();
    if (isset($state['run'])) speed_failures($state['run']);
    echo '</div>';
}

<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function resources() { return []; }
function permitted($site,$op) {
    if ($site!=='local') return false;
    if ($op==='connect') return manage_roles() && current_user_can('install_plugins');
    if (in_array($op,['security_connect','security_refresh','security_disconnect'],true)) return $site==='local' && security_read_allowed();
    if ($op==='permissions') return manage_roles();
    if (in_array($op,['preview','apply','status','restore'],true) && !saved_connection()) return false;
    if (in_array($op,['purge','batch','retry'],true) && !cache_ready()) return false;
    if ($op==='status' && (allowed('local','config') || allowed('local','restore'))) return true;
    $caps=['draft'=>'rules','save'=>'rules','test'=>'rules','export'=>'rules','monitor'=>'monitor','status'=>'view','download'=>'config','preview'=>'config','apply'=>'config','restore'=>'restore','purge'=>'purge','traffic'=>'config','crawl'=>'purge','batch'=>'purge','retry'=>'purge'];
    return isset($caps[$op]) && allowed($site,$caps[$op]);
}

function menu() {
    $show = security_allowed() || manage_roles();
    if (!$show) {
        foreach (sites() as $id=>$cfg) {
            foreach (array_merge(['connect','permissions','monitor','status','draft','preview','purge','purge_all','open'],array_keys(resources())) as $op) {
                if (permitted($id,$op)) { $show = true; break 2; }
            }
        }
    }
    if (!$show) return;
    $hook = add_menu_page('WP Nginx UI Assist','Nginx UI Assist','read','wpctl',__NAMESPACE__.'\\screen','dashicons-admin-network');
    if ($hook) add_action('load-'.$hook, __NAMESPACE__.'\\security_authorize_open');
}

function form($site,$op) {
    echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
    foreach (['action'=>'wpctl','site'=>$site,'op'=>$op] as $k=>$v)
        echo '<input type="hidden" name="'.$k.'" value="'.esc_attr($v).'">';
    wp_nonce_field('wpctl_'.$site.'_'.$op);
}
function button($label) {
    submit_button($label,in_array($label,['対象を試算','このページを更新','ルール変更を確認','ルールを保存'],true)?'primary':'secondary','submit',false);
    echo '</form>';
}

function screen() {
    global $wpdb;
    echo '<div class="wrap wpctl"><h1>WP Nginx UI Assist</h1>';
    alert_panel();
    $msg = get_transient('wpctl_result_'.get_current_user_id());
    if ($msg) {
        delete_transient('wpctl_result_'.get_current_user_id());
        if (permitted($msg[0],$msg[1])) operation_result($msg[0],$msg[1],$msg[2]);
    }
    foreach (sites() as $id=>$cfg) {
        $local = $id === 'local';
        $ops = array_filter(array_merge(['connect','permissions','monitor','status','preview','open','draft','purge','purge_all'],array_keys(resources())),function($op) use ($id){return permitted($id,$op);});
        $has_sec = $local && security_allowed();
        $has_sys = (bool)array_intersect($ops,array_merge(['connect','permissions','preview','status','open','purge_all'],array_keys(resources()))) || manage_roles() || $has_sec;
        if (!$ops && !$has_sec && !$has_sys) continue;
        workspace_header($id,$ops);
        if ($local && array_intersect(['purge','draft','monitor'],$ops)) {
            panel($id,'home');
            workspace_home_summary($id);
            if (permitted($id,'purge')) {
                if (generation_active()) {
                    echo '<div class="wc-card">';
                    if (background_active()) echo '<p>Basic 認証を維持したまま、サーバーが公開ページを事前生成します。処理中に画面を閉じても構いません。</p>';
                    else echo '<p>Basic 認証を維持しています。更新すると古いページはすぐに無効になります。事前生成は権限のある管理画面を開いている間に、このブラウザで実行します。</p>';
                    form($id,'retry');
                    echo '<input type="hidden" name="tick" value="1">';
                    button('待機中の処理を実行');
                    echo '</div>';
                }
                echo '<div class="wc-card"><h3>ページを更新</h3><p>このサイトのパスを指定してキャッシュを削除します。</p>';
                form($id,'purge');
                echo '<label>パス <input type="text" name="path" required value="'.esc_attr(requested_path()).'"></label> <label><input type="checkbox" name="warm"> 削除後に再生成</label> ';
                button('このページを更新');
                echo '</div>';
                speed_panel();
                crawl_panel();
                $show_batch = true;
                $show_views = current_user_can('manage_options') && permitted('local','apply');
                $show_probe = speed_allowed() && !generation_active() && home_url()==='https://'.site_domain();
                if ($show_batch || $show_views || $show_probe) {
                    echo '<details class="wc-fold"><summary>詳細ツール（一括再生成・再試行・アクセス上位・診断）</summary><div class="wc-fold-body">';
                    if ($show_batch) {
                        echo '<h4>一括再生成・再試行</h4>';
                        if (config()['warm']) {
                            form($id,'batch');
                            echo '<label><input type="checkbox" required name="confirm"> 全公開投稿をルールに従って更新する</label> ';
                            button('一括再生成');
                        }
                        if (get_option('wpctl_queue_error')) echo '<p>キューへの書き込み失敗を検出しました。</p>';
                        $table = $wpdb->prefix.'wpctl_jobs';
                        echo '<p>待機 '.(int)$wpdb->get_var("SELECT COUNT(*) FROM $table WHERE attempts < 5").' ／ 失敗 '.(int)$wpdb->get_var("SELECT COUNT(*) FROM $table WHERE attempts >= 5").'</p>';
                        form($id,'retry'); button('失敗分を再試行');
                    }
                    if ($show_views) crawl_views_panel();
                    if ($show_probe) speed_probe_panel();
                    echo '</div></details>';
                }
            }
            if (permitted($id,'monitor')) {
                echo '<details class="wc-fold" id="wc-'.esc_attr($id).'-history-fold"><summary>処理キュー・更新履歴</summary><div class="wc-fold-body">';
                monitor();
                echo '</div></details>';
            }
            echo '</div>';
        }
        if ($has_sec) security_panel($id);
        if (permitted($id,'draft')) {
            panel($id,'rules');
            echo '<h3>更新ルール</h3><p>投稿の変更をトップページや関連ページへ反映する条件を設定します。</p>';
            if (!cache_ready()) echo '<p>接続前のためルールの編集・試算のみ利用できます。自動更新は停止中です。</p>';

            $draft = get_transient('wpctl_draft_'.get_current_user_id());
            if ($draft) {
                rule_review($draft['old'],$draft['config']);
                form($id,'save');
                echo '<input type="hidden" name="key" value="'.esc_attr($draft['key']).'">';
                button('ルールを保存');
            }
            editor($id);
            rule_test_panel($id);
            echo '<details class="wc-fold"><summary>設定の移行・JSON 編集</summary><div class="wc-fold-body">';
            form($id,'export'); button('JSON をエクスポート');
            form($id,'draft');
            echo '<textarea class="large-text code" rows="16" name="config">'.esc_textarea(pretty(config())).'</textarea>';
            button('編集・インポート内容を確認');
            echo '</div></details>';
            echo '</div>';
        }
        if ($has_sys) {
            panel($id,'system');
            if (permitted($id,'connect')) connection_panel();
            if ($local && security_allowed()) security_connection_panel();
            if (permitted($id,'status')) direct_panel($cfg);
            if (manage_roles()) alert_settings_panel();
            if (permitted($id,'permissions')) permissions_panel($id);
            echo '</div>';
        }
        echo '</section>';
    }
    echo '</div>';
}

function pretty($data) {
    return wp_json_encode($data, JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE);
}

function execute($site,$op,$data) {
    global $wpdb;
    $uid = get_current_user_id();
    $draft_key = 'wpctl_draft_'.$uid;
    switch ($op) {
        case 'connect': return connect_site($data);
        case 'security_connect': case 'security_refresh': case 'security_disconnect':
            return security_connect_action($op,$data);
        case 'permissions': return save_permissions($site,$data);
        case 'export':
            nocache_headers();
            header('Content-Type: application/json');
            header('Content-Disposition: attachment; filename="wp-nginxui-assist.json"');
            echo pretty(config());
            exit;
        case 'draft':
            if (isset($data['editor'])) { ensure(isset($data['editor_complete'])); $data['config'] = pretty(from_editor($data)); }
            ensure(strlen($data['config']) <= 65536);
            $config = parse_config(json_decode($data['config'],true));
            delete_transient($draft_key);
            if ($config['enabled'] && !cache_ready() && !config()['enabled']) return '個別削除の動作を先に確認してください。';
            if ($missing = missing($config)) return ['不足している依存項目'=>$missing];
            set_transient($draft_key,['key'=>wp_generate_uuid4(),'config'=>$config,'old'=>config()],600);
            return '内容を確認して保存してください。';
        case 'save':
            $draft = get_transient($draft_key);
            ensure($draft && $draft['key'] === $data['key'] && $draft['old'] === config() && !missing($draft['config']));
            update_option('wpctl_config',$draft['config'],false);
            ensure(config() === $draft['config']);
            delete_transient($draft_key);
            return count(config()['rules']).' 件のルールを保存しました。事前生成のタイムアウトは '.warm_timeout(config()).' 秒です。'.(config()['enabled']?'次の投稿更新から適用します。':'自動更新は停止中です。').' Nginx の設定は変更していません。';
        case 'test':
            ensure(current_user_can('read_post',(int)$data['post_id']));
            return inspect_post((int)$data['post_id'],$data['event']);
        case 'traffic': return crawl_save_views($data+['adaptive'=>false]);
        case 'crawl': return crawl_control(['request_id'=>wp_generate_uuid4()]+$data);
        case 'batch':
            ensure(permitted($site,'purge') && isset($data['confirm']) && config()['warm']);
            ensure(!wp_next_scheduled('wpctl_batch'));
            update_option('wpctl_batch_state',['owner'=>$uid,'after'=>0],false);
            wp_schedule_single_event(time(),'wpctl_batch');
            return '公開コンテンツの再生成を予約しました。';
        case 'retry':
            if (isset($data['tick'])) {
                tick();
                return '待機中の処理を実行しました。結果は更新履歴で確認できます。';
            }
            $wpdb->query("UPDATE {$wpdb->prefix}wpctl_jobs SET attempts=0 WHERE attempts >= 5");
            schedule(time());
            return '再試行を予約しました。';
        case 'purge':
            ensure(purge_url(trim($data['path']),isset($data['warm'])));
            return 'キャッシュ更新を予約しました。';
        case 'download': case 'status': case 'preview': case 'apply': case 'restore':
            ensure(permitted($site,$op));
            return direct_action($op,$data);
    }
    throw new \InvalidArgumentException();
}

function submit() {
    $data = wp_unslash($_POST);
    $site = sanitize_key($data['site'] ?? '');
    $op = sanitize_key($data['op'] ?? '');
    if (!permitted($site,$op)) wp_die('Forbidden','',['response'=>403]);
    check_admin_referer('wpctl_'.$site.'_'.$op);
    try {
        $result = execute($site,$op,$data);
    } catch (\Throwable $e) {
        if (in_array($op,['security_connect','security_refresh','security_disconnect'],true)) {
            $result = 'セキュリティ読取接続を確認できません。開発環境ガード条件、Nginx UI の HTTPS URL、読取専用トークン（キャッシュ用との重複不可）、レート制限を確認してください。';
        } else {
            $result = $op==='connect' ? '接続を確認できません。ドメイン、Nginx UI の URL、トークン、待機処理、自動更新の状態を確認してください。' : '入力、接続、権限、最新状態を確認してください。反映結果が不明な場合は状態確認を行ってください。';
            if ($op==='connect' && isset($data['verify_pages'])) {
                $result='公開ページの更新を確認できません。HTTPS の公開サイトで「URL ごとに更新する」を反映し、ログイン不要でキャッシュできるページを指定してください。';
            }
        }
    }
    set_transient('wpctl_result_'.get_current_user_id(),[$site,$op,is_string($result) ? $result : pretty($result)],120);
    $tab=['connect'=>'system','security_connect'=>'system','security_refresh'=>'system','security_disconnect'=>'system','draft'=>'rules','save'=>'rules','permissions'=>'system','test'=>'rules','purge'=>'home','retry'=>'home','traffic'=>'home','crawl'=>'home','batch'=>'home','download'=>'system','status'=>'system','preview'=>'system','apply'=>'system','restore'=>'system'][$op] ?? 'system';
    wp_safe_redirect(add_query_arg('section',$site.'-'.$tab,admin_url('admin.php?page=wpctl')));
    exit;
}

function from_editor($data) {
    $c=config();
    if (isset($data['mode_present'])) $c['automatic']=isset($data['automatic']);
    $c['enabled']=isset($data['enabled']);
    $c['warm']=isset($data['warm']);
    if (array_key_exists('warm_timeout',$data)) {
        ensure(is_string($data['warm_timeout']) && preg_match('/^[0-9]{1,2}$/D',$data['warm_timeout']));
        $c['warm_timeout']=(int)$data['warm_timeout'];
        warm_timeout($c);
    }
    if (isset($data['exclude'])) {
        $paths = preg_split('/\s+/',trim($data['exclude']),-1,PREG_SPLIT_NO_EMPTY);
        $c['policy']['exclude'] = array_values(array_unique($paths));
    }
    $c_original=$c;
    $c['rules']=[];
    foreach ($data['rule'] as $index=>$r) {
        if (isset($r['remove'])) continue;
        if (trim($r['type'])==='') { ensure($index===array_key_last($data['rule']) && $index===count($c_original['rules'])); continue; }
        ensure(ctype_digit($r['priority']));
        $r['priority']=(int)$r['priority'];
        $r['targets']=array_merge($r['selected'] ?? [],array_filter(array_map('trim',explode(',',$r['targets'])),'strlen'));
        $c['rules'][]=$r;
    }
    foreach (['post','page'] as $type) {
        if (!empty($data['template_'.$type]) && !in_array($type,array_column($c['rules'],'type'),true))
            $c['rules'][]=['type'=>$type,'event'=>'post','targets'=>['self'],'priority'=>80,'action'=>'now'];
    }
    return $c;
}

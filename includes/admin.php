<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function resources() {
    return ['sites'=>'サイト','certificates'=>'証明書','logs'=>'ログ一覧','log_report'=>'ログ集計','upstreams'=>'上流サーバー','nodes'=>'ノード',
        'renewal'=>'証明書の自動更新','upstream_preview'=>'上流設定を検証'];
}

function permitted($site, $op) {
    if (!isset(sites()[$site]) || !preg_match('/^[a-z0-9_]+$/D',$site)) return false;
    if (in_array($op,['purge','retry','batch'],true) && !cache_ready()) return false;
    if ($op === 'connect') return $site==='local' && !defined('WPCTL_SITES') && manage_roles() && current_user_can('install_plugins');
    if ($op === 'permissions') return manage_roles();
    if ($op === 'monitor') return $site === 'local' && allowed($site,'monitor');
    if (isset(resources()[$op])) return !empty(sites()[$site]['keys'][$op]) && allowed($site,$op);
    if (in_array($op,['draft','save','test','export','purge','batch','retry'],true) && $site !== 'local') return false;
    if (in_array($op,['status','preview','apply','purge','purge_all'],true) && empty(sites()[$site]['keys'][$op])) return false;
    if ($op === 'open' && !empty(sites()[$site]['domain'])) return false;
    if ($op === 'open' && empty(sites()[$site]['links']) && empty(sites()[$site]['ui'])) return false;
    $caps = ['draft'=>'rules','save'=>'rules','test'=>'rules','export'=>'rules','status'=>'view',
        'preview'=>'config','apply'=>'config','purge'=>'purge','batch'=>'purge','retry'=>'purge',
        'purge_all'=>'purge_all','open'=>'open'];
    return isset($caps[$op]) && allowed($site,$caps[$op]);
}

function menu() {
    foreach (sites() as $id=>$cfg) {
        foreach (array_merge(['connect','permissions','monitor','status','draft','preview','purge','purge_all','open'],array_keys(resources())) as $op) {
            if (permitted($id,$op)) {
                add_menu_page('Nginx UI','Nginx UI','read','wpctl',__NAMESPACE__.'\\screen','dashicons-admin-network');
                return;
            }
        }
    }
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
    echo '<div class="wrap wpctl"><h1>Nginx UI <span style="color:#526072">／ キャッシュ管理</span></h1>';
    $msg = get_transient('wpctl_result_'.get_current_user_id());
    if ($msg) {
        delete_transient('wpctl_result_'.get_current_user_id());
        if (permitted($msg[0],$msg[1])) operation_result($msg[0],$msg[1],$msg[2]);
    }
    foreach (sites() as $id=>$cfg) {
        $ops = array_filter(array_merge(['connect','permissions','monitor','status','preview','open','draft','purge','purge_all'],array_keys(resources())),function($op) use ($id){return permitted($id,$op);});
        if (!$ops) continue;
        workspace_header($id,$ops);
        if (permitted($id,'purge')) {
            echo '<h3>ページを更新</h3><p>このサイトのパスを指定します。次の処理で古いキャッシュを削除します。</p>';
            form($id,'purge');
            echo '<label>パス <input type="text" name="path" required value="'.esc_attr(requested_path()).'"></label> <label><input type="checkbox" name="warm">削除後に再生成</label> ';
            button('このページを更新');
            echo '<details><summary>一括再生成・再試行</summary>';
            if (config()['warm']) {
                form($id,'batch');
                echo '<label><input type="checkbox" required name="confirm"> 全公開投稿をルールに従って更新する</label> ';
                button('一括再生成');
            }
            if (get_option('wpctl_queue_error')) echo '<p>キューへの書き込み失敗を検出しました。</p>';
            $table = $wpdb->prefix.'wpctl_jobs';
            echo '<p>待機 '.(int)$wpdb->get_var("SELECT COUNT(*) FROM $table WHERE attempts < 5").' ／ 失敗 '.(int)$wpdb->get_var("SELECT COUNT(*) FROM $table WHERE attempts >= 5").'</p>';
            form($id,'retry'); button('失敗分を再試行');
            echo '</details></div>';
        }
        if (permitted($id,'draft')) {
            panel($id,'rules');
            echo '<h3>更新ルール</h3><p>投稿の変更をトップページや関連ページにも反映できます。</p>';
            if (!cache_ready()) echo '<p>接続前のためルールの編集・試算のみ利用できます。自動更新は停止中です。</p>';

            $draft = get_transient('wpctl_draft_'.get_current_user_id());
            if ($draft) {
                rule_review($draft['old'],$draft['config']);
                form($id,'save');
                echo '<input type="hidden" name="key" value="'.esc_attr($draft['key']).'">';
                button('ルールを保存');
            }
            editor($id);
            echo '<details><summary>設定の移行・JSON 編集</summary>';
            form($id,'export'); button('JSON をエクスポート');
            form($id,'draft');
            echo '<textarea class="large-text code" rows="16" name="config">'.esc_textarea(pretty(config())).'</textarea>';
            button('編集・インポート内容を確認');
            echo '</details>';
            echo '</div>';
        }
        if (permitted($id,'monitor')) { panel($id,'history'); monitor(); echo '</div>'; }
        if (array_intersect($ops,array_merge(['open','preview','status','purge_all'],array_keys(resources())))) {
            panel($id,'server');
            if (!empty($cfg['domain'])) echo '<h3>'.esc_html($cfg['domain']).' のキャッシュ設定</h3><p>変更先は <code>'.esc_html($cfg['path']).'</code> のみです。反映時に Nginx 全体が再読み込みされます。</p>';
            else echo '<h3>サーバー管理</h3><p>一覧には同じサーバーの他サイトの情報も含まれます。設定反映時には Nginx 全体を再読み込みします。</p>';
            if (permitted($id,'open')) {
                $links=$cfg['links'] ?? [];
                if (!empty($cfg['ui'])) {
                    foreach (['証明書の発行・配備'=>'certificates/list','ログ管理'=>'nginx_log/list',
                              '上流グループの保存'=>'upstream/list','ノードの登録・編集'=>'nodes'] as $name=>$route) {
                        $links[$name]=rtrim($cfg['ui'],'/').'/#/'.$route;
                    }
                }
                foreach ($links as $label=>$url) {
                    if (wp_parse_url($url,PHP_URL_SCHEME)==='https')
                        echo '<p><a href="'.esc_url($url).'" target="_blank" rel="noopener noreferrer">'.esc_html($label).' ↗</a></p>';
                }
            }
            foreach (resources() as $op=>$label) {
                if (!permitted($id,$op)) continue;
                form($id,$op);
                if ($op==='renewal') {
                    echo '<p>証明書 ID <input type="number" name="item" min="1" required> <select name="enabled"><option value="1">自動更新を有効化</option><option value="0">自動更新を停止</option></select> <label><input name="confirm" type="checkbox" required> 対象と変更を確認済み</label></p>';
                    button('証明書の自動更新を変更');
                    continue;
                }
                if ($op==='upstream_preview') {
                    echo '<p>上流グループ <input name="item" required placeholder="backend"> <select name="method">';
                    foreach (['round_robin','least_conn','ip_hash','random'] as $method) echo '<option>'.$method.'</option>';
                    echo '</select> <textarea name="servers" required placeholder="ホスト:ポートを1行ずつ"></textarea></p>';
                    button('上流設定を検証（保存なし）');
                    continue;
                }
                $min=$op==='log_report'?0:1;
                echo '<p><strong>'.esc_html($label).'</strong>　ページ <input name="page" type="number" value="'.$min.'" min="'.$min.'" max="10000" class="small-text"> ';
                if ($op==='log_report') echo '（0 は最新の128 KiB）<select name="kind"><option value="access">メソッド・HTTP状態別</option><option value="error">エラー重要度別</option></select> ';
                if (in_array($op,['certificates','nodes','upstreams'],true)) {
                    $hint=$op==='upstreams'?'管理対象名':'ID';
                    echo '<input type="text" name="item" placeholder="詳細は'.$hint.'を指定"> ';
                }
                echo '</p>';
                button($label.'を取得');
            }
            if (permitted($id,'status')) {
                form($id,'status'); button('接続・設定状態を確認');
            }
            if (permitted($id,'preview')) {
                $p = config()['policy'];
                if (!empty($cfg['domain'])) {
                    $p['mode']=$cfg['mode'];
                    if (!empty($cfg['minutes'])) $p['minutes']=$cfg['minutes'];
                    if (empty($cfg['keys']['purge'])) echo '<p>個別削除は未接続です。保存期間の設定だけではキャッシュは有効になりません。</p>';
                }
                echo '<h3>キャッシュ設定</h3>';
                form($id,'preview');
                echo '<select name="mode">';
                foreach (!empty($cfg['domain'])?[$cfg['mode']]:['proxy','fastcgi'] as $mode) echo '<option '.selected($mode,$p['mode'],false).'>'.$mode.'</option>';
                echo '</select> <input type="number" name="minutes" min="1" max="1440" value="'.(int)$p['minutes'].'"> 分　除外パス（1行ずつ）<br><textarea name="exclude">'.esc_textarea(implode("\n",$p['exclude'])).'</textarea> ';
                button('変更前と変更後を確認');
                $draft = get_transient('wpctl_preview_'.$id.'_'.get_current_user_id());
                if ($draft) {
                    echo '<pre>'.esc_html($draft['diff']).'</pre>';
                    form($id,'apply');
                    echo '<input type="hidden" name="key" value="'.esc_attr($draft['key']).'">';
                    button('この変更を検証して反映');
                }
            }
            if (permitted($id,'purge_all')) {
                echo '<details class="wc-danger"><summary>サイト全体のキャッシュ削除</summary>';
                form($id,'purge_all');
                echo '<label><input type="checkbox" name="confirm" required> このサイトの全キャッシュを削除する</label> ';
                button('全削除'); echo '</details>';
            }
            echo '</div>';
        }
        if (permitted($id,'connect')) connection_panel();
        if (permitted($id,'permissions')) { panel($id,'access'); permissions_panel($id); echo '</div>'; }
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
    $preview_key = 'wpctl_preview_'.$site.'_'.$uid;
    if (isset(resources()[$op])) {
        $payload=['page'=>(int)($data['page'] ?? 1),'item'=>trim($data['item'] ?? '')];
        if ($op==='log_report') $payload['kind']=$data['kind'];
        if ($op==='renewal') {
            ensure(isset($data['confirm']) && in_array($data['enabled'],['0','1'],true));
            $payload['enabled']=$data['enabled']==='1';
        }
        if ($op==='upstream_preview') {
            $payload['method']=$data['method'];
            $payload['servers']=preg_split('/\\s+/',trim($data['servers']),-1,PREG_SPLIT_NO_EMPTY);
        }
        return call_agent($site,$op,$payload);
    }
    switch ($op) {
        case 'connect': return connect_site($data);
        case 'permissions': return save_permissions($site,$data);
        case 'export':
            nocache_headers();
            header('Content-Type: application/json');
            header('Content-Disposition: attachment; filename="wp-nginxui-ctl.json"');
            echo pretty(config());
            exit;
        case 'draft':
            if (isset($data['editor'])) { ensure(isset($data['editor_complete'])); $data['config'] = pretty(from_editor($data)); }
            ensure(strlen($data['config']) <= 65536);
            $config = parse_config(json_decode($data['config'],true));
            delete_transient($draft_key);
            if ($config['enabled'] && !cache_ready() && !config()['enabled']) return '先にキャッシュ連携先と操作鍵を設定してください。';
            if ($missing = missing($config)) return ['不足している依存項目'=>$missing];
            set_transient($draft_key,['key'=>wp_generate_uuid4(),'config'=>$config,'old'=>config()],600);
            return '内容を確認して保存してください。';
        case 'save':
            $draft = get_transient($draft_key);
            ensure($draft && $draft['key'] === $data['key'] && $draft['old'] === config() && !missing($draft['config']));
            update_option('wpctl_config',$draft['config'],false);
            ensure(config() === $draft['config']);
            delete_transient($draft_key);
            return count(config()['rules']).' 件のルールを保存しました。'.(config()['enabled']?'次の投稿更新から適用します。':'自動更新は停止中です。').' Nginx の設定は変更していません。';
        case 'test':
            ensure(current_user_can('read_post',(int)$data['post_id']));
            return plan((int)$data['post_id'],$data['event'],config());
        case 'batch':
            ensure(permitted($site,'purge') && isset($data['confirm']) && config()['warm']);
            ensure(!wp_next_scheduled('wpctl_batch'));
            update_option('wpctl_batch_state',['owner'=>$uid,'after'=>0],false);
            wp_schedule_single_event(time(),'wpctl_batch');
            return '公開コンテンツの再生成を予約しました。';
        case 'retry':
            $wpdb->query("UPDATE {$wpdb->prefix}wpctl_jobs SET attempts=0 WHERE attempts >= 5");
            schedule(time());
            return '再試行を予約しました。';
        case 'purge':
            ensure(purge_url(trim($data['path']),isset($data['warm'])));
            return 'キャッシュ更新を予約しました。';
        case 'purge_all':
            ensure(isset($data['confirm']));
            return call_agent($site,$op);
        case 'preview':
            delete_transient($preview_key);
            $p = ['mode'=>$data['mode'],'minutes'=>(int)$data['minutes'],
                'exclude'=>preg_split('/\s+/',trim($data['exclude']),-1,PREG_SPLIT_NO_EMPTY)];
            $result = call_agent($site,$op,$p);
            ensure(isset($result['revision'],$result['before'],$result['after']));
            $p['revision'] = $result['revision'];
            $p['proposed'] = hash('sha256',$result['after']);
            set_transient($preview_key,['key'=>wp_generate_uuid4(),'policy'=>$p,'link'=>hash('sha256',serialize(sites()[$site])),
                'diff'=>"変更前\n".$result['before']."\n変更後\n".$result['after']],600);
            return '対象サイトと差分を確認してください。';
        case 'apply':
            $draft = get_transient($preview_key);
            ensure($draft && $draft['key'] === $data['key'] && ($draft['link']??'')===hash('sha256',serialize(sites()[$site])));
            delete_transient($preview_key);
            $result=call_agent($site,$op,$draft['policy']);
            if (!empty(sites()[$site]['domain']) && in_array($result['status']??'',['applied','unchanged'],true)) {
                $actual=call_agent($site,'status');
                ensure(($actual['revision']??'')===$draft['policy']['proposed']);
                $cfg=sites()[$site];
                if (!defined('WPCTL_SITES') && $draft['link']===hash('sha256',serialize($cfg))) {
                    $cfg['minutes']=(int)$actual['minutes'];
                    $cfg['checked']=time();
                    store_connection($cfg);
                }
                return '設定ファイルを再取得して一致を確認しました。保存期間は '.(int)$actual['minutes'].' 分です。';
            }
            return $result;
        case 'status':
            return call_agent($site,$op);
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
        $result = $op==='connect' ? '接続を確認できません。ドメイン、設定ファイル、管理画面 URL、連携サービスの URL・鍵、未完了の処理、自動更新の状態を確認してください。' : '入力、接続、権限、最新状態を確認してください。反映結果が不明な場合は状態確認を行ってください。';
    }
    set_transient('wpctl_result_'.get_current_user_id(),[$site,$op,is_string($result) ? $result : pretty($result)],120);
    $tab=['connect'=>'link','draft'=>'rules','save'=>'rules','permissions'=>'access','test'=>'home','purge'=>'home','retry'=>'home','batch'=>'home'][$op] ?? 'server';
    wp_safe_redirect(add_query_arg('section',$site.'-'.$tab,admin_url('admin.php?page=wpctl')));
    exit;
}

function from_editor($data) {
    $c=config();
    $c['enabled']=isset($data['enabled']);
    $c['warm']=isset($data['warm']);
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
    return $c;
}

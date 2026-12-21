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
    if ($op === 'permissions') return manage_roles();
    if ($op === 'monitor') return $site === 'local' && allowed($site,'monitor');
    if (isset(resources()[$op])) return !empty(sites()[$site]['keys'][$op]) && allowed($site,$op);
    if (in_array($op,['draft','save','test','export','purge','batch','retry'],true) && $site !== 'local') return false;
    if (in_array($op,['status','preview','apply','purge','purge_all'],true) && empty(sites()[$site]['keys'][$op])) return false;
    if ($op === 'open' && empty(sites()[$site]['links']) && empty(sites()[$site]['ui'])) return false;
    $caps = ['draft'=>'rules','save'=>'rules','test'=>'rules','export'=>'rules','status'=>'view',
        'preview'=>'config','apply'=>'config','purge'=>'purge','batch'=>'purge','retry'=>'purge',
        'purge_all'=>'purge_all','open'=>'open'];
    return isset($caps[$op]) && allowed($site,$caps[$op]);
}

function menu() {
    foreach (sites() as $id=>$cfg) {
        foreach (array_merge(['permissions','monitor','status','draft','preview','purge','purge_all','open'],array_keys(resources())) as $op) {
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
        $ops = array_filter(array_merge(['permissions','monitor','status','preview','open','draft','purge','purge_all'],array_keys(resources())),function($op) use ($id){return permitted($id,$op);});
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
            echo '<h3>更新ルール</h3><p>優先度は大きい値を優先。同順位は先頭を優先。now は即時、later は5分後、purge は削除のみです。</p>';
            if (!cache_ready()) echo '<p>接続前のためルールの編集・試算のみ利用できます。自動更新は停止中です。</p>';
            editor($id);
            echo '<details><summary>設定の移行・JSON 編集</summary>';
            form($id,'export'); button('JSON をエクスポート');
            form($id,'draft');
            echo '<textarea class="large-text code" rows="16" name="config">'.esc_textarea(pretty(config())).'</textarea>';
            button('編集・インポート内容を確認');
            echo '</details>';
            $draft = get_transient('wpctl_draft_'.get_current_user_id());
            if ($draft) {
                echo '<h4>変更後のルール</h4><pre>'.esc_html(pretty($draft['config'])).'</pre>';
                form($id,'save');
                echo '<input type="hidden" name="key" value="'.esc_attr($draft['key']).'">';
                button('ルールを保存');
            }
            echo '</div>';
        }
        if (permitted($id,'monitor')) { panel($id,'history'); monitor(); echo '</div>'; }
        if (array_intersect($ops,array_merge(['open','preview','status','purge_all'],array_keys(resources())))) {
            panel($id,'server');
            echo '<h3>サーバー管理</h3><p>一覧には同じサーバーの他サイトの情報も含まれます。設定反映時には Nginx 全体を再読み込みします。</p>';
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
                echo '<h3>キャッシュ設定</h3>';
                form($id,'preview');
                echo '<select name="mode">';
                foreach (['proxy','fastcgi'] as $mode) echo '<option '.selected($mode,$p['mode'],false).'>'.$mode.'</option>';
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
        case 'permissions': return save_permissions($site,$data);
        case 'export':
            nocache_headers();
            header('Content-Type: application/json');
            header('Content-Disposition: attachment; filename="wp-nginxui-ctl.json"');
            echo pretty(config());
            exit;
        case 'draft':
            if (isset($data['editor'])) $data['config'] = pretty(from_editor($data));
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
            return '保存しました。Nginx 設定はまだ変更していません。';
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
            set_transient($preview_key,['key'=>wp_generate_uuid4(),'policy'=>$p,
                'diff'=>"変更前\n".$result['before']."\n変更後\n".$result['after']],600);
            return '対象サイトと差分を確認してください。';
        case 'apply':
            $draft = get_transient($preview_key);
            ensure($draft && $draft['key'] === $data['key']);
            delete_transient($preview_key);
            return call_agent($site,$op,$draft['policy']);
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
        $result = '入力、接続、権限、最新状態を確認してください。反映結果が不明な場合は状態確認を行ってください。';
    }
    set_transient('wpctl_result_'.get_current_user_id(),[$site,$op,is_string($result) ? $result : pretty($result)],120);
    $tab=['draft'=>'rules','save'=>'rules','permissions'=>'access','test'=>'home','purge'=>'home','retry'=>'home','batch'=>'home'][$op] ?? 'server';
    wp_safe_redirect(add_query_arg('section',$site.'-'.$tab,admin_url('admin.php?page=wpctl')));
    exit;
}

function editor($site) {
    $c = config();
    form($site,'draft');
    echo '<input type="hidden" name="editor" value="1">';
    foreach (['enabled'=>'自動削除','warm'=>'事前生成'] as $key=>$label)
        echo '<label><input type="checkbox" name="'.$key.'" '.checked(true,$c[$key],false).'>'.$label.'</label> ';
    echo '<p><label>フォームなどの除外パス（前方一致、1行ずつ）<br><textarea name="exclude" rows="5" class="large-text">'.esc_textarea(implode("\n",$c['policy']['exclude'])).'</textarea></label></p>';
    echo '<p>保存後は事前生成から除外します。Nginx には「キャッシュ設定」で差分を確認して反映してください。</p>';
    echo '<p>対象は self（詳細）、home（トップ）、parent（親）、tax:category（分類）、related:名前、/固定パス/ をカンマ区切りで指定。投稿タイプを空にすると行を削除します。</p>';
    echo '<div class="wc-scroll"><table class="widefat striped"><thead><tr><th>イベント</th><th>投稿タイプ</th><th>対象</th><th>優先度</th><th>処理</th></tr></thead><tbody>';
    $c['rules'][] = ['type'=>'','event'=>'post','targets'=>['self'],'priority'=>50,'action'=>'now'];
    foreach ($c['rules'] as $i=>$r) {
        $name='rule['.$i.']';
        echo '<tr><td><select aria-label="イベント" name="'.$name.'[event]">';
        foreach(array_unique(array_merge(events(),[$r['event']])) as $event)
            echo '<option '.selected($event,$r['event'],false).'>'.esc_html($event).'</option>';
        echo '</select></td>';
        foreach (['type'=>$r['type'],'targets'=>implode(',',$r['targets']),'priority'=>$r['priority']] as $key=>$v)
            echo '<td><input aria-label="'.esc_attr($key).'" class="widefat" name="'.$name.'['.$key.']" value="'.esc_attr($v).'"></td>';
        echo '<td><select aria-label="処理" name="'.$name.'[action]">';
        foreach (['now'=>'即時','later'=>'遅延','purge'=>'削除のみ'] as $v=>$label)
            echo '<option value="'.$v.'" '.selected($v,$r['action'],false).'>'.$label.'</option>';
        echo '</select></td></tr>';
    }
    echo '</tbody></table></div>';
    button('ルール変更を確認');
}

function from_editor($data) {
    $c=config();
    $c['enabled']=isset($data['enabled']);
    $c['warm']=isset($data['warm']);
    if (isset($data['exclude'])) {
        $paths = preg_split('/\s+/',trim($data['exclude']),-1,PREG_SPLIT_NO_EMPTY);
        $c['policy']['exclude'] = array_values(array_unique($paths));
    }
    $c['rules']=[];
    foreach ($data['rule'] as $r) {
        if (trim($r['type'])==='') continue;
        ensure(ctype_digit($r['priority']));
        $r['priority']=(int)$r['priority'];
        $r['targets']=array_map('trim',explode(',',$r['targets']));
        $c['rules'][]=$r;
    }
    return $c;
}

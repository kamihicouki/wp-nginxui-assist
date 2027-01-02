<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function capabilities() {
    return [
        'view'=>'接続状態','config'=>'設定の検証・反映','rules'=>'ルール編集・移行',
        'purge'=>'個別削除・再生成・再試行','engineer'=>'原文の編集','restore'=>'直前の設定を復元','monitor'=>'更新履歴・キュー',
    ] + resources();
}

// ロールを編集できる管理者だけが委任先を変更できる。
function manage_roles() {
    return current_user_can('manage_options') && current_user_can('promote_users') && is_super_admin();
}

function role_scope($site) {
    require_once ABSPATH.'wp-admin/includes/user.php';
    $caps = capabilities();
    if ($site !== 'local') unset($caps['rules'],$caps['purge'],$caps['monitor']);
    return [get_editable_roles(),$caps];
}

function permissions_panel($site) {
    list($roles,$caps) = role_scope($site);
    echo '<details class="wc-fold"><summary>ロール別の操作権限</summary><div class="wc-fold-body"><p>設定の原文には接続情報が含まれる場合があります。信頼できる運用担当者だけに付与してください。ユーザー個別の設定は維持します。</p>';
    form($site,'permissions');
    echo '<div style="overflow:auto"><table class="widefat striped"><thead><tr><th>機能</th>';
    foreach ($roles as $role) echo '<th>'.esc_html(translate_user_role($role['name'])).'</th>';
    echo '</tr></thead><tbody>';
    foreach ($caps as $key=>$label) {
        echo '<tr><th>'.esc_html($label).'</th>';
        foreach ($roles as $slug=>$role) {
            $checked = !empty($role['capabilities']['wpctl_'.$site.'_'.$key]);
            echo '<td><input type="checkbox" aria-label="'.esc_attr($slug.' '.$label).'" name="grant['.esc_attr($slug).']['.esc_attr($key).']" value="1" '.checked($checked,true,false).'></td>';
        }
        echo '</tr>';
    }
    echo '</tbody></table></div><input type="hidden" name="complete" value="'.esc_attr(role_revision($site,$roles,$caps)).'">';
    button('このサイトの権限を保存');
    echo '</div></details>';
}

function role_revision($site,$roles,$caps) {
    $values=[];
    foreach ($roles as $slug=>$role) foreach ($caps as $key=>$label)
        $values[$slug][$key]=!empty($role['capabilities']['wpctl_'.$site.'_'.$key]);
    return hash('sha256',wp_json_encode($values));
}

function save_permissions($site,$data) {
    ensure(manage_roles() && isset(sites()[$site]));
    list($roles,$caps) = role_scope($site);
    ensure(($data['complete'] ?? '') === role_revision($site,$roles,$caps));
    foreach ($roles as $slug=>$role) {
        $target = get_role($slug);
        foreach ($caps as $key=>$label) {
            $cap = 'wpctl_'.$site.'_'.$key;
            $grant = ($data['grant'][$slug][$key] ?? '') === '1';
            if ($grant === !empty($role['capabilities'][$cap])) continue;
            if ($grant) $target->add_cap($cap);
            else $target->remove_cap($cap);
        }
    }
    return '権限を保存しました。';
}

// キュー処理は排他ロック内で実行。本文、トークン、接続先は記録しない。
function record_job($job,$status) {
    if (isset($job->generation)) {
        $results=[$job->generation=>['path'=>$job->path,'phase'=>$job->phase,'time'=>time(),'status'=>$status]]+get_option('wpctl_results',[]);
        update_option('wpctl_results',array_slice($results,0,100,true),false);
    }
    $rows = get_option('wpctl_history',[]);
    array_unshift($rows,[time(),$job->path,$job->phase,(int)$job->attempts+1,$status]);
    update_option('wpctl_history',array_slice($rows,0,100),false);
}

function monitor() {
    global $wpdb;
    $table = $wpdb->prefix.'wpctl_jobs';
    $pending = $wpdb->get_results("SELECT due,path,phase,attempts FROM $table ORDER BY attempts DESC,due LIMIT 50",ARRAY_N);
    $history = get_option('wpctl_history',[]);
    $next = wp_next_scheduled('wpctl_tick');
    echo '<h3>キャッシュ監視</h3><p>次回の実行予定 '.esc_html($next ? wp_date('Y-m-d H:i:s',$next) : 'なし').'</p>';
    foreach (['待機・失敗（最大50件）'=>$pending,'更新履歴（直近100件）'=>$history] as $title=>$items) {
        echo '<details><summary>'.esc_html($title).' '.count($items).'件</summary>';
        echo '<table class="widefat striped"><thead><tr><th>日時</th><th>パス</th><th>処理</th><th>試行数</th><th>状態</th></tr></thead><tbody>';
        foreach ($items as $row) {
            $row[0]=wp_date('Y-m-d H:i:s',(int)$row[0]);
            $row[4]=$row[4] ?? ($row[3]>=5 ? '失敗' : ($next ? '待機' : '予約なし'));
            echo '<tr><td>'.implode('</td><td>',array_map('esc_html',$row)).'</td></tr>';
        }
        echo '</tbody></table></details>';
    }
}

function operation_result($site,$op,$text) {
    $data=json_decode($text,true);
    $labels=resources()+['connect'=>'接続設定','draft'=>'変更内容の確認','save'=>'ルールの保存','test'=>'更新対象の試算','purge'=>'ページの更新','permissions'=>'権限設定','retry'=>'再試行','batch'=>'一括更新','status'=>'接続状態','preview'=>'変更内容の確認','apply'=>'設定の反映','restore'=>'設定の復元'];
    echo '<h2 role="status">'.esc_html(($site==='local'?'このサイト':$site).' ／ '.($labels[$op] ?? $op)).'</h2>';
    if ($op==='status' && !empty($data['domain']) && isset($data['path'])) {
        echo '<p>'.esc_html($data['domain']).' ／ <code>'.esc_html($data['path']).'</code></p>';
        echo '<p>'.(!empty($data['pending'])?'復旧待ちの変更があります。':'設定を取得できました。');
        if (!empty($data['minutes'])) echo ' 保存期間 '.(int)$data['minutes'].' 分。';
        echo !empty($data['purge'])?' 個別削除に対応しています。</p>':' 個別削除は未設定です。</p>';
        return;
    }
    if ($op==='test' && is_array($data)) {
        if (isset($data['targets'])) {
            echo '<p>'.($data['enabled']?'自動更新オン':'自動更新停止中').' ／ '.($data['ready']?'接続済み':'個別更新未確認').' ／ '.($data['automatic']?'おまかせ＋指定ルール':'指定ルールのみ').'</p>';
            $data=$data['targets'];
        }
        echo '<p>更新対象は '.count($data).' 件です。キャッシュは変更していません。</p>';
        if (!$data) { echo '<p>公開状態と、投稿タイプに一致するルールがあるか確認してください。</p>'; return; }
        echo '<table class="widefat striped"><thead><tr><th>ページ</th><th>優先度</th><th>処理</th></tr></thead><tbody>';
        foreach ($data as $path=>$job) {
            $action=['now'=>'削除後すぐ再生成','later'=>'削除後5分から再生成','purge'=>'削除のみ'][$job['action']] ?? '';
            echo '<tr><td>'.esc_html($path.' '.($job['reason']??'')).'</td><td>'.(int)$job['priority'].'</td><td>'.esc_html($action).'</td></tr>';
        }
        echo '</tbody></table>';
        return;
    }
    $notice=[
        'applied'=>'設定を反映しました。','unchanged'=>'設定に変更はありません。',
        'rolled_back'=>'異常を検知し旧設定に戻しました。',
        'rejected'=>'操作が拒否されました。権限、対象、Nginx UI のログを確認してください。',
        'recovery_required'=>'復旧が未完了です。追加変更を止め、サーバー側の復旧記録を確認してください。',
    ];
    $status=$data['status'] ?? '';
    if (is_string($status) && isset($notice[$status])) {
        $class=in_array($status,['applied','unchanged'],true)?'notice-success':'notice-error';
        echo '<div class="notice '.$class.'"><p>'.esc_html($notice[$status]).'</p></div>';
    }
    if (isset($data['counts'],$data['lines']) && $op==='log_report') {
        echo '<p>'.esc_html($data['kind']).' ／ '.(int)$data['lines'].' 行（ページ '.(int)$data['page'].'）</p>';
        echo '<table class="widefat striped"><thead><tr><th>分類</th><th>件数</th></tr></thead><tbody>';
        foreach ($data['counts'] as $key=>$value)
            echo '<tr><td>'.esc_html($key).'</td><td>'.(int)$value.'</td></tr>';
        echo '</tbody></table>';
    } elseif (isset($data['items']) && is_array($data['items'])) {
        echo '<p>取得件数 '.count($data['items']).' 件</p>';
        if (!$data['items']) return;
        echo '<table class="widefat striped"><thead><tr><th>ID</th><th>名前</th><th>状態</th><th>詳細</th></tr></thead><tbody>';
        foreach ($data['items'] as $row) {
            $state = $row['state'] ?? $row['index_status'] ?? $row['credential_status'] ?? $row['status'] ?? $row['method'] ?? '';
            if (isset($row['days_left'])) $state.='（残り '.(int)$row['days_left'].' 日）';
            echo '<tr><td>'.esc_html($row['id'] ?? '—').'</td><td>'.esc_html($row['name'] ?? '—').'</td><td>'.esc_html($state).'</td>';
            echo '<td><details><summary>表示</summary><pre style="white-space:pre-wrap">'.esc_html(pretty($row)).'</pre></details></td></tr>';
        }
        echo '</tbody></table>';
    } else {
        echo '<pre style="white-space:pre-wrap">'.esc_html($data['preview'] ?? $text).'</pre>';
    }
}

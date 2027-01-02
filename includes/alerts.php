<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function flag_failure($job) {
    global $wpctl_failed;
    $wpctl_failed[$job->generation]=['path'=>$job->path,'phase'=>$job->phase];
}
function deliver_alerts() {
    global $wpctl_failed;
    if (!$wpctl_failed) return;
    $events=$wpctl_failed;
    $wpctl_failed=[];
    $dest=unseal(get_option('wpctl_alerts'));
    $report=['time'=>time(),'failed'=>count($events),'email'=>'未設定','webhook'=>'未設定'];
    $body=wp_json_encode(['domain'=>site_domain(),'time'=>time(),'failures'=>$events]);
    if (!empty($dest['email'])) {
        $report['email']=wp_mail($dest['email'],'WP Nginx UI Assist 更新失敗 '.site_domain(),$body)?'送信受付':'送信失敗';
    }
    if (!empty($dest['url']) && !empty($dest['key'])) {
        $res=wp_safe_remote_post($dest['url'],['body'=>$body,'redirection'=>0,'timeout'=>5,'limit_response_size'=>1024,
          'headers'=>['Content-Type'=>'application/json','X-Assist-Signature'=>'sha256='.hash_hmac('sha256',$body,$dest['key'])]]);
        $report['webhook']=((int)wp_remote_retrieve_response_code($res)>=200 && (int)wp_remote_retrieve_response_code($res)<300)?'送信済み':'送信失敗';
    }
    update_option('wpctl_last_alert',$report,false);
}
add_action('admin_post_wpctl_alerts',function(){
    if (!manage_roles()) wp_die('Forbidden','',['response'=>403]);
    check_admin_referer('wpctl_alerts');
    $d=unseal(get_option('wpctl_alerts'));
    $email=trim(wp_unslash($_POST['email']??''));
    $url=trim(wp_unslash($_POST['url']??''));
    $key=trim(wp_unslash($_POST['secret']??''));
    if ($email && !is_email($email)) wp_die('メールアドレスを確認してください。');
    $d['email']=$email;
    if (isset($_POST['disable'])) unset($d['url'],$d['key']);
    elseif ($url || $key) {
        if (!wp_http_validate_url($url) || wp_parse_url($url,PHP_URL_SCHEME)!=='https' || strlen($key)<24)
            wp_die('HTTPSの通知先と24文字以上の署名鍵をセットで指定してください。');
        $d['url']=$url;$d['key']=$key;
    }
    update_option('wpctl_alerts',seal($d),false);
    wp_safe_redirect(admin_url('admin.php?page=wpctl&alerts=saved#wc-local-system'));exit;
});
function alert_panel() {
    global $wpdb;
    if (!permitted('local','monitor') && !manage_roles()) return;
    $row=$wpdb->get_row("SELECT COUNT(*) AS total,SUM(attempts>=5) AS failed,MIN(due) AS due FROM {$wpdb->prefix}wpctl_jobs");
    if ($row && $row->total) {
        $delayed=$row->due<time()-120;
        echo '<div class="notice notice-'.($row->failed?'error':($delayed?'warning':'info')).'"><p>未完了 '.(int)$row->total.' 件 ／ 失敗 '.(int)$row->failed.' 件。'.($delayed?'処理が遅れています。定期実行を確認してください。':'処理状況は更新履歴で確認できます。').'</p></div>';
    }
    if ((int)get_option('wpctl_incomplete')>time()-86400) echo '<p>参照件数が上限に達したページがあります。関連一覧のルールをご確認ください。</p>';
    if (get_option('wpctl_queue_error')) echo '<p>更新の登録に失敗した履歴があります。DBと対象ページを確認してください。</p>';
    if (manage_roles() && isset($_GET['alerts'])) echo '<div class="notice notice-success is-dismissible"><p>通知設定を保存しました。</p></div>';
}
function alert_settings_panel() {
    if (!manage_roles()) return;
    $d=unseal(get_option('wpctl_alerts'));
    $last=get_option('wpctl_last_alert');
    echo '<details class="wc-fold"><summary>障害通知（メール '.(empty($d['email'])?'未設定':'有効').' ・ Webhook '.(empty($d['url'])?'未設定':'有効').'）</summary><div class="wc-fold-body">';
    if ($last) echo '<p>'.esc_html(wp_date('Y-m-d H:i',$last['time']).' メール '.$last['email'].' ／ Webhook '.$last['webhook']).'</p>';
    echo '<p>再試行しても反映できない場合にドメインと対象パスをまとめて通知します。</p><form method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
    wp_nonce_field('wpctl_alerts');
    echo '<input type="hidden" name="action" value="wpctl_alerts"><p><label>通知メール <input type="email" name="email" value="'.esc_attr($d['email']??'').'"></label></p><p>Webhook を変更するときだけ両方入力してください。</p><p><label>HTTPS URL <input type="url" name="url"></label> <label>署名鍵 <input type="password" autocomplete="new-password" name="secret" minlength="24"></label> <label><input type="checkbox" name="disable"> Webhook を解除</label></p>';
    button('通知設定を保存');
    echo '</div></details>';
}

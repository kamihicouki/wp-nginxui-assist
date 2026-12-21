<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function connection_key() {
    return hash_hmac('sha256','wpctl/site/'.home_url(),wp_salt('auth'),true);
}

function saved_connection() {
    $encoded=get_option('wpctl_link','');
    if (!$encoded || !function_exists('sodium_crypto_secretbox_open')) return [];
    try {
        $raw=base64_decode($encoded,true);
        if (!$raw || strlen($raw)<40) return [];
        $plain=sodium_crypto_secretbox_open(substr($raw,24),substr($raw,0,24),connection_key());
        return $plain ? json_decode($plain,true) : [];
    } catch (\Throwable $e) { return []; }
}

function connect_site($data) {
    global $wpdb;
    ensure(permitted('local','connect') && !defined('WPCTL_SITES'));
    $previous=saved_connection();
    if (!empty($data['recheck'])) {
        ensure($previous);
        $cfg=$previous;
    } else {
        ensure(!config()['enabled'] && !$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}wpctl_jobs") && !get_option('wpctl_batch_state'));
        if (isset($data['disconnect'])) {
            ensure(!empty($data['confirm']));
            delete_option('wpctl_link');
            return '接続情報を削除しました。サーバーの設定は変わりません。';
        }
        $cfg=[];
        foreach (['ui','endpoint'] as $k) {
            $url=rtrim(trim($data[$k] ?? ''),'/');
            ensure(wp_http_validate_url($url) && wp_parse_url($url,PHP_URL_SCHEME)==='https' && !strpbrk($url,'?#'));
            $cfg[$k]=$url;
        }
        $keys=json_decode(trim($data['credentials'] ?? ''),true);
        ensure(is_array($keys) && isset($keys['status'],$keys['purge']));
        $allowed=array_merge(['status','preview','apply','purge','purge_all'],array_keys(resources()));
        foreach ($keys as $op=>$value)
            ensure(in_array($op,$allowed,true) && is_string($value) && preg_match('/^[!-~]{32,256}$/D',$value));
        ensure(count(array_unique($keys))===count($keys));
        $cfg['keys']=$keys;
    }
    ensure(function_exists('sodium_crypto_secretbox'));
    $reply=agent_request($cfg,'status',[]);
    ensure(isset($reply['revision']) && ($reply['pending'] ?? true)===false && ($reply['purge'] ?? false)===true && in_array($reply['mode']??'', ['proxy','fastcgi'],true));
    $cfg['checked']=time();
    $cfg['mode']=$reply['mode'];
    $nonce=random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $encrypted=base64_encode($nonce.sodium_crypto_secretbox(wp_json_encode($cfg),$nonce,connection_key()));
    ensure(update_option('wpctl_link',$encrypted,false));
    return '連携サービスから Nginx UI の設定を取得できました。削除処理の実行と自動更新の設定変更は行っていません。';
}

function connection_panel() {
    panel('local','link');
    $cfg=saved_connection();
    echo '<h3>接続設定</h3>';
    if ($cfg) {
        echo '<p>前回の確認 '.esc_html(wp_date('Y-m-d H:i',$cfg['checked'])).' ／ '.esc_html($cfg['mode']).'</p>';
        form('local','connect');
        echo '<input type="hidden" name="recheck" value="1">';
        button('接続を再確認');
    }
    if (get_option('wpctl_link') && !$cfg) echo '<p role="alert">保存した情報を復号できません。サイト移行や認証キー変更後は再設定してください。</p>';
    echo '<p>接続を変更する前に自動更新を停止し、待機中の処理を完了させてください。確認に失敗した場合は前の設定を維持します。</p>';
    form('local','connect');
    foreach (['ui'=>['Nginx UI の管理画面','https://admin.example.org'],'endpoint'=>['連携サービスの URL','https://agent.example.org']] as $key=>$row) {
        echo '<p><label>'.esc_html($row[0]).'<br><input class="large-text" type="url" name="'.$key.'" required value="'.esc_attr($cfg[$key]??'').'" placeholder="'.$row[1].'"></label></p>';
    }
    echo '<p><label>連携サービスの操作鍵セット<br><input type="password" name="credentials" class="large-text" autocomplete="new-password" required></label></p><p>連携サービスから発行された JSON を貼り付けてください。Nginx UI の管理トークンは入力しません。保存した鍵は再表示・エクスポートされません。</p>';
    button('接続を確認して保存');
    if (get_option('wpctl_link')) {
        form('local','connect');
        echo '<input type="hidden" name="disconnect" value="1"><label><input name="confirm" required type="checkbox"> WordPress に保存した接続情報を削除する</label> ';
        button('接続を解除');
    }
    echo '</div>';
}

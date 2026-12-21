<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function site_domain() {
    return strtolower((string)wp_parse_url(home_url(),PHP_URL_HOST));
}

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
        ensure(is_array($keys) && isset($keys['status']) && (!isset($keys['apply']) || isset($keys['preview'])));
        $allowed=array_merge(['status','preview','apply','purge','purge_all'],array_keys(resources()));
        foreach ($keys as $op=>$value)
            ensure(in_array($op,$allowed,true) && is_string($value) && preg_match('/^[!-~]{32,256}$/D',$value));
        ensure(count(array_unique($keys))===count($keys));
        $cfg['keys']=$keys;
    }
    ensure(function_exists('sodium_crypto_secretbox'));
    $reply=agent_request($cfg,'status',[]);
    ensure(isset($reply['revision']) && ($reply['pending'] ?? true)===false && in_array($reply['mode']??'', ['proxy','fastcgi'],true));
    if (isset($cfg['keys']['purge'])) ensure(($reply['purge']??false)===true);
    if (empty($data['recheck']) || isset($cfg['domain']) || !empty($reply['domain'])) {
        ensure(($reply['ui']??'')===$cfg['ui']);
        $path=$reply['path']??'';
        ensure(($reply['domain']??'')===site_domain() && preg_match('~^wpctl/([a-zA-Z0-9_-]+)/\1\.conf$~D',$path));
        ensure(!array_diff(array_keys($cfg['keys']),['status','preview','apply','purge']));
        $expected=$cfg['path']??trim($data['path']??'');
        ensure($expected==='' || $expected===$path);
        $cfg['minutes']=(int)($reply['minutes']??0);
        $cfg['domain']=site_domain();
        $cfg['path']=$path;
    }
    $cfg['checked']=time();
    $cfg['mode']=$reply['mode'];
    store_connection($cfg);
    return '連携サービスから Nginx UI の設定を取得できました。削除処理の実行と自動更新の設定変更は行っていません。';
}

function store_connection($cfg) {
    $nonce=random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $encrypted=base64_encode($nonce.sodium_crypto_secretbox(wp_json_encode($cfg),$nonce,connection_key()));
    ensure(update_option('wpctl_link',$encrypted,false));
}

function connection_panel() {
    panel('local','link');
    $cfg=saved_connection();
    echo '<h3>接続設定</h3>';
    echo '<p>WordPress のドメイン <strong>'.esc_html(site_domain()).'</strong></p>';
    if (!empty($cfg['path'])) echo '<p>確認済みの設定ファイル <code>'.esc_html($cfg['path']).'</code></p>';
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
    echo '<p><label>このサイト専用の設定ファイル（任意）<br><input name="path" class="regular-text" placeholder="接続時に自動取得" value="'.esc_attr($cfg['path']??'').'"></label><br>指定すると連携サービスの登録先と一致する場合だけ接続します。全体設定と他サイトのファイルは選べません。</p>';
    echo '<p><label>サイト専用の操作鍵セット<br><input type="password" name="credentials" class="large-text" autocomplete="new-password" required></label></p><p>連携サービスの JSON を貼り付けます。状態確認には status、設定変更には preview と apply、個別削除には purge が必要です。Nginx UI の管理トークンは入力しません。保存した鍵は再表示・エクスポートされません。</p>';
    button('接続を確認して保存');
    if (get_option('wpctl_link')) {
        form('local','connect');
        echo '<input type="hidden" name="disconnect" value="1"><label><input name="confirm" required type="checkbox"> WordPress に保存した接続情報を削除する</label> ';
        button('接続を解除');
    }
    echo '</div>';
}

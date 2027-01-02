<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function sites() {
    return ['local'=>saved_connection()];
}

function allowed($site, $operation) {
    if (!isset(sites()[$site]) || !preg_match('/^[a-z0-9_]+$/D',$site)) return false;
    return current_user_can('wpctl_'.$site.'_'.$operation);
}

function site_domain() { return strtolower((string)wp_parse_url(home_url(),PHP_URL_HOST)); }
function seal($data) {
    ensure(function_exists('sodium_crypto_secretbox'));
    $n=random_bytes(24);
    $json=wp_json_encode($data);
    ensure(is_string($json));
    return base64_encode($n.sodium_crypto_secretbox($json,$n,hash_hmac('sha256',home_url(),wp_salt('auth'),true)));
}
function unseal($encoded) {
    if (!$encoded) return [];
    try {
        $raw=base64_decode($encoded,true);
        $s=sodium_crypto_secretbox_open(substr($raw,24),substr($raw,0,24),hash_hmac('sha256',home_url(),wp_salt('auth'),true));
        return $s ? json_decode($s,true) : [];
    } catch (\Throwable $e) {return [];}
}
function saved_connection() { return unseal(get_option('wpctl_direct','')); }
function api($cfg,$route,$payload=null) {
    ensure($cfg['domain']===site_domain());
    $args=['method'=>$payload===null?'GET':'POST','headers'=>['Authorization'=>'Bearer '.$cfg['token'],'Content-Type'=>'application/json','Accept'=>'application/json'],
        'redirection'=>0,'timeout'=>25,'limit_response_size'=>2097152,'cookies'=>[]];
    if ($payload!==null) $args['body']=wp_json_encode($payload);
    $r=wp_safe_remote_request($cfg['ui'].'/api/'.$route,$args);
    $code=wp_remote_retrieve_response_code($r);
    $data=json_decode(wp_remote_retrieve_body($r),true);
    if ($code!==200 || !is_array($data)) throw new \RuntimeException('API '.(int)$code);
    return $data;
}
// www は同じファイル内で正規ホストへ固定転送する場合だけ別名として許可する。
function canonical_hosts($plain,$host) {
    $blocks=preg_split('/^\s*server\s*\{/m',$plain);
    array_shift($blocks);
    if (!$blocks || count($blocks)!==preg_match_all('/\bserver\s*\{/',$plain)) return false;
    $h=preg_quote($host,'~');
    foreach ($blocks as $block) {
        if (preg_match_all('/\bserver_name\s+([^;{}]+);/i',$block,$names)!==1) return false;
        $names=preg_split('/\s+/',strtolower(trim($names[1][0])));
        if ($names===[$host]) continue;
        if ($names!==[$host,'www.'.$host]) return false;
        if (!preg_match('~^\s*location\s+/\s*\{\s*if\s*\(\$host\s*=\s*"www[.]'.$h.'"\s*\)\s*\{\s*return 301 https://'.$h.'\$request_uri;\s*\}~m',$block)) return false;
    }
    return true;
}
function snapshot($c) {
    $host=site_domain();
    ensure(preg_match('/^[a-z0-9][a-z0-9.-]+$/D',$host));
    $list=api($c,'sites')['data']??null;
    ensure(is_array($list));
    $matches=[];
    foreach ($list as $row) {
        if (($row['status']??'')!=='enabled' || !empty($row['is_dir'])) continue;
        $name=$row['name'];
        $hosts=[];
        foreach ($row['urls']??[] as $url) $hosts[]=strtolower((string)wp_parse_url($url,PHP_URL_HOST));
        if ($hosts && !in_array($host,$hosts,true) && !in_array($name,[$host,$host.'.conf'],true)) continue;
        ensure($name!=='.' && $name!=='..' && !strpbrk($name,"/\\\0"));
        $raw=api($c,'config?path='.rawurlencode('sites-available/'.$name));
        $text=$raw['content']??null;
        ensure(is_string($text) && !empty($raw['filepath']));
        $plain=preg_replace('/#[^\n]*/','',$text);
        preg_match_all('/\bserver_name\s+([^;{}]+);/i',$plain,$m);
        $names=preg_split('/\s+/',strtolower(trim(implode(' ',$m[1]))));
        if (!in_array($host,$names,true)) continue;
        ensure(canonical_hosts($plain,$host) && empty($row['dir']));
        $matches[]=[$name,$text,$raw['filepath']];
    }
    ensure(count($matches)===1);
    [$name,$text,$path]=$matches[0];
    ensure(!isset($c['name']) || ($c['name']===$name && $c['path']===$path));
    $site=api($c,'sites/'.rawurlencode($name));
    ensure($site['name']===$name && $site['filepath']===$path && $site['status']==='enabled'
        && empty($site['namespace_id']) && empty($site['remote_enabled']) && empty($site['sync_node_ids']) && empty($site['managed_by']));
    $meta=array_intersect_key($site,array_flip(['description','namespace_id','sync_node_ids','dns_domain_id','dns_records','dns_record_id','dns_record_name','dns_record_type']));
    return ['name'=>$name,'path'=>$path,'text'=>$text,'meta'=>$meta,'rev'=>hash('sha256',serialize([$name,$path,$text,$meta]))];
}
function connect_site($data) {
    global $wpdb;
    ensure(permitted('local','connect'));
    $c=saved_connection();
    if (isset($data['repair'])) return repair_setting($data);
    if (isset($data['background'])) return setup_background($c,$data);
    if (isset($data['verify_pages'])) {
        ensure(!empty($data['confirm']) && permitted('local','status') && allowed('local','purge'));
        return verify_public_pages($c,trim($data['path']));
    }
    if (isset($data['verify_purge'])) {
        ensure(!empty($data['confirm']) && permitted('local','status') && allowed('local','purge'));
        ensure(empty($c['generation']) && empty($c['public_pages']));
        return verify_purge($c,trim($data['path']),trim($data['purge_key']));
    }
    if (empty($data['recheck'])) {
        ensure(!config()['enabled'] && (string)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}wpctl_jobs")==='0' && !get_option('wpctl_batch_state'));
        if (!empty($data['disconnect'])) {
            ensure(!empty($data['confirm']));
            delete_option('wpctl_repair');
            delete_option('wpctl_direct');
            return '接続を解除しました。Nginx の設定は維持されます。';
        }
        $ui=rtrim(trim($data['ui']),'/');
        ensure(wp_http_validate_url($ui) && wp_parse_url($ui,PHP_URL_SCHEME)==='https' && !strpbrk($ui,'?#@'));
        $token=trim($data['token']);
        ensure(preg_match('/^[!-~]{32,512}$/D',$token));
        $c=['domain'=>site_domain(),'ui'=>$ui,'token'=>$token];
    }
    ensure($c);
    $s=snapshot($c);
    $c['path']=$s['path'];$c['name']=$s['name'];
    $c['checked']=time();
    $c['diagnosis']=diagnose($s['text']);
    ensure(update_option('wpctl_direct',seal($c),false));
    return '読み取り成功。設定先は '.$s['name'].' です。書き込みは反映時に確認します。';
}
function connection_panel() {
    $c=saved_connection();
    echo '<div class="wc-card"><h3>Nginx UI 接続</h3><p>対象サイト <strong>'.esc_html(site_domain()).'</strong></p>';
    if ($c) {
        echo '<p>設定先 <code>'.esc_html($c['name']).'</code> ／ 最終確認 '.esc_html(wp_date('Y-m-d H:i',$c['checked'])).'</p><p>'.esc_html($c['diagnosis']).' <span class="wc-note">（最終確認時点の判定）</span></p>';
        form('local','connect');echo '<input type="hidden" name="recheck" value="1">';button('接続を再確認');
    } elseif (get_option('wpctl_direct')) {
        echo '<p class="wc-danger">接続情報を復号できません。再登録してください。</p>';
    }
    if ($c) echo '<details class="wc-fold"><summary>接続先の変更・解除</summary><div class="wc-fold-body">';
    form('local','connect');
    echo '<p><label>Nginx UI の URL<br><input class="regular-text" type="url" name="ui" required placeholder="https://nginx.example.org" value="'.esc_attr($c['ui']??'').'"></label></p>
    <p><label>アクセストークン<br><input type="password" class="regular-text" required name="token" autocomplete="new-password"></label></p>
    <p>管理 API 書き込み権限は共用サーバーの他サイトにも及びます。専用トークンを発行してください。保存後は再表示しません。</p>';
    button('接続を確認して保存');
    if ($c) {
        form('local','connect');echo '<input type="hidden" name="disconnect" value="1"><label><input type="checkbox" name="confirm" required> 保存したトークンを削除</label> ';button('接続を解除');
        echo '</div></details>';
        if (allowed('local','purge') && permitted('local','status')) {
            echo '<details class="wc-fold"><summary>キャッシュ動作の検証・バックグラウンド生成</summary><div class="wc-fold-body">';
            if (!generation_active()) {
                echo '<h4>公開サイトの個別更新</h4><p>Nginx サイト設定で URL ごとの更新を反映後、公開ページを1件指定して動作確認します。</p>';
                form('local','connect');
                echo '<input type="hidden" name="verify_pages" value="1"><label>検証パス <input name="path" required value="/"></label> <label><input type="checkbox" name="confirm" required> このページの更新を許可する</label> ';
                button('個別更新を検証して有効化');
            }
            if (generation_active()) background_panel();
            echo '<h4>Basic 認証サイトのキャッシュ検証</h4><p>このブラウザで公開ページを読み込みます。WordPress の Cookie や Basic 認証情報は保存・転送しません。</p>
                <p><label>確認する公開パス <input id="wpctl-path" required value="/"></label>
                <button type="button" id="wpctl-verify" class="button">認証と再生成を検証</button>
                <button type="button" id="wpctl-read" class="button">配信状態を確認</button></p>
                <p role="status" id="wpctl-report"></p>';
            echo '<h4>既存の PURGE 機能を検証</h4><p>認証付き PURGE に対応したサイト専用です。管理トークンは使用できません。</p>';
            form('local','connect');
            echo '<input type="hidden" name="verify_purge" value="1"><label>検証パス <input name="path" required placeholder="/test/"></label> <label>パージ専用鍵 <input type="password" autocomplete="new-password" name="purge_key" required></label> <label><input type="checkbox" name="confirm" required> 削除と再生成を許可</label> ';
            button('動作を検証して保存');
            echo '</div></details>';
        }
    }
    echo '<p class="wc-note">※ セキュリティ用の読み取り限定接続は通常のキャッシュ接続情報とは分離して管理します（本番誤用防止）。</p>';
    echo '</div>';
}

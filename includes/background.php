<?php
namespace WPCTL;
defined('ABSPATH') || exit;

function background_active() {
    return generation_active() && !empty(saved_connection()['background']);
}

function ticket_dir() {
    $dir=dirname(__DIR__,3).'/cache/wpctl/tickets';
    ensure(preg_match('~^/[a-zA-Z0-9_./-]+$~D',$dir));
    return $dir;
}

// Apache は元のリクエスト行を使う。WordPress への内部転送後も URL の検証を維持する。
function apache_body() {
    $rule=<<<'CONF'
<RequireAny>
    Require expr "%{REQUEST_METHOD} == 'GET' && req_novary('X-WPCTL-Warm') =~ /^[a-f0-9]{64}$/ && %{TIME} =~ /^([0-9]{12})/ && -f 'TICKETS/%{sha1:%{req_novary:X-WPCTL-Warm}%{THE_REQUEST}}-$1'"
    Require valid-user
</RequireAny>
CONF;
    return str_replace('TICKETS',ticket_dir(),$rule);
}

function apache_rule() {
    return "# BEGIN wp-nginxui-ctl\n".apache_body()."\n# END wp-nginxui-ctl";
}

// 対応するのは単一の Basic 認証と、プラグインが生成する既知の構造だけ。
function apache_candidate($original) {
    $eol=strpos($original,"\r\n")!==false ? "\r\n" : "\n";
    $text=str_replace("\r\n","\n",$original);
    ensure(strpos($text,"\r")===false && ($eol==="\n" || str_replace("\n",$eol,$text)===$original));
    ensure(preg_match_all('/^AuthType\h+Basic\h*$/mi',$text)===1);
    ensure(preg_match_all('/^AuthUserFile\h+\S+.*$/mi',$text)===1);
    $rule=apache_rule();
    if (stripos($text,'wp-nginxui-ctl')!==false) {
        ensure(substr_count($text,'# BEGIN wp-nginxui-ctl')===1 && substr_count($text,'# END wp-nginxui-ctl')===1);
        ensure(preg_match('/^# BEGIN wp-nginxui-ctl\n.*?^# END wp-nginxui-ctl$/ms',$text,$match));
        $old=$match[0];
        $pattern=str_replace(preg_quote(ticket_dir(),'~'),'[a-zA-Z0-9_./-]+',preg_quote($rule,'~'));
        ensure(preg_match('~^'.$pattern.'$~D',$old));
    } elseif (strpos($text,apache_body())!==false) {
        $old=apache_body();
    } else {
        $old='Require valid-user';
    }
    ensure(substr_count($text,$old)===1 && strpos("\n".$text."\n","\n".$old."\n")!==false);
    $prefix=substr($text,0,strpos($text,$old));
    ensure(!preg_match('/^\h*</m',$prefix) && preg_match('/^AuthType\h+Basic\h*$/mi',$prefix));
    $rest=str_replace($old,'',$text);
    ensure(!preg_match('/^\h*(?:Require\b|<\/?Require|AuthMerging\b|Satisfy\b)|X-WPCTL-Warm/mi',$rest));
    return str_replace("\n",$eol,str_replace($old,$rule,$text));
}

function apache_rule_issue($file) {
    if (is_link($file) || !is_file($file) || !is_readable($file)) return '.htaccess を読み取れません。';
    $text=@file_get_contents($file);
    if ($text===false) return '.htaccess を読み取れません。';
    if (stripos($text,'X-WPCTL-Warm')===false) return '再生成用の認証設定がありません。';
    try {
        if (apache_candidate($text)!==$text) return 'プラグインの管理範囲または認証用のパスが一致しません。';
    } catch (\InvalidArgumentException $e) {
        return 'Basic 認証の構成または管理範囲が推奨設定と一致しません。';
    }
    return '';
}

function sync_apache_rule($file,$apply,$policy=null) {
    ensure(!is_link($file) && is_file($file));
    $handle=fopen($file,'rb');
    ensure($handle!==false);
    $tmp=null;
    try {
        ensure(flock($handle,LOCK_EX|LOCK_NB));
        $old=stream_get_contents($handle);
        ensure(is_string($old));
        $new=$policy?repair_candidate($old,$policy):apache_candidate($old);
        if ($new===$old) return false;
        if (!$apply) return true;
        $stat=fstat($handle);
        $tmp=tempnam(dirname($file),'.ht.wpctl-');
        ensure($tmp && dirname($tmp)===realpath(dirname($file)));
        ensure(file_put_contents($tmp,$new)===strlen($new) && fileowner($tmp)===$stat['uid']);
        ensure(filegroup($tmp)===$stat['gid'] || chgrp($tmp,$stat['gid']));
        ensure(chmod($tmp,$stat['mode']&0777));
        clearstatcache(true,$file);
        ensure(!is_link($file) && fileinode($file)===$stat['ino'] && file_get_contents($file)===$old);
        ensure(rename($tmp,$file));
        $tmp=null;
        return true;
    } finally {
        if ($tmp && is_file($tmp)) unlink($tmp);
        fclose($handle);
    }
}

function background_notice() {
    if (!current_user_can('manage_options') || !background_active()) return;
    $issue=apache_rule_issue(ABSPATH.'.htaccess');
    if (!$issue) return;
    echo '<div class="notice notice-warning"><p><strong>WP Nginx UI Assist</strong> '.
        esc_html($issue).' バックグラウンド生成に失敗する可能性があります。Nginx UI の「接続設定」で認証設定を照合し、デプロイ元を修正してください。</p></div>';
}
add_action('admin_notices',__NAMESPACE__.'\\background_notice');

// エンコードされた日本語スラッグを許可し、ASCII 記号の別表現や不正な UTF-8 は拒否。
function ticket_path($path) {
    return valid_path($path) && strpos($path,'//')===false && strpos($path,'.')===false
        && !preg_match('/%(?![89A-Fa-f][0-9a-fA-F])/',$path) && preg_match('//u',rawurldecode($path))===1;
}

function issue_tickets($path,$token,&$files) {
    $dir=ticket_dir();
    ensure(is_dir($dir) || wp_mkdir_p($dir));
    ensure(realpath($dir)===$dir);
    foreach ([$path,'/wp-content/plugins/wp-nginxui-assist/includes/check-basic.php','/wp-content/plugins/wp-nginxui-ctl/includes/check-basic.php'] as $uri) {
        foreach (['1.0','1.1'] as $version) {
            $name=sha1($token.'GET '.$uri.' HTTP/'.$version);
            foreach ([time(),time()+15] as $ts) {
                $file=$dir.'/'.$name.'-'.wp_date('YmdHi',$ts);
                if (in_array($file,$files,true)) continue;
                $fp=fopen($file,'xb');
                ensure($fp!==false);
                fclose($fp);
                $files[]=$file;
            }
        }
    }
}

function ticket_request($path,$encoding,$nonce='',$expected='',$probe=false) {
    ensure(can_warm($path,$expected?array_merge(config(),['warm'=>true]):config()) && ticket_path($path));
    ensure(home_url()==='https://'.site_domain());
    $token=bin2hex(random_bytes(32));
    $files=[];
    try {
        issue_tickets($path,$token,$files);
        $r=wp_safe_remote_get(home_url().$path,[
            'redirection'=>0,'cookies'=>[],'timeout'=>warm_timeout(config()),'limit_response_size'=>4194304,
            'headers'=>['X-WPCTL-Warm'=>$token,'Accept-Encoding'=>$encoding]+($nonce?['X-WPCTL-Rebuild'=>$nonce]:[]),
            'decompress'=>false,
        ]);
        ensure(wp_remote_retrieve_response_code($r)===200);
        $status=wp_remote_retrieve_header($r,'X-WPCTL-Cache');
        if ($expected) ensure(wp_remote_retrieve_header($r,'X-WPCTL-Build')===$expected);
        else ensure(($probe && $status==='BYPASS') || in_array($status,['MISS','HIT','EXPIRED','STALE','UPDATING'],true));
        return $status;
    } finally {
        foreach ($files as $file) unlink($file);
    }
}

function background_warm($path) {
    $base=dirname(__DIR__,3).'/cache/wpctl/'.hash('sha256',$path);
    $revision=is_file($base)?file_get_contents($base):'initial';
    $report=[];
    foreach (['gzip, deflate, br, zstd','gzip, deflate, br'] as $encoding) {
        $first=ticket_request($path,$encoding);
        ensure(ticket_request($path,$encoding)==='HIT');
        ensure(revision_of($path)===$revision);
        // 認証済みの閲覧者には生成が完了した世代と圧縮方式だけを公開する。
        $ready=$base.'.ready-'.hash('sha256',str_replace(' ','',$encoding));
        ensure(file_put_contents($ready,$revision,LOCK_EX)===strlen($revision));
        $report[]=$first.' → HIT';
    }
    return 'バックグラウンド生成 '.implode(' ／ ',$report);
}

function setup_background($c,$data) {
    ensure(generation_active() && allowed('local','purge') && permitted('local','status'));
    if ($data['background']==='enable') {
        ensure(!empty($data['confirm']) && basic_anonymous('/')===401);
        $site=snapshot($c);
        ensure(strpos($site['text'],'proxy_set_header X-WPCTL-Warm $http_x_wpctl_warm;')!==false);
        ensure(strpos($site['text'],'auth_request_set $wpctl_readonly')!==false);
        ensure(strpos($site['text'],'proxy_set_header X-WPCTL-Encoding $http_accept_encoding;')!==false);
        $result=background_warm('/');
        ensure(basic_anonymous('/')===401);
        $message=$result.'。サーバーでの事前生成を有効にしました。';
    } else {
        ensure($data['background']==='disable' && !refresh_active());
        $message='管理画面での再生成に戻しました。';
    }
    ensure(binding(saved_connection())===binding($c));
    $c['background']=$data['background']==='enable';
    ensure(update_option('wpctl_direct',seal($c),false));
    return $message;
}

function background_panel() {
    echo '<h3>管理画面を閉じた後の事前生成</h3>';
    if (background_active()) {
        repair_panel();
        $issue=apache_rule_issue(ABSPATH.'.htaccess');
        if ($issue) {
            if (!preg_match('~^/[a-zA-Z0-9_./-]+$~D',dirname(__DIR__,3))) echo '<p>'.esc_html($issue).'</p>';
            else echo '<p>'.esc_html($issue).'</p><details><summary>推奨する認証設定を表示</summary><pre>'.esc_html(apache_rule()).'</pre></details>';
        } else echo '<p>サーバーでの事前生成が有効です。実行結果は更新履歴で確認できます。</p>';
        form('local','connect');
        echo '<input type="hidden" name="background" value="disable">';
        button('ブラウザでの生成に戻す');
        return;
    }
    echo '<p>認証を毎回確認し、ログイン情報を含まない公開ページだけを事前生成します。Basic 認証のユーザーで表示内容が変わるサイトでは使用しないでください。</p>';
    echo '<details><summary>Apache と定期実行の準備</summary><p>転送先で Basic 認証の Require valid-user を次のブロックに置き換えます。Apache と WordPress のタイムゾーンを合わせ、サーバーで毎分 wp wpctl warm を実行してください。</p><pre>'.esc_html(apache_rule()).'</pre></details>';
    form('local','connect');
    echo '<input type="hidden" name="background" value="enable"><label><input type="checkbox" name="confirm" required>認証済みの全利用者に同じ公開ページを配信できることを確認しました</label>';
    button('トップページで検証して有効にする');
}

if (defined('WP_CLI') && WP_CLI) {
    \WP_CLI::add_command('wpctl apache',function($args,$options){
        try {
            ensure(background_active() && !$args);
            $apply=isset($options['apply']);
            $changed=sync_apache_rule(ABSPATH.'.htaccess',$apply);
            if ($changed && !$apply) \WP_CLI::error('更新が必要です。退避後に --apply を指定してください。');
            \WP_CLI::success($changed?'管理ブロックを更新しました。':'変更はありません。');
        } catch (\Throwable $e) {
            \WP_CLI::error('認証設定、管理範囲、所有者または書き込み権限を確認してください。');
        }
    });
    \WP_CLI::add_command('wpctl warm',function(){
        $public=refresh_active() && !empty(saved_connection()['public_pages']) && !generation_active();
        if (!$public && !background_active()) \WP_CLI::error('事前生成が有効ではありません。');
        if (!$public && !repair_apache()) \WP_CLI::error('認証設定を確認してください。');
        tick();
        \WP_CLI::success('事前生成キューを処理しました。結果は更新履歴で確認してください。');
    });
}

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
function apache_rule() {
    $rule=<<<'CONF'
<RequireAny>
    Require expr "%{REQUEST_METHOD} == 'GET' && req_novary('X-WPCTL-Warm') =~ /^[a-f0-9]{64}$/ && %{TIME} =~ /^([0-9]{12})/ && -f 'TICKETS/%{sha1:%{req_novary:X-WPCTL-Warm}%{THE_REQUEST}}-$1'"
    Require valid-user
</RequireAny>
CONF;
    return str_replace('TICKETS',ticket_dir(),$rule);
}

// Apache の設定はデプロイ元で管理し、プラグインからは変更しない。
function apache_rule_issue($file) {
    if (!is_file($file) || !is_readable($file)) return '.htaccess を読み取れません。';
    $text=@file_get_contents($file);
    if ($text===false) return '.htaccess を読み取れません。';
    $text=str_replace("\r\n","\n",$text);
    if (!preg_match('/^\h*AuthType\h+Basic\h*$/mi',$text) ||
        !preg_match('/^\h*AuthUserFile\h+\S+/mi',$text)) return 'Basic 認証の設定が不足しています。';
    if (stripos($text,'X-WPCTL-Warm')===false) return '再生成用の認証設定がありません。';
    try { $rule=apache_rule(); }
    catch (\InvalidArgumentException $e) { return '認証用ディレクトリのパスを確認できません。'; }
    if (substr_count("\n".$text."\n","\n".$rule."\n")!==1 ||
        preg_match('/^\h*Require\h+/mi',str_replace($rule,'',$text))) {
        return '再生成用の認証設定が推奨設定と一致しません。';
    }
    return '';
}

function background_notice() {
    if (!current_user_can('manage_options') || !background_active()) return;
    $issue=apache_rule_issue(ABSPATH.'.htaccess');
    if (!$issue) return;
    echo '<div class="notice notice-warning"><p><strong>wp-nginxui-ctl</strong> '.
        esc_html($issue).' バックグラウンド生成に失敗する可能性があります。Nginx UI の「接続設定」で認証設定を照合し、デプロイ元を修正してください。</p></div>';
}
add_action('admin_notices',__NAMESPACE__.'\\background_notice');

function ticket_request($path,$encoding) {
    ensure(can_warm($path,config()) && !preg_match('/[.%]/',$path) && strpos($path,'//')===false);
    ensure(home_url()==='https://'.site_domain());
    $dir=ticket_dir();
    ensure(is_dir($dir) || wp_mkdir_p($dir));
    ensure(realpath($dir)===$dir);
    $token=bin2hex(random_bytes(32));
    $files=[];
    try {
        foreach ([$path,'/wp-content/plugins/wp-nginxui-ctl/includes/check-basic.php'] as $uri) {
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
        $r=wp_safe_remote_get(home_url().$path,[
            'redirection'=>0,'cookies'=>[],'timeout'=>15,'limit_response_size'=>4194304,
            'headers'=>['X-WPCTL-Warm'=>$token,'Accept-Encoding'=>$encoding],
            'decompress'=>false,
        ]);
        ensure(wp_remote_retrieve_response_code($r)===200);
        $status=wp_remote_retrieve_header($r,'X-WPCTL-Cache');
        ensure(in_array($status,['MISS','HIT','EXPIRED'],true));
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
        ensure($data['background']==='disable');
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
    \WP_CLI::add_command('wpctl warm',function(){
        if (!background_active()) \WP_CLI::error('事前生成が有効ではありません。');
        tick();
        \WP_CLI::success('事前生成キューを処理しました。結果は更新履歴で確認してください。');
    });
}

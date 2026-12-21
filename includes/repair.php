<?php
namespace WPCTL;
defined('ABSPATH') || exit;

// 認証範囲が変わるデプロイは自動承認しない。管理外のリライトはそのまま残す。
function repair_policy($text) {
    $canonical=str_replace("\r\n","\n",apache_candidate($text));
    $parts=explode(apache_rule(),$canonical);
    ensure(count($parts)===2);
    ensure(!preg_match('/^\h*(?:Auth|Require|Satisfy|Order|Allow\b|Deny\b)/mi',$parts[1]));
    ensure(!preg_match('/^\h*(?:AuthMerging|Order|Allow\b|Deny\b)/mi',$parts[0]));
    return hash('sha256',trim($parts[0]));
}

function repair_setting($data) {
    ensure(background_active() && permitted('local','connect'));
    $file=ABSPATH.'.htaccess';
    if ($data['repair']==='disable') {
        delete_option('wpctl_repair');
        return '自動修復を停止しました。認証設定は維持されます。';
    }
    ensure($data['repair']==='enable' && empty(apache_rule_issue($file)) && basic_anonymous('/')===401);
    $text=file_get_contents($file);
    ensure(is_string($text) && strlen($text)<262144 && apache_candidate($text)===$text);
    $policy=['hash'=>repair_policy($text),'path'=>$file,'domain'=>site_domain(),'original'=>$text,'mode'=>fileperms($file)&0777];
    ensure(update_option('wpctl_repair',seal($policy),false));
    delete_option('wpctl_repair_result');
    return 'Basic 認証を確認しました。以後は定期実行で認証設定の消失を検知し、修復します。';
}

function repair_candidate($text,$policy) {
    $normal=str_replace("\r\n","\n",$text);
    $saved=str_replace("\r\n","\n",$policy['original']);
    // 管理ブロックだけが抜け落ちた場合は、それ以外が登録時と同一の場合に限る。
    if ($normal===str_replace(apache_rule()."\n",'',$saved) || $normal===str_replace(apache_rule(),'',$saved)) {
        $text=strpos($text,"\r\n")===false?$saved:str_replace("\n","\r\n",$saved);
    }
    ensure(hash_equals($policy['hash'],repair_policy($text)));
    return apache_candidate($text);
}

function repair_missing($file,$policy) {
    ensure(!file_exists($file) && !is_link($file));
    $new=repair_candidate($policy['original'],$policy);
    $tmp=tempnam(dirname($file),'.ht.wpctl-');
    ensure($tmp!==false);
    try {
        ensure(dirname($tmp)===realpath(dirname($file)));
        ensure(file_put_contents($tmp,$new)===strlen($new) && chmod($tmp,$policy['mode']));
        // link は同時に作成されたファイルを上書きしない。
        ensure(link($tmp,$file));
    } finally { unlink($tmp); }
}

function repair_apache() {
    $sealed=get_option('wpctl_repair');
    if (!$sealed || !background_active()) return true;
    $file=ABSPATH.'.htaccess';
    if (apache_rule_issue($file)==='') return true;
    try {
        $policy=unseal($sealed);
        ensure($policy && $policy['domain']===site_domain() && $policy['path']===$file);
        if (!file_exists($file)) repair_missing($file,$policy);
        else sync_apache_rule($file,true,$policy);
        ensure(apache_rule_issue($file)==='' && basic_anonymous('/')===401);
        update_option('wpctl_repair_result',[time(),'修復完了・未認証 HTTP 401 を確認'],false);
        return true;
    } catch (\Throwable $e) {
        $previous=get_option('wpctl_repair_result');
        if (!$previous || $previous[1]!=='要確認・修復を中止') update_option('wpctl_repair_result',[time(),'要確認・修復を中止'],false);
        return false;
    }
}

function repair_panel() {
    $enabled=(bool)get_option('wpctl_repair');
    echo '<h3>.htaccess の自動修復</h3><p>登録時と同じ Basic 認証に戻った場合は、定期実行で再生成用の設定を復元します。ファイル自体が消えた場合は登録時の控えを使用します。未知の認証設定は上書きしません。</p>';
    if ($last=get_option('wpctl_repair_result')) echo '<p>'.esc_html(wp_date('Y-m-d H:i:s',$last[0]).' '.$last[1]).'</p>';
    form('local','connect');
    echo '<input type="hidden" name="repair" value="'.($enabled?'disable':'enable').'">';
    button($enabled?'自動修復を停止':'現在の設定を保管して自動修復を有効にする');
}

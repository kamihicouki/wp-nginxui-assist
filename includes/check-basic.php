<?php
// Nginx の認証サブリクエスト。WordPress を起動せずに公開世代を選択する。
header('Cache-Control: no-store');
$user=$_SERVER['REMOTE_USER']??'';
$path=$_SERVER['HTTP_X_WPCTL_PATH']??'';
$token=$_SERVER['HTTP_X_WPCTL_WARM']??'';
$dir=dirname(__DIR__,3).'/cache/wpctl/';
$worker=false;
if (preg_match('/^[a-f0-9]{64}$/D',$token)) {
    foreach (['1.0','1.1'] as $version) {
        $name=sha1($token.'GET '.$path.' HTTP/'.$version);
        foreach (glob($dir.'tickets/'.$name.'-*')?:[] as $ticket) {
            if (filemtime($ticket)>=time()-20) $worker=true;
        }
    }
}
// 転送元の認証設定が失われた場合も、未認証の応答を通さない。
if (!$worker && $user==='') {
    header('WWW-Authenticate: Basic realm="Restricted"');
    http_response_code(401);
    exit;
}
if (($_SERVER['HTTP_X_WPCTL_BYPASS']??'')==='1') {
    http_response_code(204);
    exit;
}
if ($path==='' || $path[0]!=='/' || strlen($path)>1500) {
    http_response_code(403);
    exit;
}
if (strpos($path,'.')!==false) {
    require_once __DIR__.'/static.php';
    $digest=\WPCTL\asset_revision(dirname(__DIR__,4),$path);
    if (!$digest) {
        // 実ファイルでない場合はキャッシュの読み書きを行わない。
        header('X-WPCTL-Readonly: 1');
        $digest=bin2hex(random_bytes(32));
    }
    header('X-WPCTL-Revision: '.hash('sha256',"asset-v2\n".$user."\n".$digest));
    http_response_code(204);
    exit;
}
if (strpos($_SERVER['HTTP_X_WPCTL_REBUILD']??'','v1:')===0) {
    require_once __DIR__.'/refresh-ticket.php';
    $_SERVER['HTTP_X_WPCTL_REBUILD']=substr($_SERVER['HTTP_X_WPCTL_REBUILD'],3);
    wpctl_refresh_ticket($path);
    http_response_code(204);
    exit;
}
$file=$dir.hash('sha256',$path);
$revision=is_file($file)?file_get_contents($file):'initial';
if ($revision!=='initial' && !preg_match('/^[0-9a-f]{32}$/D',(string)$revision)) {
    http_response_code(503);
    exit;
}
$encoding=strtolower(str_replace(' ','',$_SERVER['HTTP_X_WPCTL_ENCODING']??''));
$ready=$file.'.ready-'.hash('sha256',$encoding);
$shared=is_file($ready) && filemtime($ready)>time()-240 && file_get_contents($ready)===$revision;
if (!$worker && $shared) header('X-WPCTL-Readonly: 1');
$key=$worker || $shared ? "public\n".$revision : "user\n".$user."\n".$revision;
header('X-WPCTL-Revision: '.hash('sha256',$key));
http_response_code(204);

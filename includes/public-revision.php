<?php
// 公開静的ファイルの内容だけを照合する。WordPress の認証情報は使用しない。
require_once __DIR__.'/static.php';
header('Cache-Control: no-store');
$uri=$_SERVER['HTTP_X_WPCTL_PATH']??'';
if (strpos($_SERVER['HTTP_X_WPCTL_REBUILD']??'','v1:')===0 && strpos($uri,'.')===false) {
    require_once __DIR__.'/refresh-ticket.php';
    $_SERVER['HTTP_X_WPCTL_REBUILD']=substr($_SERVER['HTTP_X_WPCTL_REBUILD'],3);
    wpctl_refresh_ticket($uri);
    http_response_code(204);
    exit;
}
// HTML はパスごとの世代だけを照合し、本文や WordPress を読み込まない。
if (strlen($uri)<=1500 && preg_match('#^/(?!/)[a-zA-Z0-9%_/~-]*$#D',$uri)) {
    $file=dirname(__DIR__,3).'/cache/wpctl/'.hash('sha256',$uri);
    $revision=is_file($file)?file_get_contents($file):'initial';
    if ($revision!=='initial' && !preg_match('/^[a-f0-9]{32}$/D',(string)$revision)) {
        http_response_code(503);
        exit;
    }
    header('X-WPCTL-Revision: '.hash('sha256',"public-page\n".$revision));
    http_response_code(204);
    exit;
}
$endpoint='/wp-content/plugins/wp-nginxui-assist/includes/public-revision.php';
$script=$_SERVER['SCRIPT_NAME']??'';
$prefix=substr($script,-strlen($endpoint))===$endpoint?substr($script,0,-strlen($endpoint)):'';
if ($prefix!=='' && strpos($uri,$prefix.'/')===0) $uri=substr($uri,strlen($prefix));
$digest=strlen($uri)<=1500 && preg_match('~^'.\WPCTL\public_asset_pattern().'$~D',$uri) ? \WPCTL\asset_revision(dirname(__DIR__,4),$uri) : false;
if (!$digest) {
    // 実ファイルが存在しないときは古いキャッシュも新規保存も使わない。
    header('X-WPCTL-Readonly: 1');
    $digest=bin2hex(random_bytes(32));
}
header('X-WPCTL-Revision: '.hash('sha256',"public-asset\n".$digest));
http_response_code(204);

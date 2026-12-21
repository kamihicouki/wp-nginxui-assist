<?php
// Nginx の内部サブリクエスト専用。Web サーバーの Basic 認証を必須とする。
header('Cache-Control: no-store');
$user=$_SERVER['REMOTE_USER']??'';
$path=$_SERVER['HTTP_X_WPCTL_PATH']??'';
if ($user==='' || $path==='' || $path[0]!=='/' || strlen($path)>1500) {
    http_response_code(403);
    exit;
}
$file=dirname(__DIR__,3).'/cache/wpctl/'.hash('sha256',$path);
$revision=is_file($file)?file_get_contents($file):'initial';
if ($revision!=='initial' && !preg_match('/^[0-9a-f]{32}$/D',(string)$revision)) {
    http_response_code(503);
    exit;
}
header('X-WPCTL-Revision: '.hash('sha256',$user."\n".$revision));
http_response_code(204);

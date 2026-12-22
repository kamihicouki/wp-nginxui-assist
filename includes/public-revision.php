<?php
// 公開静的ファイルの内容だけを照合する。WordPress の認証情報は使用しない。
require_once __DIR__.'/static.php';
header('Cache-Control: no-store');
$uri=$_SERVER['HTTP_X_WPCTL_PATH']??'';
$digest=strlen($uri)<=1500 && preg_match('~^'.\WPCTL\public_asset_pattern().'$~D',$uri) ? \WPCTL\asset_revision(dirname(__DIR__,4),$uri) : false;
if (!$digest) {
    // 実ファイルが存在しないときは古いキャッシュも新規保存も使わない。
    header('X-WPCTL-Readonly: 1');
    $digest=bin2hex(random_bytes(32));
}
header('X-WPCTL-Revision: '.hash('sha256',"public-asset\n".$digest));
http_response_code(204);

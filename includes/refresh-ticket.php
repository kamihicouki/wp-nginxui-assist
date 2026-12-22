<?php
// オリジンで発行した URL 固定の短期チケットだけにキャッシュ置換を許す。
function wpctl_refresh_ticket($uri) {
    $token=$_SERVER['HTTP_X_WPCTL_REBUILD']??'';
    if ($token==='') return;
    $file=dirname(__DIR__,3).'/cache/wpctl/tickets/refresh-'.hash('sha256',$token."\n".$uri);
    if (!preg_match('/^[a-f0-9]{64}$/D',$token) || !is_file($file) || filemtime($file)<time()-60) {
        http_response_code(403);
        exit;
    }
    header('X-WPCTL-Refresh: 1');
}

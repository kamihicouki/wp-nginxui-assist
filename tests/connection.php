<?php
if (!defined('WP_CLI') || home_url()!=='https://example.test' || defined('WPCTL_SITES')) exit(1);
wp_set_current_user(1);
global $wpdb;
$wpdb->query("TRUNCATE TABLE {$wpdb->prefix}wpctl_jobs");
delete_option('wpctl_config');
delete_option('wpctl_link');
function check_link($result,$name) {
    if (!$result) throw new RuntimeException($name);
    echo "PASS $name\n";
}
$keys=['status'=>bin2hex(random_bytes(32)),'purge'=>bin2hex(random_bytes(32))];
$data=['ui'=>'https://example.org','endpoint'=>'https://example.org/bridge','credentials'=>json_encode($keys)];
add_filter('pre_http_request',function($prev,$args,$url)use($keys){
    if (strpos($url,"https://example.test/")===0) return new WP_Error("blocked");
    check_link($url==='https://example.org/bridge/status' && $args['headers']['Authorization']==='Bearer '.$keys['status'],'status only');
    return ['response'=>['code'=>200,'message'=>'OK'],'body'=>'{"domain":"example.test","path":"wpctl/demo/demo.conf","ui":"https://example.org","revision":"ok","purge":true,"pending":false,"mode":"proxy"}'];
},10,3);
WPCTL\connect_site($data);
check_link(WPCTL\cache_ready() && strpos(get_option('wpctl_link'),$keys['status'])===false,'encrypted settings');
foreach (['path'=>'wpctl/other/other.conf','ui'=>'https://example.org/other'] as $k=>$v) {
    $before=get_option('wpctl_link');
    try {WPCTL\connect_site([$k=>$v]+$data); throw new RuntimeException('mismatch accepted');}
    catch (InvalidArgumentException $e) { check_link($before===get_option('wpctl_link'),'preserve on '.$k.' mismatch'); }
}
ob_start(); WPCTL\screen();$view=ob_get_clean();
check_link(strpos($view,$keys['purge'])===false && strpos($view,'接続を再確認')!==false,'credentials hidden');
try {WPCTL\connect_site(['endpoint'=>'http://example.org']+$data); throw new RuntimeException('insecure');}
catch(InvalidArgumentException $e){check_link(WPCTL\cache_ready(),'preserve on failure');}
WPCTL\connect_site(['disconnect'=>1,'confirm'=>1]);
check_link(!WPCTL\cache_ready(),'disconnect');

<?php
if (!defined('WP_CLI') || home_url()!=='https://example.test') exit(1);
function expect_crawl($test,$msg) {
    if (!$test) throw new RuntimeException($msg);
    echo "PASS $msg\n";
}
global $wpdb;
wp_set_current_user(1);
wp_get_current_user()->add_cap('wpctl_local_purge');
delete_option('wpctl_direct');
delete_option('wpctl_crawl');
update_option('wpctl_refresh_domain',WPCTL\site_domain());
add_filter('wpctl_direct_purge','__return_true');
$wpdb->query("TRUNCATE TABLE {$wpdb->prefix}wpctl_jobs");
$c=WPCTL\defaults();
update_option('wpctl_config',$c);
$public=wp_insert_post(['post_title'=>'Public warm','post_status'=>'publish','post_type'=>'page']);
$hidden=wp_insert_post(['post_title'=>'Secret warm','post_status'=>'publish','post_password'=>'secret','post_type'=>'page']);
$seen=[];
add_filter('pre_http_request',function($old,$args,$url) use (&$seen) {
    $seen[]=$url;
    if (strpos($url,'/slow/')!==false) return new WP_Error('timeout');
    return ['response'=>['code'=>200],'headers'=>['X-WPCTL-Cache'=>count($seen)===1?'MISS':'HIT'],'body'=>''];
},1,3);
foreach (['//othersite','/wp-admin/','/contact/','/secret/?x=1','/%2fattack'] as $path)
    expect_crawl(!WPCTL\crawl_safe($path),'exclude '.$path);
expect_crawl(WPCTL\crawl_ttl(99)===0 && WPCTL\crawl_ttl(100)===1800 && WPCTL\crawl_ttl(1000)===3600,'adaptive TTL');
$start=['command'=>'start','request_id'=>wp_generate_uuid4(),'scope'=>'paths','paths'=>['/','/',WPCTL\path_of(get_permalink($hidden))]];
$s=WPCTL\crawl_control($start);
expect_crawl($s['total']===2 && WPCTL\crawl_control($start)['run']===$s['run'],'deduplicate');
foreach (['pause','resume'] as $action) {
    WPCTL\crawl_control(['command'=>$action,'run'=>$s['run'],'request_id'=>wp_generate_uuid4()]);
    WPCTL\crawl_tick(microtime(true)+40);
    if ($action==='pause') expect_crawl(!$seen,'paused');
}
$s=WPCTL\crawl_status();
expect_crawl($s['state']==='done' && $s['counts']['generated']===1 && $s['counts']['excluded']===1 && count($seen)===3,'MISS, HIT, identity and password skip');
foreach (['all','sitemap'] as $scope) {
    $s=WPCTL\crawl_control(['command'=>'start','request_id'=>wp_generate_uuid4(),'scope'=>$scope]);
    WPCTL\enqueue(['/'=>['action'=>'now','priority'=>1000]]);
    $seen=[];
    WPCTL\crawl_tick(microtime(true)+40);
    expect_crawl(!$seen,'edit first');
    $wpdb->query("TRUNCATE TABLE {$wpdb->prefix}wpctl_jobs");
    for ($i=0;$i<30 && WPCTL\crawl_state()['state']==='running';$i++) WPCTL\crawl_tick(microtime(true)+40);
    expect_crawl(WPCTL\crawl_state()['state']==='done' && in_array(get_permalink($public),$seen,true)
        && !in_array(get_permalink($hidden),$seen,true),$scope.' only public');
}
function crawl_api_test($method,$params,$key) {
    $r=new WP_REST_Request($method,'/wp-nginxui-assist/v1/crawl');
    $r->set_header('Content-Type','application/json');
    $r->set_header('Idempotency-Key',$key);
    $r->set_body(wp_json_encode($params));
    return rest_do_request($r);
}
$id=wp_generate_uuid4();
$params=['scope'=>'paths','command'=>'start','paths'=>['/']];
wp_set_current_user(0);
expect_crawl(crawl_api_test('POST',$params,$id)->get_status()===401,'unauthenticated webhook denied');
wp_set_current_user(1);
$r=crawl_api_test('POST',$params,$id);
expect_crawl($r->get_status()===200,'authenticated webhook');
$run=$r->get_data()['run'];
expect_crawl(crawl_api_test('POST',$params,$id)->get_data()['run']===$run,'webhook retry');
expect_crawl(crawl_api_test('POST',['command'=>'cancel','run'=>wp_generate_uuid4()],wp_generate_uuid4())->get_status()===400,'stale control');
expect_crawl(crawl_api_test('POST',['command'=>'cancel','run'=>$run],wp_generate_uuid4())->get_data()['state']==='cancelled','cancel');
$retry=WPCTL\crawl_control(['request_id'=>wp_generate_uuid4(),'command'=>'start','scope'=>'paths','paths'=>['/slow/','/ok/']]);
WPCTL\crawl_add($retry['run'],'/slow/',900);
WPCTL\tick();
$progress=WPCTL\crawl_status();
expect_crawl($progress['counts']['waiting']===1 && $progress['counts']['hit']===1 && wp_next_scheduled('wpctl_tick'),'CLI continues after a single timeout');
WPCTL\crawl_control(['request_id'=>wp_generate_uuid4(),'command'=>'cancel','run'=>$retry['run']]);
$sequence=['STALE','UPDATING','HIT','HIT'];
$probe=function($old,$args,$url) use (&$sequence) {
    return ['response'=>['code'=>200],'headers'=>['X-WPCTL-Cache'=>array_shift($sequence)],'body'=>''];
};
add_filter('pre_http_request',$probe,99,3);
$test=WPCTL\crawl_control(['command'=>'start','request_id'=>wp_generate_uuid4(),'scope'=>'paths','paths'=>['/']]);
$table=WPCTL\crawl_table();
foreach ([1,2] as $round) {
    WPCTL\crawl_tick(microtime(true)+40);
    $row=$wpdb->get_row($wpdb->prepare("SELECT * FROM $table WHERE run=%s",$test['run']));
    $status=WPCTL\crawl_status();
    expect_crawl($row->result==='refresh'.$round && !$row->attempts && $row->due>time() && empty($status['scan']['errors'])
        && $status['counts']['waiting']===1 && count($sequence)===4-$round,'defer without immediate retry '.$round);
    $wpdb->update($table,['due'=>time()],['run'=>$test['run']]);
}
WPCTL\crawl_tick(microtime(true)+40);
expect_crawl(!$sequence && WPCTL\crawl_status()['counts']['generated']===1,'confirm both variants');
$sequence=['MISS','UPDATING'];
expect_crawl(WPCTL\crawl_visit('/','missing')==='refresh','refresh after miss');
$sequence=array_fill(0,8,'STALE');
$test=WPCTL\crawl_control(['command'=>'start','request_id'=>wp_generate_uuid4(),'scope'=>'paths','paths'=>['/a/','/b/','/c/','/d/']]);
WPCTL\crawl_tick(microtime(true)+40);
expect_crawl(count($sequence)===5 && WPCTL\crawl_status()['counts']['waiting']===4,'limit origin load');
$wpdb->update($table,['due'=>time(),'result'=>'refresh6'],['run'=>$test['run']]);
WPCTL\crawl_tick(microtime(true)+40);
expect_crawl(WPCTL\crawl_status()['counts']['failed']===3,'bound persistent staleness');
WPCTL\crawl_control(['request_id'=>wp_generate_uuid4(),'command'=>'cancel','run'=>$test['run']]);
remove_filter('pre_http_request',$probe,99);
delete_option("wpctl_refresh_domain");
wp_delete_post($public,true);
wp_delete_post($hidden,true);

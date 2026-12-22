<?php
if (!defined('WP_CLI') || home_url()!=='https://example.test') exit(1);
function ok_assist($ok,$label) {
    if (!$ok) throw new RuntimeException($label);
    echo "PASS $label\n";
}
global $wpdb;
$t=$wpdb->prefix.'wpctl_jobs';
$wpdb->query("TRUNCATE TABLE $t");
delete_option('wpctl_direct');
add_filter('wpctl_direct_purge','__return_true');
wp_set_current_user(1);
foreach (['monitor','rules','purge'] as $cap) wp_get_current_user()->add_cap('wpctl_local_'.$cap);
$c=WPCTL\defaults();$c['enabled']=true;$c['rules']=[];
update_option('wpctl_config',$c);
WPCTL\register_events();
$id=wp_insert_post(['post_title'=>'Lens','post_name'=>'lens','post_type'=>'page','post_status'=>'publish']);
WPCTL\store_dependencies('/other/','initial',['title:'.$id=>true]);
WPCTL\store_dependencies('/banner/','initial',['meta:'.$id.':fv_images'=>true]);
$wpdb->query("TRUNCATE TABLE $t");
$started=microtime(true);
for ($i=1;$i<=100;$i++) {
    update_post_meta($id,'fv_images_pc',$i);
    wp_after_insert_post($id,true,null);
}
$paths=$wpdb->get_col("SELECT path FROM $t ORDER BY path");
ok_assist($paths===['/banner/','/lens/'] && (int)get_post_meta($id,'fv_images_pc',true)===100,'100 changes, one job per dependency, unrelated titles untouched');
echo '100 updates ms '.round((microtime(true)-$started)*1000)."\n";
WPCTL\store_dependencies('/sidebar/','initial',['list:page'=>true]);
WPCTL\store_dependencies('/reader/','initial',['post:'.$id=>true]);
WPCTL\store_dependencies('/sibling/','initial',['modified-list:page:parent:123456'=>true]);
WPCTL\store_dependencies('/recent/','initial',['modified-list:page:parent:0'=>true]);
WPCTL\store_dependencies('/lens/','initial',['post:'.$id=>true]);
$wpdb->query("TRUNCATE TABLE $t");
wp_update_post(['ID'=>$id,'post_content'=>'Edited']);
$queue=$wpdb->get_results("SELECT path,priority FROM $t ORDER BY priority DESC,path",OBJECT_K);
ok_assist(array_keys($queue)===['/lens/','/reader/','/recent/'] && (int)$queue['/lens/']->priority===1000,'content targets exact readers and applicable modified lists, self first');
$wpdb->query("TRUNCATE TABLE $t");
wp_update_post(['ID'=>$id,'post_title'=>'Renamed']);
ok_assist((int)$wpdb->get_var("SELECT COUNT(*) FROM $t WHERE path='/other/'")===1,'title changes reach title readers');
$wpdb->query("TRUNCATE TABLE $t");
update_post_meta($id,'fv_images_pc',101);
wp_after_insert_post($id,true,null);
ok_assist($wpdb->get_col("SELECT path FROM $t ORDER BY priority DESC")===['/lens/','/banner/'],'one field does not reorder modified lists');
$wpdb->query("TRUNCATE TABLE $t");
wp_update_post(['ID'=>$id,'post_status'=>'draft']);
ok_assist((int)$wpdb->get_var("SELECT COUNT(*) FROM $t WHERE path='/sidebar/'")===1,'visibility changes retain membership invalidation');
ok_assist(!in_array('/lens/',WPCTL\related_paths(['post:'.$id]),true),'unpublished URL removed from graph');
wp_update_post(['ID'=>$id,'post_status'=>'publish']);
$wpdb->query("TRUNCATE TABLE $t");
$c['rules'][]=['event'=>'post','type'=>'page','targets'=>['self'],'priority'=>1,'action'=>'purge'];
ok_assist(WPCTL\plan($id,'post',$c)['/lens/']['action']==='purge','explicit purge always wins');
$c['automatic']=false;
ok_assist(array_keys(WPCTL\plan($id,'post',$c))===['/lens/'],'explicit-only mode');
$wpdb->query("TRUNCATE TABLE $t");
global $prefix; $prefix='/wp-nginxui-assist/v1/';
function call_assist($method,$path,$args=[]) {
    global $prefix;
    $req=new WP_REST_Request($method,$prefix.$path);
    foreach($args as $k=>$v)$req->set_param($k,$v);
    return rest_do_request($req);
}
wp_set_current_user(0);
ok_assist(call_assist('GET','status')->get_status()===401,'no anonymous access');
wp_set_current_user(1);
ok_assist(call_assist('POST','refresh',['path'=>'https://example.org/'])->get_status()===400,'reject remote');
ok_assist(call_assist('POST','nginx/apply')->get_status()===404,'no server write');
ok_assist(call_assist('GET','targets',['post_id'=>$id])->get_status()===200,'plan');
$body=call_assist('POST','refresh',['post_id'=>$id])->get_data();
$uuid=$body['job'];
WPCTL\tick();
$fail=true;$emails=0;$hooks=0;
$key=bin2hex(random_bytes(24));
update_option('wpctl_alerts',WPCTL\seal(['url'=>'https://example.org/notice','key'=>$key,'email'=>'nobody@example.test']));
add_filter('pre_wp_mail',function()use(&$emails){$emails++;return true;});
add_filter('pre_http_request',function($r,$a,$url)use(&$fail,&$hooks,$key){
    if ($url==='https://example.org/notice') {
        ok_assist(hash_equals($a['headers']['X-Assist-Signature'],'sha256='.hash_hmac('sha256',$a['body'],$key)),'signed webhook');
        $hooks++;
        return ['response'=>['code'=>204]];
    }
    return ['response'=>['code'=>$fail?503:200],'headers'=>[],'body'=>''];
},10,3);
for ($i=0;$i<5;$i++) {
    $wpdb->query("UPDATE $t SET due=0");
    WPCTL\tick();
    if ($i<4) ok_assist(!$hooks && !$emails,'retry without alert');
}
WPCTL\tick();
ok_assist($hooks===1 && $emails===1,'one alert on terminal failure');
$fail=false;
ok_assist(call_assist('POST','jobs/'.$uuid.'/retry')->get_status()===202,'retry accepted');
WPCTL\tick();
ok_assist(!(int)$wpdb->get_var("SELECT COUNT(*) FROM $t"),'recovered');
delete_option('wpctl_alerts');
delete_option('wpctl_config');
wp_delete_post($id,true);

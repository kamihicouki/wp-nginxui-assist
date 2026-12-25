<?php
if (!defined('WP_CLI') || home_url()!=='https://example.test') exit(1);
function speed_assert($ok,$name) {
    if (!$ok) throw new RuntimeException($name);
    echo "PASS $name\n";
}
global $wpdb;
wp_set_current_user(1);
wp_get_current_user()->add_cap('wpctl_local_purge');
foreach (['direct','crawl','health','starts','completed','boost','speed_pause','speed','blocked_paths'] as $key)
    delete_option('wpctl_'.$key);
update_option('wpctl_refresh_domain',WPCTL\site_domain());
update_option('wpctl_config',['enabled'=>true]+WPCTL\defaults());
add_filter('wpctl_direct_purge','__return_true');
$table=$wpdb->prefix.'wpctl_jobs';
$wpdb->query("TRUNCATE TABLE $table");
$s=WPCTL\speed_settings(['mode'=>'normal','night'=>'fast','from'=>22,'to'=>6,'priority'=>'/new/','deploy'=>'popular']);
speed_assert(WPCTL\speed_profile($s,23,false,[])['width']===4 && WPCTL\speed_profile($s,6,false,[])['width']===2,'overnight');
speed_assert(WPCTL\speed_profile($s,4,true,[])['width']===6,'temporary boost');
$h=[];
for ($i=0;$i<3;$i++) $h=WPCTL\speed_health($h,true,100);
speed_assert($h['until']===160 && WPCTL\speed_profile($s,3,false,$h)['width']===1,'backoff');
for ($i=0;$i<9;$i++) $h=WPCTL\speed_health($h,false,200);
speed_assert(!$h['level'],'recovery');
foreach ([['parallel'=>7],['priority'=>'//foreign'],['rate'=>0]] as $bad) {
    try { WPCTL\speed_settings($bad); throw new RuntimeException('invalid settings accepted'); }
    catch (InvalidArgumentException $e) {}
}
update_option('wpctl_speed',$s,false);
update_option('wpctl_speed_pause',1,false);
speed_assert(!WPCTL\speed_capacity(),'pause');
delete_option('wpctl_speed_pause');
WPCTL\speed_count('starts',60);
speed_assert(!WPCTL\speed_capacity(),'rate');
delete_option('wpctl_starts');
foreach (['//evil.test/','https://evil.test/','/wp-admin/','/a/?x=1','/old/'] as $url)
    speed_assert(!WPCTL\speed_target($url,'/old/'),'reject '.$url);
$seen=[];$build=[];$replace=false;
add_filter('pre_http_request',function($v,$a,$url) use (&$seen,&$build,&$replace) {
    $p=wp_parse_url($url,PHP_URL_PATH);
    $enc=$a['headers']['Accept-Encoding'];
    $seen[]=$p;
    $token=$a['headers']['X-WPCTL-Rebuild']??'';
    if (in_array($p,['/old/','/alias/'],true)) return ['response'=>['code'=>301],'headers'=>['Location'=>'/new/'],'body'=>''];
    if ($p==='/race/' && !$replace) {
        $replace=true;
        WPCTL\enqueue(['/race/'=>['action'=>'now','priority'=>100]]);
    }
    if ($token) $build[$p.$enc]=hash('sha256',$token);
    return ['response'=>['code'=>200],'body'=>'','headers'=>[
        'X-WPCTL-Cache'=>$token?'BYPASS':'HIT','X-WPCTL-Build'=>$p==='/fail/'?'wrong':($build[$p.$enc]??'')]];
},1,3);
$answers=WPCTL\speed_wave([(object)['path'=>'/old/'],(object)['path'=>'/test/']],'force');
speed_assert($answers[0]['result']==='generated' && $answers[1]['result']==='generated' && count($seen)===9,'parallel redirect and two variants');
$seen=[];
$aliases=WPCTL\speed_wave([(object)['path'=>'/old/'],(object)['path'=>'/alias/'],(object)['path'=>'/new/']],'force');
speed_assert(count($seen)===6 && array_column($aliases,'result')===array_fill(0,3,'generated'),'shared 301 destination');
speed_assert(strpos(WPCTL\speed_diagnose('/new/'),'identity 200 HIT')!==false,'probe');
add_filter('wpctl_page_views',function(){return ['/new/'=>100];});
$id=wp_generate_uuid4();
$run=WPCTL\speed_deploy($id)['run'];
speed_assert(WPCTL\speed_deploy($id)['run']===$run,'deploy idempotent');
foreach (['/new/','/race/','/fail/'] as $path) WPCTL\enqueue([$path=>['action'=>'now','priority'=>50]]);
WPCTL\speed_jobs($table,'due,id',3);
speed_assert($wpdb->get_var("SELECT COUNT(*) FROM $table WHERE path='/race/' AND priority=100")==1,'preserve newer generation');
speed_assert($wpdb->get_var("SELECT attempts FROM $table WHERE path='/fail/'")==1,'retain failed job');
speed_assert(WPCTL\crawl_status()['counts']['generated']===1,'dedup crawl');
$wpdb->query("UPDATE $table SET attempts=5 WHERE path='/fail/'");
WPCTL\speed_retry(hash('sha256','/fail/'),'');
speed_assert($wpdb->get_var("SELECT attempts FROM $table WHERE path='/fail/'")==='0','retry only selected');
ob_start();WPCTL\speed_panel();$html=ob_get_clean();
speed_assert(strpos($html,'wpctl-progress')!==false,'admin');
update_option('wpctl_direct',WPCTL\seal(['public_pages'=>true,'domain'=>WPCTL\site_domain()]),false);
$wpdb->query("TRUNCATE TABLE $table");
delete_option('wpctl_health');
delete_option('wpctl_starts');
update_option('wpctl_speed',['mode'=>'custom','rate'=>2,'parallel'=>2]+$s,false);
WPCTL\enqueue(['/a/'=>['action'=>'now','priority'=>100],'/b/'=>['action'=>'now','priority'=>100],'/new/'=>['action'=>'now','priority'=>1]]);
WPCTL\tick();
speed_assert((int)$wpdb->get_var("SELECT COUNT(*) FROM $table")===1 && !$wpdb->get_var("SELECT COUNT(*) FROM $table WHERE path='/new/'"),'worker priority and cap');
$wpdb->query("UPDATE ".WPCTL\crawl_table()." SET result='failed' WHERE run='".$run."'");
WPCTL\speed_retry('all',$run);
speed_assert(WPCTL\crawl_status()['counts']['waiting']===1,'crawl retry');
delete_option('wpctl_starts');
WPCTL\tick();
speed_assert(!$wpdb->get_var("SELECT COUNT(*) FROM $table") && WPCTL\crawl_status()['counts']['generated']===1,'shared crawl and worker budget');
update_option('wpctl_speed',['alerts'=>1]+$s,false);
delete_option('wpctl_stuck');
delete_option('wpctl_alerts');
delete_option('wpctl_last_alert');
WPCTL\enqueue(['/delayed/'=>['action'=>'now','priority'=>50]]);
$wpdb->query("UPDATE $table SET due=UNIX_TIMESTAMP()+1800");
WPCTL\speed_watch();
speed_assert(!get_option('wpctl_stuck'),'future reservations');
$wpdb->query("UPDATE $table SET due=UNIX_TIMESTAMP()-360");
WPCTL\speed_watch();
speed_assert(get_option('wpctl_last_alert')['failed']===1,'delay detection');
delete_option('wpctl_last_alert');
WPCTL\speed_watch();
speed_assert(!get_option('wpctl_last_alert'),'avoid duplicate alerts');
$wpdb->query("TRUNCATE TABLE $table");
WPCTL\speed_watch();
speed_assert(!get_option('wpctl_stuck'),'alert recovery');
wp_set_current_user(0);
speed_assert(!WPCTL\speed_allowed(),'anonymous denied');
